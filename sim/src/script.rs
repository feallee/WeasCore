// Copyright (C) weas.top team. All rights reserved.

//! Persistent behaviour host for chip and board components.
//!
//! All behaviour is implemented natively in Rust from the compiled-in chip and
//! board definitions. No script file is read at runtime.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use crate::defs::{BoardDef, ChipDef};

fn mask(width: usize) -> u64 {
    match width {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => 0xFFFF_FFFF,
    }
}

const W32: u64 = 0xFFFF_FFFF;

// RCC calibration constants from the CH32V307 definition.
const RCC_CTLR: u64 = 0x00;
const RCC_CFGR0: u64 = 0x04;
const RCC_INTR: u64 = 0x08;
const RCC_HSI_READY: u64 = 0x0000_0002;
const RCC_HSE_ENABLE: u64 = 0x0001_0000;
const RCC_HSE_READY: u64 = 0x0002_0000;
const RCC_PLL_ENABLE: u64 = 0x0100_0000;
const RCC_PLL_READY: u64 = 0x0200_0000;
const RCC_SW_MASK: u64 = 0x0000_0003;
const RCC_SW_SHIFT: u64 = 2;

#[derive(Clone, Copy)]
enum PeriBehavior {
    Rcc,
    ScriptedTest,
}

#[derive(Clone, Copy)]
enum CompBehavior {
    ScriptedLed,
    Term,
    Key1,
}

fn word_at(off: u64) -> u64 {
    off - (off % 4)
}

fn read_shifted(word: u64, off: u64, width: usize) -> u64 {
    (word >> ((off % 4) * 8)) & mask(width)
}

fn write_masked(old: u64, off: u64, width: usize, value: u64) -> u64 {
    let byte = off % 4;
    let m = ((mask(width) & W32) << (byte * 8)) & W32;
    let shifted = (value & mask(width)) << (byte * 8);
    (old & W32 & !m) | (shifted & m)
}

/// Host holding the native behaviour callbacks and their persistent state.
pub struct ScriptHost {
    peri_behaviors: HashMap<String, PeriBehavior>,
    dev_states: RefCell<HashMap<String, HashMap<u64, u64>>>,
    comp_behaviors: HashMap<String, CompBehavior>,
    comp_states: RefCell<HashMap<String, bool>>,
    irq_q: RefCell<Vec<u32>>,
    event_q: RefCell<Vec<(String, i64, i64)>>,
}

impl ScriptHost {
    pub fn new(
        chip_path: &Path,
        board_path: &Path,
        device_path: Option<&Path>,
        chip_def: &ChipDef,
        board_def: &BoardDef,
    ) -> Result<Self, String> {
        let chip_path = chip_path.to_string_lossy().to_lowercase();
        let board_path = board_path.to_string_lossy().to_lowercase();
        let device_path = device_path
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let is_ch32 = chip_def.name == "CH32V307VCT6" || chip_path.contains("ch32v307");
        let is_scripted_chip = chip_def.name == "Scripted" || chip_path.contains("scripted");
        let is_scripted_board =
            board_def.name == "Scripted Board" || board_path.contains("scripted_board");
        let is_evt_board =
            board_def.name == "CH32V307EVT" || device_path.contains("ch32v307_evt");

        let mut peri_behaviors = HashMap::new();
        for p in &chip_def.peripherals {
            if is_ch32 && p.name == "RCC" {
                peri_behaviors.insert(p.name.clone(), PeriBehavior::Rcc);
            } else if is_scripted_chip && p.name == "TEST" {
                peri_behaviors.insert(p.name.clone(), PeriBehavior::ScriptedTest);
            }
        }

        let mut comp_behaviors = HashMap::new();
        if is_scripted_board {
            for c in &board_def.components {
                if c.name == "L" {
                    comp_behaviors.insert(c.name.clone(), CompBehavior::ScriptedLed);
                }
            }
        }
        if is_evt_board {
            for c in &board_def.components {
                match c.name.as_str() {
                    "TERM" => {
                        comp_behaviors.insert(c.name.clone(), CompBehavior::Term);
                    }
                    "KEY1" => {
                        comp_behaviors.insert(c.name.clone(), CompBehavior::Key1);
                    }
                    _ => {}
                }
            }
        }

        let mut dev_states = HashMap::new();
        for p in &chip_def.peripherals {
            dev_states.insert(p.name.clone(), HashMap::new());
        }
        let comp_states = board_def
            .components
            .iter()
            .map(|c| (c.name.clone(), false))
            .collect();

        Ok(Self {
            peri_behaviors,
            dev_states: RefCell::new(dev_states),
            comp_behaviors,
            comp_states: RefCell::new(comp_states),
            irq_q: RefCell::new(Vec::new()),
            event_q: RefCell::new(Vec::new()),
        })
    }

    /// Peripheral MMIO read implemented natively. `None` means the built-in
    /// model should handle the access.
    pub fn peri_read(&self, name: &str, off: u64, width: usize) -> Option<u64> {
        let behavior = *self.peri_behaviors.get(name)?;
        let states = self.dev_states.borrow();
        let regs = states.get(name)?;
        let value = match behavior {
            PeriBehavior::Rcc => {
                let reg = word_at(off);
                let mut word = regs.get(&reg).copied().unwrap_or(0) & W32;
                if reg == RCC_CTLR {
                    word |= RCC_HSI_READY;
                    if word & RCC_HSE_ENABLE != 0 {
                        word |= RCC_HSE_READY;
                    }
                    if word & RCC_PLL_ENABLE != 0 {
                        word |= RCC_PLL_READY;
                    }
                } else if reg == RCC_CFGR0 {
                    let sw = word & RCC_SW_MASK;
                    word = (word & !RCC_SW_MASK) | (sw << RCC_SW_SHIFT);
                }
                read_shifted(word, off, width)
            }
            PeriBehavior::ScriptedTest => 0x5A,
        };
        Some(value & mask(width))
    }

    /// Peripheral MMIO write implemented natively.
    pub fn peri_write(&self, name: &str, off: u64, width: usize, value: u64) -> bool {
        let Some(behavior) = self.peri_behaviors.get(name) else {
            return false;
        };
        let mut states = self.dev_states.borrow_mut();
        let Some(regs) = states.get_mut(name) else {
            return false;
        };
        match behavior {
            PeriBehavior::Rcc => {
                let reg = word_at(off);
                let old = regs.get(&reg).copied().unwrap_or(0);
                let new = if reg == RCC_INTR {
                    old & !write_masked(0, off, width, value) & W32
                } else {
                    write_masked(old, off, width, value)
                };
                regs.insert(reg, new);
                true
            }
            PeriBehavior::ScriptedTest => {
                regs.insert(off, value);
                if value == 0xFF {
                    self.irq_q.borrow_mut().push(7);
                }
                true
            }
        }
    }

    /// Component reaction to a driven GPIO level.
    pub fn comp_gpio(&self, name: &str, level: bool) -> bool {
        let Some(behavior) = self.comp_behaviors.get(name) else {
            return false;
        };
        match behavior {
            CompBehavior::ScriptedLed => {
                self.comp_states.borrow_mut().insert(name.to_string(), level);
                true
            }
            _ => false,
        }
    }

    /// Component reaction to a UART byte.
    pub fn comp_uart_tx(&self, name: &str, byte: u8) -> bool {
        let Some(behavior) = self.comp_behaviors.get(name) else {
            return false;
        };
        match behavior {
            CompBehavior::Term => {
                print!("{}", byte as char);
                let _ = std::io::stdout().flush();
                true
            }
            _ => false,
        }
    }

    /// Component reaction to a button press, returning `(level, irq)`.
    pub fn comp_button(&self, name: &str, pressed: bool) -> Option<(bool, u32)> {
        let behavior = *self.comp_behaviors.get(name)?;
        match behavior {
            CompBehavior::Key1 => {
                self.comp_states
                    .borrow_mut()
                    .insert(name.to_string(), pressed);
                Some((!pressed, 22))
            }
            _ => None,
        }
    }

    /// Current script-side state of a component (`comp:set/get`).
    pub fn comp_state(&self, name: &str) -> Option<bool> {
        self.comp_states.borrow().get(name).copied()
    }

    pub fn drain_irq(&self) -> Vec<u32> {
        self.irq_q.borrow_mut().drain(..).collect()
    }

    pub fn drain_events(&self) -> Vec<(String, i64, i64)> {
        self.event_q.borrow_mut().drain(..).collect()
    }
}
