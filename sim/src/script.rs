// Copyright (C) weas.top team. All rights reserved.

//! Persistent Lua host for script-defined behaviour.
//!
//! Chip/board scripts may carry a `behavior` table whose functions implement
//! peripheral MMIO reads/writes and component reactions. Rust remains a
//! generic runtime: it routes accesses to these callbacks and supplies a
//! small host API (`dev:irq`, `hw_console`, ...). Scripts that omit `behavior`
//! keep using the built-in generic models.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use mlua::{Function, Lua, Table, Value};

use crate::defs::{BoardDef, ChipDef};

fn mask(width: usize) -> u64 {
    match width {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => 0xFFFF_FFFF,
    }
}

/// A live Lua VM holding the loaded scripts' behaviour callbacks.
pub struct ScriptHost {
    lua: Lua,
    peri_behaviors: HashMap<String, Table>,
    dev_states: HashMap<String, Table>,
    comp_behaviors: HashMap<String, Table>,
    comp_states: HashMap<String, Table>,
    irq_q: Rc<RefCell<Vec<u32>>>,
    event_q: Rc<RefCell<Vec<(String, i64, i64)>>>,
    _chip_behavior: Option<Table>,
    _board_behavior: Option<Table>,
    _device_behavior: Option<Table>,
}

impl ScriptHost {
    pub fn new(
        chip_path: &Path,
        board_path: &Path,
        device_path: Option<&Path>,
        chip_def: &ChipDef,
        board_def: &BoardDef,
    ) -> Result<Self, String> {
        let lua = Lua::new();
        let irq_q = Rc::new(RefCell::new(Vec::new()));
        let event_q = Rc::new(RefCell::new(Vec::new()));

        {
            let g = lua.globals();
            let q = irq_q.clone();
            g.set(
                "hw_irq",
                lua.create_function(move |_, n: i64| -> mlua::Result<()> {
                    q.borrow_mut().push(n as u32);
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            let q = event_q.clone();
            g.set(
                "hw_emit",
                lua.create_function(
                    move |_, (name, a, b): (String, i64, i64)| -> mlua::Result<()> {
                        q.borrow_mut().push((name, a, b));
                        Ok(())
                    },
                )
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            g.set(
                "hw_console",
                lua.create_function(|_, (_this, b): (Table, i64)| -> mlua::Result<()> {
                    print!("{}", (b & 0xFF) as u8 as char);
                    let _ = std::io::stdout().flush();
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            g.set(
                "hw_log",
                lua.create_function(|_, (_this, s): (Table, String)| -> mlua::Result<()> {
                    eprintln!("script: {s}");
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        }

        let chip_table = crate::defs::load_table(&lua, chip_path)?;
        let board_table = crate::defs::load_table(&lua, board_path)?;
        let device_table = device_path
            .map(|p| crate::defs::load_table(&lua, p))
            .transpose()?;
        let chip_behavior: Option<Table> = chip_table.get("behavior").ok();
        let mut board_behavior: Option<Table> = board_table.get("behavior").ok();
        let device_behavior: Option<Table> = device_table
            .as_ref()
            .and_then(|t| t.get("behavior").ok());
        if let Some(device) = &device_behavior {
            let merged = lua.create_table().map_err(|e| e.to_string())?;
            if let Some(board) = &board_behavior {
                for pair in board.clone().pairs::<Value, Value>() {
                    let (k, v) = pair.map_err(|e| e.to_string())?;
                    merged.set(k, v).map_err(|e| e.to_string())?;
                }
            }
            for pair in device.clone().pairs::<Value, Value>() {
                let (k, v) = pair.map_err(|e| e.to_string())?;
                merged.set(k, v).map_err(|e| e.to_string())?;
            }
            board_behavior = Some(merged);
        }

        let mut peri_behaviors = HashMap::new();
        let mut dev_states = HashMap::new();
        for p in &chip_def.peripherals {
            let dev = lua.create_table().map_err(|e| e.to_string())?;
            dev.set("name", p.name.clone()).map_err(|e| e.to_string())?;
            let regs = lua.create_table().map_err(|e| e.to_string())?;
            dev.set("regs", regs).map_err(|e| e.to_string())?;

            let q = irq_q.clone();
            dev.set(
                "irq",
                lua.create_function(move |_, (_this, n): (Table, i64)| -> mlua::Result<()> {
                    q.borrow_mut().push(n as u32);
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            let q = event_q.clone();
            dev.set(
                "emit",
                lua.create_function(
                    move |_, (_this, name, a, b): (Table, String, i64, i64)| -> mlua::Result<()> {
                        q.borrow_mut().push((name, a, b));
                        Ok(())
                    },
                )
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            dev.set(
                "console",
                lua.create_function(|_, (_this, b): (Table, i64)| -> mlua::Result<()> {
                    print!("{}", (b & 0xFF) as u8 as char);
                    let _ = std::io::stdout().flush();
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            dev.set(
                "log",
                lua.create_function(|_, (_this, s): (Table, String)| -> mlua::Result<()> {
                    eprintln!("script: {s}");
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            if let Some(b) = chip_behavior.as_ref().and_then(|t| t.get::<Table>(p.name.as_str()).ok()) {
                peri_behaviors.insert(p.name.clone(), b);
            }
            dev_states.insert(p.name.clone(), dev);
        }

        let mut comp_behaviors = HashMap::new();
        let mut comp_states = HashMap::new();
        for c in &board_def.components {
            let comp = lua.create_table().map_err(|e| e.to_string())?;
            comp.set("name", c.name.clone()).map_err(|e| e.to_string())?;
            comp.set("on", false).map_err(|e| e.to_string())?;
            comp.set(
                "set",
                lua.create_function(|_, (this, v): (Table, bool)| -> mlua::Result<()> {
                    this.set("on", v)
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            comp.set(
                "get",
                lua.create_function(|_, this: Table| -> mlua::Result<bool> { this.get("on") })
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            comp.set(
                "write",
                lua.create_function(|_, (_this, b): (Table, i64)| -> mlua::Result<()> {
                    print!("{}", (b & 0xFF) as u8 as char);
                    let _ = std::io::stdout().flush();
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            comp.set(
                "log",
                lua.create_function(|_, (_this, s): (Table, String)| -> mlua::Result<()> {
                    eprintln!("script: {s}");
                    Ok(())
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            if let Some(b) = board_behavior.as_ref().and_then(|t| t.get::<Table>(c.name.as_str()).ok()) {
                comp_behaviors.insert(c.name.clone(), b);
            }
            comp_states.insert(c.name.clone(), comp);
        }

        Ok(Self {
            lua,
            peri_behaviors,
            dev_states,
            comp_behaviors,
            comp_states,
            irq_q,
            event_q,
            _chip_behavior: chip_behavior,
            _board_behavior: board_behavior,
            _device_behavior: device_behavior,
        })
    }

    fn report(err: mlua::Error, what: &str) {
        eprintln!("script: {what} failed: {err}");
    }

    /// Peripheral MMIO read implemented in Lua. `None` means the script did
    /// not provide a handler (the built-in model should handle it).
    pub fn peri_read(&self, name: &str, off: u64, width: usize) -> Option<u64> {
        let behavior = self.peri_behaviors.get(name)?;
        let f: Function = behavior.get("read").ok()?;
        let dev = self.dev_states.get(name)?;
        match f.call::<Option<i64>>((dev.clone(), off as i64, width as i64)) {
            Ok(Some(v)) => Some((v as u64) & mask(width)),
            Ok(None) => None,
            Err(e) => {
                Self::report(e, &format!("{name}.read"));
                None
            }
        }
    }

    /// Peripheral MMIO write implemented in Lua.
    pub fn peri_write(&self, name: &str, off: u64, width: usize, value: u64) -> bool {
        let Some(behavior) = self.peri_behaviors.get(name) else { return false };
        let Ok(f) = behavior.get::<Function>("write") else { return false };
        let Some(dev) = self.dev_states.get(name) else { return false };
        match f.call::<bool>((dev.clone(), off as i64, width as i64, value as i64)) {
            Ok(handled) => handled,
            Err(e) => {
                Self::report(e, &format!("{name}.write"));
                false
            }
        }
    }

    /// Component reaction to a driven GPIO level.
    pub fn comp_gpio(&self, name: &str, level: bool) -> bool {
        let Some(behavior) = self.comp_behaviors.get(name) else { return false };
        let Ok(f) = behavior.get::<Function>("on_gpio") else { return false };
        let Some(comp) = self.comp_states.get(name) else { return false };
        match f.call::<bool>((comp.clone(), level)) {
            Ok(handled) => handled,
            Err(e) => {
                Self::report(e, &format!("{name}.on_gpio"));
                false
            }
        }
    }

    /// Component reaction to a UART byte.
    pub fn comp_uart_tx(&self, name: &str, byte: u8) -> bool {
        let Some(behavior) = self.comp_behaviors.get(name) else { return false };
        let Ok(f) = behavior.get::<Function>("on_uart_tx") else { return false };
        let Some(comp) = self.comp_states.get(name) else { return false };
        match f.call::<bool>((comp.clone(), byte as i64)) {
            Ok(handled) => handled,
            Err(e) => {
                Self::report(e, &format!("{name}.on_uart_tx"));
                false
            }
        }
    }

    /// Component reaction to a button press, returning `(level, irq)`.
    pub fn comp_button(&self, name: &str, pressed: bool) -> Option<(bool, u32)> {
        let behavior = self.comp_behaviors.get(name)?;
        let f: Function = behavior.get("on_button").ok()?;
        let comp = self.comp_states.get(name)?;
        match f.call::<(bool, i64)>((comp.clone(), pressed)) {
            Ok((level, irq)) => Some((level, irq as u32)),
            Err(e) => {
                Self::report(e, &format!("{name}.on_button"));
                None
            }
        }
    }

    /// Current script-side state of a component (`comp:set/get`).
    pub fn comp_state(&self, name: &str) -> Option<bool> {
        let comp = self.comp_states.get(name)?;
        comp.get("on").ok()
    }

    pub fn drain_irq(&self) -> Vec<u32> {
        self.irq_q.borrow_mut().drain(..).collect()
    }

    pub fn drain_events(&self) -> Vec<(String, i64, i64)> {
        self.event_q.borrow_mut().drain(..).collect()
    }

    #[allow(dead_code)]
    pub fn lua(&self) -> &Lua {
        &self.lua
    }
}
