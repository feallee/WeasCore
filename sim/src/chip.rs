// Copyright (C) weas.top team. All rights reserved.

//! Chip-level hardware models for the RISC-V simulator.
//!
//! `defs.rs` describes memory regions, peripheral instances, IRQ numbers and
//! vendor CSRs as compiled-in Rust values. This module only supplies behaviour
//! models keyed by the peripheral `kind`; no CH32-specific address is hardcoded
//! here.

use std::collections::{BTreeSet, VecDeque};

use crate::board::Board;
use crate::defs::{BoardDef, ChipDef};
use crate::script::ScriptHost;

/// Delay after a write to an unimplemented peripheral before the warning is
/// repeated, in instructions.
const WARN_INTERVAL: u64 = 2_000_000;

#[derive(Default, Clone)]
struct Gpio {
    cfg: [u32; 2],
    out: u32,
    inn: u32,
    lock: u32,
}

#[derive(Default)]
struct Uart {
    statr: u32,
    brr: u32,
    cr1: u32,
    cr2: u32,
    cr3: u32,
    gpr: u32,
    rx: VecDeque<u8>,
}

#[derive(Clone)]
struct Pfic {
    iser: Vec<u32>,
    icer: Vec<u32>,
    ispr: Vec<u32>,
    icpr: Vec<u32>,
    ipr: Vec<u8>,
    vtfidr: u32,
    sctlr: u32,
    cfgr: u32,
    gisr: u32,
    ithresdr: u32,
}

impl Pfic {
    fn new(irq_count: usize) -> Self {
        let words = irq_count.div_ceil(32).max(4);
        Self {
            iser: vec![0; words], icer: vec![0; words],
            ispr: vec![0; words], icpr: vec![0; words],
            ipr: vec![0; irq_count.max(128)],
            vtfidr: 0, sctlr: 0, cfgr: 0, gisr: 0, ithresdr: 0,
        }
    }
}

#[derive(Default)]
struct SysTick {
    ctrl: u32,
    reload: u32,
    value: u32,
    calib: u32,
}

#[derive(Default)]
struct SysCnt {
    ctrl: u32,
    status: u32,
    low: u32,
    high: u32,
    cmp_low: u32,
    cmp_high: u32,
}

#[derive(Default)]
struct Rcc {
    ctlr: u32,
    cfgr0: u32,
    intr: u32,
    ahb: u32,
    apb1: u32,
    apb2: u32,
}

#[derive(Clone)]
struct Exti {
    /// AFIO_EXTICR1..4, one byte per group of four EXTI lines.
    afio_exticr: [u8; 4],
    imr: u32,
    rtsr: u32,
    ftsr: u32,
    pr: u32,
    /// Last seen input level; KEY-style nets start pulled high.
    level: u32,
}

impl Default for Exti {
    fn default() -> Self {
        Self {
            afio_exticr: [0; 4],
            imr: 0,
            rtsr: 0,
            ftsr: 0,
            pr: 0,
            level: 0xFFFF_FFFF,
        }
    }
}

#[derive(Clone, Default)]
struct Timer {
    cr1: u32,
    dier: u32,
    sr: u32,
    cnt: u32,
    psc: u32,
    arr: u32,
    rcr: u32,
    ccr: [u32; 4],
}

#[derive(Clone, Default)]
struct DmaChannel {
    ccr: u32,
    cndtr: u32,
    cpar: u32,
    cmar: u32,
}

#[derive(Clone, Default)]
struct Dma {
    isr: u32,
    ch: [DmaChannel; 7],
}

enum PeriState {
    Gpio(Vec<Gpio>),
    Uart(Uart),
    Pfic(Pfic),
    SysTick(SysTick),
    SysCnt(SysCnt),
    Rcc(Rcc),
    Exti(Exti),
    Timer(Timer),
    Dma(Dma),
    Null,
    Rom,
    Unimplemented,
}

/// Highest-level chip state: assembled entirely from a compiled-in Rust definition.
pub struct Chip {
    def: ChipDef,
    stores: Vec<Vec<u8>>,
    states: Vec<PeriState>,
    last_warn: [u64; 4],
    pending: BTreeSet<u32>,
    tx_log: Vec<u8>,
    board: Option<Board>,
    script: Option<ScriptHost>,
}

impl Chip {
    pub fn from_def(def: ChipDef) -> Self {
        let stores = def.stores.iter().map(|_| Vec::new()).collect::<Vec<_>>();
        let mut stores = stores;
        for (i, region) in def.regions.iter().enumerate() {
            let _ = i;
            if stores[region.store].is_empty() {
                stores[region.store] = vec![0u8; region.size as usize];
            }
        }
        let states = def
            .peripherals
            .iter()
            .map(|p| match p.kind.as_str() {
                "gpio" => PeriState::Gpio(vec![Gpio::default(); p.ports.len().max(1)]),
                "uart" => PeriState::Uart(Uart::default()),
                "pfic" => PeriState::Pfic(Pfic::new(p.irq_count)),
                "systick" => PeriState::SysTick(SysTick::default()),
                "scnt" => PeriState::SysCnt(SysCnt::default()),
                "rcc" => PeriState::Rcc(Rcc::default()),
                "exti" => PeriState::Exti(Exti::default()),
                "timer" => PeriState::Timer(Timer::default()),
                "dma" => PeriState::Dma(Dma::default()),
                "rom" => PeriState::Rom,
                "null" => PeriState::Null,
                _ => PeriState::Unimplemented,
            })
            .collect();
        Self {
            def,
            stores,
            states,
            last_warn: [0; 4],
            pending: BTreeSet::new(),
            tx_log: Vec::new(),
            board: None,
            script: None,
        }
    }

    pub fn name(&self) -> &str {
        &self.def.name
    }

    pub fn def(&self) -> &ChipDef {
        &self.def
    }

    pub fn reset_pc(&self) -> u64 {
        self.def.reset_pc
    }

    pub fn vendor_csrs(&self) -> &[u16] {
        &self.def.vendor_csrs
    }

    /// Route one transmitted byte through the board's component behavior.
    /// Used by both UART peripherals and CSR-based HTIF consoles.
    pub fn console_tx(&mut self, uart: usize, byte: u8) -> bool {
        let names = self
            .board
            .as_ref()
            .map(|bd| bd.components_on_uart(uart))
            .unwrap_or_default();
        let mut consumed = false;
        for name in names {
            if self
                .script
                .as_ref()
                .map_or(false, |s| s.comp_uart_tx(&name, byte))
            {
                consumed = true;
                continue;
            }
            if let Some(bd) = &mut self.board {
                consumed |= bd.uart_tx_component(&name, uart, byte);
            }
        }
        consumed
    }

    pub fn attach_board(&mut self, board: Board) {
        self.board = Some(board);
    }

    /// Load the `behavior` callbacks from the chip and board scripts.
    pub fn attach_script(&mut self, board_def: &BoardDef) -> Result<(), String> {
        let host = ScriptHost::new(
            &self.def.path,
            &board_def.path,
            board_def.device_path.as_deref(),
            &self.def,
            board_def,
        )?;
        self.script = Some(host);
        Ok(())
    }

    pub fn board_leds(&self) -> Vec<(String, bool)> {
        self.board.as_ref().map(|b| b.leds()).unwrap_or_default()
    }

    /// Press/release a board button; the button's net drives a chip GPIO pin
    /// and may raise its scripted IRQ.
    pub fn board_set_button(&mut self, name: &str, pressed: bool) -> Result<(), String> {
        let (port, bit, default_irq, default_level) = self
            .board
            .as_mut()
            .and_then(|b| b.set_button(name, pressed))
            .ok_or_else(|| format!("button `{name}` not connected on board"))?;
        let (level, mut irq) = self
            .script
            .as_ref()
            .and_then(|s| s.comp_button(name, pressed))
            .unwrap_or((default_level, default_irq));
        if irq == 0 {
            irq = self
                .board
                .as_ref()
                .and_then(|b| b.irq_for_source(name))
                .unwrap_or(0);
        }
        if let Some(on) = self.script.as_ref().and_then(|s| s.comp_state(name)) {
            if let Some(b) = self.board.as_mut() {
                b.set_component_state(name, on);
            }
        }
        if !port.is_empty() {
            self.set_pin_level(&port, bit, level);
            // Button nets drive the input latch; notify EXTI explicitly so a
            // press from the reset state still produces its first edge.
            if self.kind_index("exti").is_some() {
                self.notify_exti(&port, bit, level);
            }
        }
        // Boards without EXTI keep the legacy direct button -> PFIC route.
        if irq != 0 && self.kind_index("exti").is_none() {
            self.pending.insert(irq);
        }
        Ok(())
    }

    fn set_pin_level(&mut self, port: &str, bit: u32, level: bool) {
        let Some((pi, idx)) = self.gpio_port(port) else { return };
        if let PeriState::Gpio(g) = &mut self.states[pi] {
            if bit < 32 {
                let mask = 1 << bit;
                if level { g[idx].inn |= mask; } else { g[idx].inn &= !mask; }
            }
        }
    }

    /// Drive every endpoint on a GPIO net: board components (LEDs with
    /// active-low inversion) and peer chip pins joined by a jumper.
    fn drive_pin_net(&mut self, port: &str, bit: u32, level: bool) {
        let names = self
            .board
            .as_ref()
            .map(|b| b.components_on_pin(port, bit))
            .unwrap_or_default();
        for name in names {
            let handled = self
                .script
                .as_ref()
                .map_or(false, |s| s.comp_gpio(&name, level));
            if handled {
                let state = self.script.as_ref().and_then(|s| s.comp_state(&name));
                if let (Some(b), Some(on)) = (self.board.as_mut(), state) {
                    b.set_component_state(&name, on);
                }
            } else if let Some(board) = &mut self.board {
                board.set_led(&name, level);
            }
        }
        let peers = self
            .board
            .as_ref()
            .map(|b| b.pins_on_pin(port, bit))
            .unwrap_or_default();
        for (peer_port, peer_bit) in peers {
            self.set_pin_level(&peer_port, peer_bit, level);
        }
    }

    fn gpio_port(&self, port: &str) -> Option<(usize, usize)> {
        self.def.peripherals.iter().enumerate().find_map(|(i, p)| {
            if p.kind != "gpio" {
                return None;
            }
            p.ports.iter().position(|x| x == port).map(|idx| (i, idx))
        })
    }

    /// (peripheral index, store index, offset, writable)
    fn region(&self, addr: u64) -> Option<(usize, usize, bool)> {
        self.def.regions.iter().find_map(|r| {
            if addr >= r.base && addr < r.base + r.size {
                Some((r.store, (addr - r.base) as usize, r.writable))
            } else {
                None
            }
        })
    }

    fn peri_at(&self, kind: &str, addr: u64) -> Option<(usize, u64)> {
        self.def.peripherals.iter().enumerate().find_map(|(i, p)| {
            if p.kind == kind && addr >= p.base && addr < p.base + p.size {
                Some((i, addr - p.base))
            } else {
                None
            }
        })
    }

    fn kind_index(&self, kind: &str) -> Option<usize> {
        self.def
            .peripherals
            .iter()
            .position(|p| p.kind == kind)
    }

    /// Any peripheral window owning `addr`, regardless of its kind.
    fn peri_owner(&self, addr: u64) -> Option<(usize, u64)> {
        self.def.peripherals.iter().enumerate().find_map(|(i, p)| {
            if addr >= p.base && addr < p.base + p.size {
                Some((i, addr - p.base))
            } else {
                None
            }
        })
    }

    /// Guest read entry point: memory regions first, then MMIO.
    pub fn read(&mut self, width: usize, addr: u64) -> Option<Result<u64, u64>> {
        if let Some((store, off, _)) = self.region(addr) {
            if off + width > self.stores[store].len() {
                return Some(Err(addr));
            }
            let mut v = 0u64;
            for k in 0..width {
                v |= (self.stores[store][off + k] as u64) << (8 * k);
            }
            return Some(Ok(v));
        }
        self.mmio_read(addr, width, 0)
    }

    /// Guest write entry point.
    pub fn write(&mut self, width: usize, addr: u64, value: u64) -> Option<Result<(), u64>> {
        if let Some((store, off, writable)) = self.region(addr) {
            if off + width > self.stores[store].len() || !writable {
                return Some(Err(addr));
            }
            for k in 0..width {
                self.stores[store][off + k] = (value >> (8 * k)) as u8;
            }
            return Some(Ok(()));
        }
        self.mmio_write(addr, width, value, 0)
    }

    pub fn mmio_read(&mut self, addr: u64, width: usize, instret: u64) -> Option<Result<u64, u64>> {
        // Script-defined behaviour takes priority over the generic models.
        if let Some((pi, off)) = self.peri_owner(addr) {
            let name = self.def.peripherals[pi].name.clone();
            if let Some(v) = self.script.as_ref().and_then(|s| s.peri_read(&name, off, width)) {
                return Some(Ok(v));
            }
        }
        if let Some(v) = self.read_gpio(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_uart(addr, instret) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_pfic(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_systick(addr) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_rcc(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_exti(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_timer(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_dma(addr, width) {
            return Some(Ok(v));
        }
        if let Some((pi, off)) = self.peri_at("rom", addr) {
            let word = off & !3;
            let val = self.def.peripherals[pi]
                .words
                .iter()
                .find(|(o, _)| *o == word)
                .map(|(_, v)| *v)
                .unwrap_or(0);
            let shift = ((off & 3) * 8) as u32;
            let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
            return Some(Ok(((val >> shift) & mask) as u64));
        }
        if self.peri_at("null", addr).is_some() {
            return Some(Ok(0));
        }
        if self.is_mmio(addr) {
            self.warn(addr, instret, false);
            return Some(Ok(0));
        }
        None
    }

    pub fn mmio_write(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> Option<Result<(), u64>> {
        // Script-defined behaviour takes priority over the generic models.
        if let Some((pi, off)) = self.peri_owner(addr) {
            let name = self.def.peripherals[pi].name.clone();
            let handled = self.script.as_ref().map_or(false, |s| s.peri_write(&name, off, width, value));
            if handled {
                return Some(Ok(()));
            }
        }
        if self.write_gpio(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_uart(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_pfic(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_systick(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_rcc(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_exti(addr, width, value) {
            return Some(Ok(()));
        }
        if self.write_timer(addr, width, value) {
            return Some(Ok(()));
        }
        if self.write_dma(addr, width, value) {
            return Some(Ok(()));
        }
        if self.peri_at("rom", addr).is_some() || self.peri_at("null", addr).is_some() {
            return Some(Ok(())); // ROM ignores writes
        }
        if self.is_mmio(addr) {
            self.warn(addr, instret, true);
            return Some(Ok(()));
        }
        None
    }

    fn is_mmio(&self, addr: u64) -> bool {
        self.def
            .peripherals
            .iter()
            .any(|p| addr >= p.base && addr < p.base + p.size)
    }

    fn warn(&mut self, addr: u64, instret: u64, write: bool) {
        let slot = ((addr >> 16) & 3) as usize;
        if instret.saturating_sub(self.last_warn[slot]) >= WARN_INTERVAL {
            self.last_warn[slot] = instret;
            eprintln!(
                "chip: {} unimplemented MMIO at 0x{:08X} (instret={})",
                if write { "write" } else { "read" }, addr, instret
            );
        }
    }

    // ------------------------------------------------------------------ EXTI
    fn read_exti(&self, addr: u64, width: usize) -> Option<u64> {
        let (pi, off) = self.peri_at("exti", addr)?;
        let PeriState::Exti(e) = &self.states[pi] else { return Some(0) };
        let base = off & !3;
        let byte = (off & 3) as u32;
        let word = match base {
            0x08..=0x14 => e.afio_exticr[((base - 0x08) / 4) as usize] as u32,
            0x400 => e.imr,
            0x404 => e.rtsr,
            0x408 => e.ftsr,
            0x414 => e.pr,
            _ => 0,
        };
        let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        Some(((word >> (byte * 8)) & mask) as u64)
    }

    fn write_exti(&mut self, addr: u64, width: usize, value: u64) -> bool {
        let Some((pi, off)) = self.peri_at("exti", addr) else { return false };
        let base = off & !3;
        let byte = (off & 3) as u32;
        let width_mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        let v = ((value & width_mask) << (byte * 8)) as u32;
        let shift_mask = (width_mask as u32) << (byte * 8);
        if let PeriState::Exti(e) = &mut self.states[pi] {
            match base {
                0x08..=0x14 => {
                    let idx = ((base - 0x08) / 4) as usize;
                    e.afio_exticr[idx] = v as u8;
                }
                0x400 => e.imr = (e.imr & !shift_mask) | v,
                0x404 => e.rtsr = (e.rtsr & !shift_mask) | v,
                0x408 => e.ftsr = (e.ftsr & !shift_mask) | v,
                0x414 => e.pr &= !v, // writing 1 clears the pending bit
                _ => {}
            }
        }
        true
    }

    /// Feed a GPIO level change into EXTI. The AFIO selection decides which
    /// pin owns a line; IMR/RTSR/FTSR decide whether it raises an IRQ.
    fn notify_exti(&mut self, port: &str, bit: u32, level: bool) {
        if bit >= 32 { return; }
        let port_idx = match port {
            "A" => 0u32, "B" => 1, "C" => 2, "D" => 3, "E" => 4, _ => return,
        };
        let irq = {
            let Some(pi) = self.kind_index("exti") else { return };
            let base_irq = self.def.peripherals[pi].irq;
            let PeriState::Exti(e) = &mut self.states[pi] else { return };
            let selected = (e.afio_exticr[(bit / 4) as usize] >> ((bit % 4) * 4)) & 0xF;
            if u32::from(selected) != port_idx { return; }
            let mask = 1u32 << bit;
            let old = e.level & mask != 0;
            if old == level { return; }
            if level { e.level |= mask; } else { e.level &= !mask; }
            let edge = if e.rtsr & mask != 0 || e.ftsr & mask != 0 {
                (level && e.rtsr & mask != 0) || (!level && e.ftsr & mask != 0)
            } else {
                true
            };
            if edge && e.imr & mask != 0 {
                e.pr |= mask;
                Some(base_irq + bit)
            } else {
                None
            }
        };
        if let Some(irq) = irq { self.pending.insert(irq); }
    }

    // ----------------------------------------------------------------- Timer
    fn read_timer(&self, addr: u64, width: usize) -> Option<u64> {
        let (_, off) = self.peri_at("timer", addr)?;
        let pi = self.peri_at("timer", addr)?.0;
        let PeriState::Timer(t) = &self.states[pi] else { return Some(0) };
        let base = off & !3;
        let byte = (off & 3) as u32;
        let word = match base {
            0x00 => t.cr1,
            0x0C => t.dier,
            0x10 => t.sr,
            0x24 => t.cnt,
            0x28 => t.psc,
            0x2C => t.arr,
            0x30 => t.rcr,
            0x34..=0x40 => t.ccr[((base - 0x34) / 4) as usize],
            _ => 0,
        };
        let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        Some(((word >> (byte * 8)) & mask) as u64)
    }

    fn write_timer(&mut self, addr: u64, width: usize, value: u64) -> bool {
        let Some((pi, off)) = self.peri_at("timer", addr) else { return false };
        let base = off & !3;
        let byte = (off & 3) as u32;
        let width_mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        let v = ((value & width_mask) << (byte * 8)) as u32;
        let shift_mask = (width_mask as u32) << (byte * 8);
        if let PeriState::Timer(t) = &mut self.states[pi] {
            let set = |reg: &mut u32| *reg = (*reg & !shift_mask) | v;
            match base {
                0x00 => set(&mut t.cr1),
                0x0C => set(&mut t.dier),
                0x10 => t.sr &= !v,
                0x24 => t.cnt = v,
                0x28 => set(&mut t.psc),
                0x2C => set(&mut t.arr),
                0x30 => set(&mut t.rcr),
                0x34..=0x40 => set(&mut t.ccr[((base - 0x34) / 4) as usize]),
                0x14 => { t.cnt = 0; t.sr &= !1; } // EGR.UG
                _ => {}
            }
        }
        true
    }

    /// Advance timer counters. One instruction is one timer tick; the model is
    /// intentionally functional, not cycle-accurate.
    fn tick_timers(&mut self) -> Option<u32> {
        for pi in 0..self.states.len() {
            if self.def.peripherals[pi].kind != "timer" { continue; }
            let irq = self.def.peripherals[pi].irq;
            let fire = if let PeriState::Timer(t) = &mut self.states[pi] {
                if t.cr1 & 1 == 0 { continue; }
                t.cnt = t.cnt.wrapping_add(1);
                if t.cnt > t.arr {
                    t.cnt = 0;
                    t.sr |= 1;
                    t.dier & 1 != 0
                } else {
                    false
                }
            } else { false };
            if fire { return Some(irq); }
        }
        None
    }

    // ------------------------------------------------------------------- DMA
    fn dma_channel_at(off: u64) -> Option<(usize, u64)> {
        for i in 0..7 {
            let base = 0x08 + 0x14 * i as u64;
            if off >= base && off < base + 0x14 {
                return Some((i, off - base));
            }
        }
        None
    }

    fn read_dma(&self, addr: u64, width: usize) -> Option<u64> {
        let (_, off) = self.peri_at("dma", addr)?;
        let pi = self.peri_at("dma", addr)?.0;
        let PeriState::Dma(d) = &self.states[pi] else { return Some(0) };
        let mask: u64 = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        let word = match off {
            0x00..=0x03 => d.isr,
            0x04..=0x07 => 0,
            off => {
                let (i, reg) = Self::dma_channel_at(off)?;
                let c = &d.ch[i];
                match reg {
                    0x00 => c.ccr,
                    0x04 => c.cndtr,
                    0x08 => c.cpar,
                    0x0C => c.cmar,
                    _ => 0,
                }
            }
        };
        let byte = (off & 3) as u32;
        Some(((word >> (byte * 8)) & mask as u32) as u64)
    }

    fn write_dma(&mut self, addr: u64, width: usize, value: u64) -> bool {
        let Some((pi, off)) = self.peri_at("dma", addr) else { return false };
        let width_mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        let v = (value & width_mask) as u32;
        if let PeriState::Dma(d) = &mut self.states[pi] {
            if off == 0x04 {
                d.isr &= !v;
                return true;
            }
            let Some((i, reg)) = Self::dma_channel_at(off) else { return true };
            let c = &mut d.ch[i];
            let shift_mask = (width_mask as u32) << ((off & 3) as u32 * 8);
            let shifted = (v as u64) << ((off & 3) as u32 * 8);
            match reg {
                0x00 => c.ccr = (c.ccr & !shift_mask) | shifted as u32,
                0x04 => c.cndtr = (c.cndtr & !shift_mask) | shifted as u32,
                0x08 => c.cpar = (c.cpar & !shift_mask) | shifted as u32,
                0x0C => c.cmar = (c.cmar & !shift_mask) | shifted as u32,
                _ => {}
            }
        }
        true
    }

    /// Functional DMA: one beat per instruction. Enough for the official
    /// MEM2MEM / USART DMA examples; no bus arbitration or burst timing.
    fn tick_dma(&mut self) -> Option<u32> {
        let Some(pi) = self.kind_index("dma") else { return None };
        let base_irq = self.def.peripherals[pi].irq;
        let snapshot = match &self.states[pi] {
            PeriState::Dma(d) => d.clone(),
            _ => return None,
        };
        let mut updates = Vec::new();
        for (i, c) in snapshot.ch.iter().enumerate() {
            if c.ccr & 1 == 0 || c.cndtr == 0 { continue; }
            let psize = match (c.ccr >> 8) & 3 { 0 => 1, 1 => 2, 2 => 4, _ => 4 };
            let msize = match (c.ccr >> 10) & 3 { 0 => 1, 1 => 2, 2 => 4, _ => 4 };
            let size = psize.min(msize);
            let (src, dst) = if c.ccr & (1 << 4) != 0 {
                (c.cmar as u64, c.cpar as u64)
            } else {
                (c.cpar as u64, c.cmar as u64)
            };
            let mut bytes = Vec::with_capacity(size);
            for k in 0..size {
                let b = self.read(1, src + k as u64)
                    .and_then(|r| r.ok()).unwrap_or(0) as u8;
                bytes.push(b);
            }
            for (k, b) in bytes.iter().enumerate() {
                let _ = self.write(1, dst + k as u64, *b as u64);
            }
            let mut next = c.clone();
            next.cndtr -= 1;
            if c.ccr & (1 << 6) != 0 { next.cpar = c.cpar.wrapping_add(size as u32); }
            if c.ccr & (1 << 7) != 0 { next.cmar = c.cmar.wrapping_add(size as u32); }
            updates.push((i, next));
        }
        let mut fire = None;
        if let PeriState::Dma(d) = &mut self.states[pi] {
            for (i, next) in updates {
                let done = next.cndtr == 0 && d.ch[i].cndtr != 0;
                d.ch[i] = next;
                if done {
                    d.isr |= 1 << (4 * i + 1); // TC flag
                    if fire.is_none() && d.ch[i].ccr & (1 << 1) != 0 {
                        fire = Some(base_irq + i as u32);
                    }
                }
            }
        }
        fire
    }

    // ------------------------------------------------------------------ GPIO
    fn gpio_at(&self, addr: u64) -> Option<(usize, usize, usize)> {
        for (i, p) in self.def.peripherals.iter().enumerate() {
            if p.kind != "gpio" {
                continue;
            }
            let span = p.stride * p.ports.len().max(1) as u64;
            if addr >= p.base && addr < p.base + span {
                let rel = addr - p.base;
                return Some((i, (rel / p.stride) as usize, (rel % p.stride) as usize));
            }
        }
        None
    }

    fn read_gpio(&self, addr: u64, width: usize) -> Option<u64> {
        let (pi, idx, off) = self.gpio_at(addr)?;
        let reg = off & !3;
        let shift = ((off & 3) * 8) as u32;
        let PeriState::Gpio(g) = &self.states[pi] else { return None };
        let word = match reg {
            0x00 => g[idx].cfg[0] as u64,
            0x04 => g[idx].cfg[1] as u64,
            0x08 => g[idx].inn as u64,
            0x0C => g[idx].out as u64,
            0x18 => g[idx].lock as u64,
            _ => 0,
        };
        let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        Some(((word >> shift) & mask) as u64)
    }

    fn write_gpio(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let Some((pi, idx, off)) = self.gpio_at(addr) else { return false };
        let reg = off & !3;
        let byte = (off & 3) as u32;
        let current = match &self.states[pi] {
            PeriState::Gpio(g) => match reg {
                0x00 => g[idx].cfg[0], 0x04 => g[idx].cfg[1],
                0x08 => g[idx].inn, 0x0C => g[idx].out, 0x18 => g[idx].lock,
                _ => 0,
            },
            _ => 0,
        };
        let v = if width >= 4 {
            value as u32
        } else {
            let mask = if width == 2 { 0xFFFF } else { 0xFF };
            (current & !(mask << (byte * 8))) | ((value as u32 & mask) << (byte * 8))
        };
        let unknown = !matches!(reg, 0x00 | 0x04 | 0x0C | 0x10 | 0x14 | 0x18);
        let old = match &self.states[pi] { PeriState::Gpio(g) => g[idx].out, _ => 0 };
        if let PeriState::Gpio(g) = &mut self.states[pi] {
            match reg {
                0x00 => g[idx].cfg[0] = v,
                0x04 => g[idx].cfg[1] = v,
                0x0C => { g[idx].out = v; g[idx].inn = v; }
                0x10 => {
                    let set = v & 0xFFFF;
                    let reset = (v >> 16) & 0xFFFF;
                    g[idx].out = (g[idx].out | set) & !reset;
                    g[idx].inn = g[idx].out;
                }
                0x14 => { g[idx].out &= !(v & 0xFFFF); g[idx].inn = g[idx].out; }
                0x18 => g[idx].lock = v,
                _ => {}
            }
        }
        let new = match &self.states[pi] { PeriState::Gpio(g) => g[idx].out, _ => old };
        if reg == 0x0C || reg == 0x10 || reg == 0x14 {
            let port = self.def.peripherals[pi].ports[idx].clone();
            eprintln!("chip: GPIO{} = 0x{:04X}", port, new & 0xFFFF);
            let changed: Vec<(u32, bool)> = (0..16)
                .filter(|bit| (old ^ new) & (1 << bit) != 0)
                .map(|bit| (bit, new & (1 << bit) != 0))
                .collect();
            for (bit, level) in changed {
                self.drive_pin_net(&port, bit, level);
            }
        }
        if unknown { self.warn(addr, instret, true); }
        true
    }

    // ------------------------------------------------------------------ UART
    fn uart_at(&self, addr: u64) -> Option<(usize, usize)> {
        self.peri_at("uart", addr).map(|(i, off)| (i, off as usize))
    }

    /// Peripheral index -> UART instance index used by netlist endpoints.
    fn uart_instance_index(&self, pi: usize) -> Option<usize> {
        if self.def.peripherals.get(pi)?.kind != "uart" { return None; }
        Some(self.def.peripherals[..pi].iter().filter(|p| p.kind == "uart").count())
    }

    /// UART instance index -> peripheral index.
    fn uart_peripheral_index(&self, instance: usize) -> Option<usize> {
        self.def
            .peripherals
            .iter()
            .enumerate()
            .filter(|(_, p)| p.kind == "uart")
            .nth(instance)
            .map(|(i, _)| i)
    }

    fn read_uart(&mut self, addr: u64, _instret: u64) -> Option<u64> {
        let (pi, off) = self.uart_at(addr)?;
        let PeriState::Uart(u) = &mut self.states[pi] else { return None };
        Some(match off {
            0x00 => {
                let mut s = u.statr | 0x80 | 0x40; // TXE | TC
                if !u.rx.is_empty() { s |= 0x20; } // RXNE
                s as u64
            }
            0x04 => {
                let b = u.rx.pop_front().unwrap_or(0);
                u.statr &= !(1 << 5);
                b as u64
            }
            0x08 => u.brr as u64,
            0x0C => u.cr1 as u64,
            0x10 => u.cr2 as u64,
            0x14 => u.cr3 as u64,
            0x18 => u.gpr as u64,
            _ => 0,
        })
    }

    fn write_uart(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let Some((pi, off)) = self.uart_at(addr) else { return false };
        let reg = off & !3;
        let byte = (off & 3) as u32;
        let v = value as u32;
        if off == 0x04 {
            let b = (v >> (byte * 8)) as u8;
            let (irq, console) = {
                let p = &self.def.peripherals[pi];
                (p.irq, p.console)
            };
            let instance = self.uart_instance_index(pi);
            let mut tx_irq = false;
            if let PeriState::Uart(u) = &mut self.states[pi] {
                u.statr &= !(1 << 6);
                u.statr |= 1 << 6;
                tx_irq = u.cr1 & (1 << 7) != 0;
            }
            self.tx_log.push(b);
            let consumed = instance
                .map_or(false, |i| self.console_tx(i, b));
            if !consumed && console {
                print!("{}", b as char);
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            if tx_irq { self.pending.insert(irq); }

            // Board-level UART wires: TX on this instance feeds RX queues of
            // every uart_rx endpoint joined to the same net (EVT USART2/3).
            let rx_targets = instance
                .and_then(|i| self.board.as_ref().map(|b| b.uart_rx_targets(i)))
                .unwrap_or_default();
            let mut rx_irqs = Vec::new();
            for target in rx_targets {
                let Some(tpi) = self.uart_peripheral_index(target) else { continue };
                let mut fire = false;
                if let PeriState::Uart(tu) = &mut self.states[tpi] {
                    tu.rx.push_back(b);
                    if tu.cr1 & (1 << 5) != 0 { fire = true; }
                }
                if fire { rx_irqs.push(self.def.peripherals[tpi].irq); }
            }
            for rx_irq in rx_irqs { self.pending.insert(rx_irq); }
            let _ = width;
            return true;
        }
        let set = |dst: &mut u32| {
            if width >= 4 { *dst = v; }
            else {
                let mask = if width == 2 { 0xFFFF } else { 0xFF };
                *dst = (*dst & !(mask << (byte * 8))) | ((v & mask) << (byte * 8));
            }
        };
        if let PeriState::Uart(u) = &mut self.states[pi] {
            match reg {
                0x08 => set(&mut u.brr),
                0x0C => set(&mut u.cr1),
                0x10 => set(&mut u.cr2),
                0x14 => set(&mut u.cr3),
                0x18 => set(&mut u.gpr),
                _ => self.warn(addr, instret, true),
            }
        }
        true
    }

    // ------------------------------------------------------------------ PFIC
    fn read_pfic(&self, addr: u64, width: usize) -> Option<u64> {
        let (pi, off) = self.peri_at("pfic", addr)?;
        let PeriState::Pfic(p) = &self.states[pi] else { return None };
        let word = |n: usize| p.iser.get(n).copied().unwrap_or(0);
        let v: u32 = match off {
            0x00..=0x0C => p.icer[(off / 4) as usize],
            0x20..=0x2C => word(((off - 0x20) / 4) as usize),
            0x40 => p.ithresdr,
            0x48 => p.cfgr,
            0x4C => p.gisr,
            0x50 => p.vtfidr,
            0x100..=0x10C => word(((off - 0x100) / 4) as usize),
            0x180..=0x18C => p.icer[((off - 0x180) / 4) as usize],
            0x200..=0x20C => p.ispr[((off - 0x200) / 4) as usize],
            0x280..=0x28C => p.icpr[((off - 0x280) / 4) as usize],
            0x300..=0x30C => {
                let i = off as usize;
                let mut b = [0u8; 4];
                for k in 0..4 { b[k] = p.ipr.get(i * 4 + k).copied().unwrap_or(0); }
                u32::from_le_bytes(b)
            }
            0x400..=0x4FC => p.ipr[(off / 4) as usize] as u32,
            0xD10 => p.sctlr,
            _ => return None,
        };
        let byte = (off & 3) as u32;
        let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        Some(((v >> (byte * 8)) & mask) as u64)
    }

    fn write_pfic(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let Some((pi, off)) = self.peri_at("pfic", addr) else { return false };
        let v = value as u32;
        let mut unknown = false;
        let mut pending_add = Vec::new();
        let mut pending_del = Vec::new();
        if let PeriState::Pfic(p) = &mut self.states[pi] {
            match off {
                0x20..=0x2C => { let n = ((off - 0x20) / 4) as usize; p.iser[n] |= v; }
                0x100..=0x10C => { let n = ((off - 0x100) / 4) as usize; p.iser[n] |= v; }
                0x180..=0x18C => {
                    let n = ((off - 0x180) / 4) as usize;
                    p.icer[n] |= v;
                    p.iser[n] &= !v;
                }
                0x200..=0x20C => {
                    let n = ((off - 0x200) / 4) as usize;
                    p.ispr[n] |= v;
                    for bit in 0..32 {
                        if v & (1 << bit) != 0 { pending_add.push((n as u32) * 32 + bit); }
                    }
                }
                0x280..=0x28C => {
                    let n = ((off - 0x280) / 4) as usize;
                    p.icpr[n] |= v;
                    p.ispr[n] &= !v;
                    for bit in 0..32 {
                        if v & (1 << bit) != 0 { pending_del.push((n as u32) * 32 + bit); }
                    }
                }
                0x300..=0x30C => {
                    let i = off as usize;
                    let b = v.to_le_bytes();
                    for k in 0..4 {
                        if let Some(slot) = p.ipr.get_mut(i * 4 + k) { *slot = b[k]; }
                    }
                }
                0x400..=0x4FC => { let i = (off / 4) as usize; if i < p.ipr.len() { p.ipr[i] = v as u8; } }
                0x40 => p.ithresdr = v,
                0x48 => p.cfgr = v,
                0x4C => p.gisr = v,
                0x50 => p.vtfidr = v,
                0xD10 => p.sctlr = v,
                _ => unknown = true,
            }
        }
        for irq in pending_add { self.pending.insert(irq); }
        for irq in pending_del { self.pending.remove(&irq); }
        if unknown { self.warn(addr, instret, true); }
        let _ = width;
        true
    }

    // -------------------------------------------------------- SysTick / timer
    fn read_systick(&self, addr: u64) -> Option<u64> {
        if let Some((pi, off)) = self.peri_at("systick", addr) {
            let PeriState::SysTick(s) = &self.states[pi] else { return None };
            return Some(match off {
                0x00 => s.ctrl as u64,
                0x04 => s.reload as u64,
                0x08 => s.value as u64,
                0x0C => s.calib as u64,
                _ => 0,
            });
        }
        let (pi, off) = self.peri_at("scnt", addr)?;
        let PeriState::SysCnt(c) = &self.states[pi] else { return None };
        Some(match off {
            0x00 => c.ctrl as u64,
            0x04 => c.status as u64,
            0x08 => c.low as u64,
            0x0C => c.high as u64,
            0x10 => c.cmp_low as u64,
            0x14 => c.cmp_high as u64,
            _ => 0,
        })
    }

    fn write_systick(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let v = value as u32;
        if let Some((pi, off)) = self.peri_at("systick", addr) {
            if let PeriState::SysTick(s) = &mut self.states[pi] {
                match off {
                    0x00 => { s.ctrl = v; if v & 1 != 0 { s.value = s.reload; } }
                    0x04 => s.reload = v & 0x00FF_FFFF,
                    0x08 => s.value = v & 0x00FF_FFFF,
                    0x0C => s.calib = v,
                    _ => self.warn(addr, instret, true),
                }
            }
            let _ = width;
            return true;
        }
        let Some((pi, off)) = self.peri_at("scnt", addr) else { return false };
        if let PeriState::SysCnt(c) = &mut self.states[pi] {
            match off {
                0x00 => c.ctrl = v,
                0x04 => c.status = v & 1, // firmware writes SR=0 to ack
                0x08 => c.low = v,
                0x0C => c.high = v,
                0x10 => c.cmp_low = v,
                0x14 => c.cmp_high = v,
                _ => self.warn(addr, instret, true),
            }
        }
        let _ = width;
        true
    }

    // ------------------------------------------------------------------ RCC
    fn read_rcc(&self, addr: u64, width: usize) -> Option<u64> {
        let (pi, off) = self.peri_at("rcc", addr)?;
        let PeriState::Rcc(r) = &self.states[pi] else { return None };
        let (base, byte) = (off & !3, (off & 3) as u32);
        let v = match base {
            0x00 => {
                let mut v = r.ctlr | 0x02; // HSIRDY
                if v & (1 << 16) != 0 { v |= 1 << 17; }
                if v & (1 << 24) != 0 { v |= 1 << 25; }
                v
            }
            0x04 => { let sw = r.cfgr0 & 3; (r.cfgr0 & !0xC) | (sw << 2) }
            0x08 => r.intr,
            0x14 => r.ahb,
            0x18 => r.apb2,
            0x1C => r.apb1,
            _ => return None,
        };
        let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
        Some(((v >> (byte * 8)) & mask) as u64)
    }

    fn write_rcc(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let Some((pi, off)) = self.peri_at("rcc", addr) else { return false };
        let (base, byte) = (off & !3, (off & 3) as u32);
        let v = value as u32;
        let set = |reg: &mut u32| {
            if width >= 4 { *reg = v; }
            else {
                let mask = if width == 2 { 0xFFFF } else { 0xFF };
                *reg = (*reg & !(mask << (byte * 8))) | ((v & mask) << (byte * 8));
            }
        };
        if let PeriState::Rcc(r) = &mut self.states[pi] {
            match base {
                0x00 => set(&mut r.ctlr),
                0x04 => set(&mut r.cfgr0),
                0x08 => r.intr &= !v,
                0x14 => set(&mut r.ahb),
                0x18 => set(&mut r.apb2),
                0x1C => set(&mut r.apb1),
                _ => {}
            }
        }
        let _ = instret;
        true
    }

    // --------------------------------------------------------------- ticking
    /// Advance counter-based peripherals; returns an IRQn that became pending.
    pub fn tick(&mut self) -> Option<u32> {
        // IRQs raised by component behaviour callbacks are collected here.
        let script_irqs = self.script.as_ref().map(|s| s.drain_irq()).unwrap_or_default();
        for irq in script_irqs {
            self.pending.insert(irq);
        }
        if let Some(pi) = self.kind_index("systick") {
            let irq = self.def.peripherals[pi].irq;
            if let PeriState::SysTick(s) = &mut self.states[pi] {
                if s.ctrl & 1 != 0 && s.reload != 0 {
                    if s.value == 0 {
                        s.value = s.reload;
                        s.ctrl |= 1 << 16;
                        if s.ctrl & 2 != 0 {
                            self.pending.insert(irq);
                            return Some(irq);
                        }
                    } else {
                        s.value -= 1;
                    }
                }
            }
        }
        if let Some(pi) = self.kind_index("scnt") {
            let irq = self.def.peripherals[pi].irq;
            let mut fire = false;
            if let PeriState::SysCnt(c) = &mut self.states[pi] {
                if c.ctrl & 1 != 0 {
                    c.low = c.low.wrapping_add(1);
                    if c.low == 0 { c.high = c.high.wrapping_add(1); }
                    let now = ((c.high as u64) << 32) | c.low as u64;
                    let cmp = ((c.cmp_high as u64) << 32) | c.cmp_low as u64;
                    if cmp != 0 && now >= cmp {
                        c.status |= 1;
                        fire = now == cmp && c.ctrl & 2 != 0;
                    }
                }
            }
            if fire {
                self.pending.insert(irq);
                return Some(irq);
            }
        }
        if let Some(irq) = self.tick_timers() {
            self.pending.insert(irq);
            return Some(irq);
        }
        if let Some(irq) = self.tick_dma() {
            self.pending.insert(irq);
            return Some(irq);
        }
        None
    }

    /// Lowest pending enabled interrupt, or `None`.
    pub fn pending_irq(&self) -> Option<u32> {
        let (pi, p) = self.kind_index("pfic").and_then(|i| match &self.states[i] {
            PeriState::Pfic(p) => Some((i, p)),
            _ => None,
        })?;
        let _ = pi;
        for &irq in &self.pending {
            let word = (irq / 32) as usize;
            if p.iser.get(word).copied().unwrap_or(0) & (1 << (irq % 32)) != 0 {
                return Some(irq);
            }
        }
        None
    }

    pub fn clear_pending(&mut self, irq: u32) {
        self.pending.remove(&irq);
    }

    /// Transmitted bytes from the console UART, for diagnostics/tests.
    pub fn tx_bytes(&self) -> &[u8] {
        &self.tx_log
    }
}
