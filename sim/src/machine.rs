//! Host-side architectural state + the bridge that embeds `kernel/rv32imac.lua`.
//!
//! The Lua kernel owns fetch / decode / execute. This module owns every bit of
//! architectural state the kernel touches through host-injected globals:
//! `X` (register file, a Lua table), `pc`, `Mem`, `Csr`, `raise`, `set_pc`,
//! `mret`, `wfi`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use mlua::{Function, Lua, Result as LuaResult, Table, Value};

pub const M32: u32 = 0xFFFF_FFFF;
pub const M64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const XLEN32: u8 = 32;
pub const XLEN64: u8 = 64;

pub const CAUSE_MISALIGNED_FETCH: u32 = 0;
pub const CAUSE_ILLEGAL: u32 = 2;
pub const CAUSE_ACCESS_LOAD: u32 = 5;
pub const CAUSE_ACCESS_STORE: u32 = 7;

pub const CSR_MSTATUS: u16 = 0x300;
pub const CSR_MISA: u16 = 0x301;
pub const CSR_MIE: u16 = 0x304;
pub const CSR_MTVEC: u16 = 0x305;
pub const CSR_MSCRATCH: u16 = 0x340;
pub const CSR_MEPC: u16 = 0x341;
pub const CSR_MCAUSE: u16 = 0x342;
pub const CSR_MTVAL: u16 = 0x343;
pub const CSR_MIP: u16 = 0x344;
pub const CSR_HARTID: u16 = 0xF14;

// riscv-angel legacy privileged CSRs (old pre-ratification draft).
const L_STATUS: u16 = 0x50A;
const L_EPC: u16 = 0x502;
const L_BADVADDR: u16 = 0x503;
const L_PTBR: u16 = 0x504;
const L_COUNT: u16 = 0x506;
const L_COMPARE: u16 = 0x507;
const L_EVEC: u16 = 0x508;
const L_CAUSE: u16 = 0x509;
const L_FATC: u16 = 0x50D;
const L_TOHOST: u16 = 0x51E;
const L_FROMHOST: u16 = 0x51F;

// HTIF packet layout: dev in [63:56], cmd in [55:48], payload in [47:0].
const L_HTIF_DEV_SHIFT: u32 = 56;
const L_HTIF_CMD_SHIFT: u32 = 48;
const L_HTIF_DEV_CONSOLE: u64 = 1;
const L_HTIF_CMD_WRITE: u64 = 0x01;
const L_HTIF_CMD_IDENTITY: u64 = 0xFF;

const SR_S: u64 = 1 << 0;
const SR_PS: u64 = 1 << 1;
const SR_EI: u64 = 1 << 2;
const SR_PEI: u64 = 1 << 3;
const SR_U64: u64 = 1 << 5;
const SR_S64: u64 = 1 << 6;
const SR_VM: u64 = 1 << 7;
const SR_TIMER_IE: u64 = 1 << 23; // (STATUS >> 16) & 0x80
const SR_TIMER_IP: u64 = 1 << 31;

const LEGACY_TLB_SIZE: usize = 1 << 19;
const LEGACY_PTE_V: u64 = 1 << 0;
const LEGACY_PTE_T: u64 = 1 << 1;
const LEGACY_PTE_UR: u64 = 1 << 3;
const LEGACY_PTE_UW: u64 = 1 << 4;
const LEGACY_PTE_UX: u64 = 1 << 5;
const LEGACY_PTE_SR: u64 = 1 << 6;
const LEGACY_PTE_SW: u64 = 1 << 7;
const LEGACY_PTE_SX: u64 = 1 << 8;

const LEGACY_CAUSE_INSTR_FAULT: u64 = 1;
const LEGACY_CAUSE_ILLEGAL: u64 = 2;
const LEGACY_CAUSE_LOAD_FAULT: u64 = 10;
const LEGACY_CAUSE_STORE_FAULT: u64 = 11;
const LEGACY_CAUSE_TIMER: u64 = 0x8000_0000_0000_0007;

const CSR_CYCLE: u16 = 0xC00;
const CSR_TIME: u16 = 0xC01;
const CSR_INSTRET: u16 = 0xC02;
const CSR_CYCLEH: u16 = 0xC80;
const CSR_TIMEH: u16 = 0xC81;
const CSR_INSTRETH: u16 = 0xC82;

const MSTATUS_MIE: u64 = 1 << 3;
const MSTATUS_MPIE: u64 = 1 << 7;
const MSTATUS_MPP: u64 = 3 << 11;

#[derive(Clone, Copy)]
enum Access {
    Exec,
    Load,
    Store,
}

/// State shared between the Rust driver and the Lua callbacks.
pub struct Inner {
    pub mem: Vec<u8>,
    pub csr: HashMap<u16, u64>,
    pub priv_mode: u64,
    pub xlen: u8,
    pub legacy: bool,
    pub instret: u64,
    pub cycle: u64,
    /// Pending trap: (cause, tval). Set by `raise` / faulting bus access.
    pub trap: Option<(u64, u64)>,
    tlb: Vec<u32>,
    tlb_tag: Vec<u64>,
    itlb: [u32; 4],
    itlb_tag: [u64; 4],
}

impl Inner {
    fn new(mem_size: usize, xlen: u8) -> Self {
        let mut inner = Inner {
            mem: vec![0u8; mem_size],
            csr: HashMap::new(),
            priv_mode: 3,
            xlen,
            legacy: false,
            instret: 0,
            cycle: 0,
            trap: None,
            tlb: vec![0; LEGACY_TLB_SIZE],
            tlb_tag: vec![u64::MAX; LEGACY_TLB_SIZE],
            itlb: [0; 4],
            itlb_tag: [u64::MAX; 4],
        };
        inner.set_misa();
        for reg in [
            CSR_MSTATUS, CSR_MIE, CSR_MTVEC, CSR_MSCRATCH, CSR_MEPC, CSR_MCAUSE, CSR_MTVAL,
            CSR_MIP, CSR_HARTID,
            0x500, 0x501, L_EPC, L_BADVADDR, L_PTBR, 0x505, L_COUNT, L_COMPARE,
            L_EVEC, L_CAUSE, L_STATUS, 0x50B, 0x50C, L_FATC, 0x50E, 0x50F,
            0x51C, 0x51D, L_TOHOST, L_FROMHOST,
        ] {
            inner.csr.insert(reg, 0);
        }
        // riscv-angel boots in supervisor mode with 64-bit U/S state and
        // exceptions disabled (STATUS.S | STATUS.U64 | STATUS.S64).
        inner.csr.insert(L_STATUS, SR_S | SR_U64 | SR_S64);
        inner
    }

    fn mask(&self) -> u64 {
        if self.xlen == XLEN64 { M64 } else { M32 as u64 }
    }

    fn set_misa(&mut self) {
        let mxl = if self.xlen == XLEN64 {
            0x8000_0000_0000_0000
        } else {
            0x4000_0000
        };
        let ext = (1u64 << 8) | (1 << 12) | (1 << 2) | (1 << 11); // I/M/A/C
        self.csr.insert(CSR_MISA, mxl | ext);
    }

    pub fn set_xlen(&mut self, xlen: u8) {
        self.xlen = if xlen == XLEN64 { XLEN64 } else { XLEN32 };
        self.set_misa();
    }

    pub fn set_legacy(&mut self, legacy: bool) {
        self.legacy = legacy;
        self.flush_tlb();
    }

    fn flush_tlb(&mut self) {
        self.tlb.fill(0);
        self.tlb_tag.fill(u64::MAX);
        self.itlb = [0; 4];
        self.itlb_tag = [u64::MAX; 4];
    }

    fn csr_get(&self, n: u16) -> u64 {
        *self.csr.get(&n).unwrap_or(&0)
    }

    pub fn csr_read(&self, n: u16) -> std::result::Result<u64, u64> {
        let m = self.mask();
        match n {
            CSR_CYCLE | CSR_INSTRET => Ok(self.instret as u64 & m),
            CSR_TIME => Ok(self.cycle as u64 & m),
            CSR_CYCLEH | CSR_INSTRETH => Ok((self.instret >> 32) as u64 & m),
            CSR_TIMEH => Ok((self.cycle >> 32) as u64 & m),
            _ => self.csr.get(&n).copied().map(|v| v & m).ok_or(n as u64),
        }
    }

    fn legacy_htif(&mut self, v: u64) {
        if v == 0 {
            return;
        }
        let device = (v >> 56) & 0xFF;
        let cmd = (v >> 48) & 0xFF;
        let payload = v & 0x0000_FFFF_FFFF_FFFF;
        match cmd {
            L_HTIF_CMD_WRITE if device == L_HTIF_DEV_CONSOLE => {
                let ch = (payload & 0xFF) as u8 as char;
                print!("{ch}");
                let _ = std::io::stdout().flush();
            }
            L_HTIF_CMD_IDENTITY => self.legacy_htif_identity(device, payload),
            _ => {}
        }
    }

    /// Answer `HTIF_CMD_IDENTITY`: `payload` packs the guest physical address of
    /// the identity buffer in bits 47:8 and its capacity in bits 7:0. The host
    /// writes the device's identity string there and raises `FROMHOST` so the
    /// guest stops spinning in `htif_fromhost()`.
    fn legacy_htif_identity(&mut self, device: u64, payload: u64) {
        let addr = payload >> 8;
        let capacity = (payload & 0xFF) as usize;
        if capacity == 0 {
            return;
        }
        let id: &[u8] = match device {
            L_HTIF_DEV_CONSOLE => b"bcd",
            _ => b"",
        };
        // Keep one byte for the NUL terminator the kernel expects.
        let n = id.len().min(capacity - 1);
        for (i, byte) in id.iter().take(n).enumerate() {
            let _ = self.mem_write_raw(1, addr + i as u64, *byte as u64);
        }
        // Absent devices must read back as an empty string, not stale stack data.
        let _ = self.mem_write_raw(1, addr + n as u64, 0);
        let response = (device << L_HTIF_DEV_SHIFT) | (L_HTIF_CMD_IDENTITY << L_HTIF_CMD_SHIFT);
        self.csr.insert(L_FROMHOST, response);
    }

    pub fn csr_write(&mut self, n: u16, v: u64) -> std::result::Result<(), u64> {
        if matches!(
            n,
            CSR_CYCLE
                | CSR_TIME
                | CSR_INSTRET
                | CSR_CYCLEH
                | CSR_TIMEH
                | CSR_INSTRETH
                | CSR_HARTID
                | CSR_MISA
        ) {
            return Err(n as u64);
        }
        if !self.csr.contains_key(&n) {
            return Err(n as u64);
        }
        let m = self.mask();
        let mut v = v & m;
        match n {
            CSR_MSTATUS => {
                let writable = MSTATUS_MIE | MSTATUS_MPIE | MSTATUS_MPP;
                let cur = self.csr_get(n);
                v = (cur & !writable & m) | (v & writable);
            }
            CSR_MEPC | CSR_MTVEC => v &= !3, // IALIGN: bodies are 2-byte aligned
            CSR_MCAUSE => {}
            L_STATUS if self.legacy => v = (v | SR_U64 | SR_S64) & M32 as u64,
            L_PTBR | L_FATC if self.legacy => self.flush_tlb(),
            L_COMPARE if self.legacy => {
                let s = self.csr_get(L_STATUS) & !SR_TIMER_IP;
                self.csr.insert(L_STATUS, s & M32 as u64);
            }
            L_TOHOST if self.legacy => {
                self.legacy_htif(v);
                v = 0; // host clears TOHOST after servicing it
            }
            _ => {}
        }
        self.csr.insert(n, v & m);
        Ok(())
    }

    fn mem_read_raw(&self, width: usize, addr: u64) -> std::result::Result<u64, u64> {
        let a = addr as usize;
        if a.checked_add(width).map_or(true, |end| end > self.mem.len()) {
            return Err(addr);
        }
        let mut v = 0u64;
        for k in 0..width {
            v |= (self.mem[a + k] as u64) << (8 * k);
        }
        Ok(v)
    }

    fn mem_write_raw(&mut self, width: usize, addr: u64, value: u64) -> std::result::Result<(), u64> {
        let a = addr as usize;
        if a.checked_add(width).map_or(true, |end| end > self.mem.len()) {
            return Err(addr);
        }
        for k in 0..width {
            self.mem[a + k] = (value >> (8 * k)) as u8;
        }
        Ok(())
    }

    fn access_cause(&self, access: Access) -> u64 {
        if self.legacy {
            match access {
                Access::Exec => LEGACY_CAUSE_INSTR_FAULT,
                Access::Load => LEGACY_CAUSE_LOAD_FAULT,
                Access::Store => LEGACY_CAUSE_STORE_FAULT,
            }
        } else {
            match access {
                Access::Exec => CAUSE_ACCESS_LOAD as u64,
                Access::Load => CAUSE_ACCESS_LOAD as u64,
                Access::Store => CAUSE_ACCESS_STORE as u64,
            }
        }
    }

    fn legacy_walk(&mut self, vaddr: u64) -> u64 {
        let mut base = self.csr_get(L_PTBR) & 0xFFFF_E000;
        let vpn = vaddr >> 13;
        for level in 0..3 {
            let shift = 33 - 10 * level;
            let index = ((vaddr >> shift) & 0x3FF) as u64;
            let pte = match self.mem_read_raw(8, base + index * 8) {
                Ok(v) => v as u32,
                Err(_) => return 0,
            } as u64;
            if pte & LEGACY_PTE_V == 0 {
                return 0;
            }
            if pte & LEGACY_PTE_T != 0 {
                base = pte & 0xFFFF_E000;
            } else {
                let fill = match level {
                    0 => vpn & 0xFFFFF,
                    1 => vpn & 0x3FF,
                    _ => 0,
                };
                return (pte | (fill << 13)) & 0xFFFF_FFFF;
            }
        }
        0
    }

    fn translate(&mut self, addr: u64, access: Access) -> std::result::Result<u64, u64> {
        let cause = self.access_cause(access);
        if !self.legacy || self.csr_get(L_STATUS) & SR_VM == 0 {
            return Ok(addr & M32 as u64);
        }
        let vaddr = addr & M64;
        // riscv-angel keys both TLBs by the low 32-bit VPN and ignores any
        // garbage above bit 31. The page-table walk itself uses full vaddr.
        let vpn32 = ((vaddr as u32) >> 13) as u64;
        let pte = match access {
            Access::Exec => {
                let i = (vpn32 & 3) as usize;
                if self.itlb_tag[i] == vpn32 {
                    self.itlb[i] as u64
                } else {
                    let p = self.legacy_walk(vaddr);
                    if p == 0 {
                        return Err(cause);
                    }
                    self.itlb[i] = p as u32;
                    self.itlb_tag[i] = vpn32;
                    p
                }
            }
            Access::Load | Access::Store => {
                let i = (vpn32 & (LEGACY_TLB_SIZE as u64 - 1)) as usize;
                if self.tlb_tag[i] == vpn32 {
                    self.tlb[i] as u64
                } else {
                    let p = self.legacy_walk(vaddr);
                    if p == 0 {
                        return Err(cause);
                    }
                    self.tlb[i] = p as u32;
                    self.tlb_tag[i] = vpn32;
                    p
                }
            }
        };

        let supervisor = self.csr_get(L_STATUS) & SR_S != 0;
        let required = match (access, supervisor) {
            (Access::Exec, true) => LEGACY_PTE_SX,
            (Access::Exec, false) => LEGACY_PTE_UX,
            (Access::Load, true) => LEGACY_PTE_SR,
            (Access::Load, false) => LEGACY_PTE_UR,
            (Access::Store, true) => LEGACY_PTE_SW,
            (Access::Store, false) => LEGACY_PTE_UW,
        };
        if pte & required == 0 {
            return Err(cause);
        }
        Ok(((pte & 0xFFFF_E000) | (vaddr & 0x1FFF)) & M32 as u64)
    }

    fn mem_read(&mut self, width: usize, addr: u64, access: Access) -> std::result::Result<u64, u64> {
        let cause = self.access_cause(access);
        let pa = self.translate(addr, access).map_err(|_| cause)?;
        self.mem_read_raw(width, pa).map_err(|_| cause)
    }

    fn mem_write(&mut self, width: usize, addr: u64, value: u64, access: Access) -> std::result::Result<(), u64> {
        let cause = self.access_cause(access);
        let pa = self.translate(addr, access).map_err(|_| cause)?;
        self.mem_write_raw(width, pa, value).map_err(|_| cause)
    }

    fn tick_timer(&mut self) {
        if !self.legacy {
            return;
        }
        let count = (self.csr_get(L_COUNT) + 1) & M32 as u64;
        self.csr.insert(L_COUNT, count);
        let status = self.csr_get(L_STATUS);
        if count == self.csr_get(L_COMPARE)
            && status & SR_EI != 0
            && status & SR_TIMER_IE != 0
            && self.trap.is_none()
        {
            self.csr.insert(L_STATUS, status | SR_TIMER_IP);
            self.trap = Some((LEGACY_CAUSE_TIMER, 0));
        }
    }

    fn do_mret(&mut self) -> u64 {
        if self.legacy {
            let mut s = self.csr_get(L_STATUS);
            if s & SR_PS != 0 { s |= SR_S } else { s &= !SR_S }
            if s & SR_PEI != 0 { s |= SR_EI } else { s &= !SR_EI }
            self.csr.insert(L_STATUS, s & M32 as u64);
            return self.csr_get(L_EPC) & self.mask();
        }
        let m = self.mask();
        let s = self.csr_get(CSR_MSTATUS);
        let mpp = (s & MSTATUS_MPP) >> 11;
        let target = self.csr_get(CSR_MEPC) & m;
        let mut s2 = (s & !MSTATUS_MIE) | ((s & MSTATUS_MPIE) >> 4);
        s2 &= !MSTATUS_MPP;
        s2 |= MSTATUS_MPIE;
        self.csr.insert(CSR_MSTATUS, s2 & m);
        self.priv_mode = mpp;
        target
    }
}

fn trap_error() -> mlua::Error {
    mlua::Error::RuntimeError("weas:trap".to_string())
}

/// A RISC-V machine whose instruction semantics come from the Lua kernel.
pub struct Machine {
    lua: Lua,
    inner: Rc<RefCell<Inner>>,
    step_fn: Function,
    x: [u64; 32],
    pc: u64,
    xlen: u8,
    legacy: bool,
    pub insn_count: usize,
}

impl Machine {
    pub fn new<P: AsRef<Path>>(kernel_path: P) -> LuaResult<Self> {
        Self::with_mem_size(kernel_path, 1 << 20)
    }

    pub fn with_mem_size<P: AsRef<Path>>(kernel_path: P, mem_size: usize) -> LuaResult<Self> {
        let lua = unsafe { Lua::unsafe_new() };
        let xlen_cell = Rc::new(Cell::new(XLEN32));
        let legacy_cell = Rc::new(Cell::new(false));
        let inner = Rc::new(RefCell::new(Inner::new(mem_size, XLEN32)));
        let g = lua.globals();

        // Register file: X[0..31] as a Lua table (kernel uses X[1..31]).
        let xt = lua.create_table()?;
        for i in 0..32i64 {
            xt.set(i, 0i64)?;
        }
        g.set("X", xt)?;
        g.set("pc", 0i64)?;

        // `profile` carries xlen and ABI from the kernel script.
        {
            let xlen_cell = xlen_cell.clone();
            let legacy_cell = legacy_cell.clone();
            let inner = inner.clone();
            g.set(
                "profile",
                lua.create_function(move |_, t: Table| -> LuaResult<()> {
                    let x: i64 = t.get("xlen").unwrap_or(32);
                    xlen_cell.set(if x == 64 { XLEN64 } else { XLEN32 });
                    let abi: String = t.get("abi").unwrap_or_default();
                    let legacy = abi == "angel";
                    legacy_cell.set(legacy);
                    inner.borrow_mut().set_legacy(legacy);
                    Ok(())
                })?,
            )?;
        }
        g.set(
            "api_version",
            lua.create_function(|_, _v: Value| -> LuaResult<()> { Ok(()) })?,
        )?;

        // raise(cause)
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            g.set(
                "raise",
                lua.create_function(move |_, cause: i64| -> LuaResult<()> {
                    let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                    inner.borrow_mut().trap = Some((cause as u64 & m, 0));
                    Err(trap_error())
                })?,
            )?;
        }

        // set_pc(v)
        {
            let xlen_cell = xlen_cell.clone();
            g.set(
                "set_pc",
                lua.create_function(move |lua, v: i64| -> LuaResult<()> {
                    let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                    lua.globals().set("pc", ((v as u64) & m) as i64)?;
                    Ok(())
                })?,
            )?;
        }

        // mret()
        {
            let inner = inner.clone();
            g.set(
                "mret",
                lua.create_function(move |lua, ()| -> LuaResult<()> {
                    let target = inner.borrow_mut().do_mret();
                    lua.globals().set("pc", target as i64)?;
                    Ok(())
                })?,
            )?;
        }

        // wfi()
        g.set(
            "wfi",
            lua.create_function(|_, ()| -> LuaResult<()> { Ok(()) })?,
        )?;

        // Mem { read(width, addr[, kind]), write(width, addr, value[, kind]) }
        let mem_tbl = lua.create_table()?;
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "read",
                lua.create_function(
                    move |_, (_t, width, addr, kind): (Table, i64, i64, Option<String>)| -> LuaResult<i64> {
                        let access = match kind.as_deref() {
                            Some("exec") => Access::Exec,
                            _ => Access::Load,
                        };
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let a = (addr as u64) & m;
                        match inner.mem_read(width as usize, a, access) {
                            Ok(v) => Ok(v as i64),
                            Err(cause) => {
                                inner.trap = Some((cause, a));
                                Err(trap_error())
                            }
                        }
                    },
                )?,
            )?;
        }
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "words64",
                lua.create_function(
                    move |_, (_t, addr): (Table, i64)| -> LuaResult<(i64, i64)> {
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let a = (addr as u64) & m;
                        match inner.mem_read(8, a, Access::Load) {
                            Ok(v) => Ok(((v & 0xFFFF_FFFF) as i64, ((v >> 32) & 0xFFFF_FFFF) as i64)),
                            Err(cause) => {
                                inner.trap = Some((cause, a));
                                Err(trap_error())
                            }
                        }
                    },
                )?,
            )?;
        }
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "write64",
                lua.create_function(
                    move |_, (_t, addr, lo, hi): (Table, i64, i64, i64)| -> LuaResult<()> {
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let a = (addr as u64) & m;
                        let v = ((hi as u64) << 32) | (lo as u64 & 0xFFFF_FFFF);
                        match inner.mem_write(8, a, v, Access::Store) {
                            Ok(()) => Ok(()),
                            Err(cause) => {
                                inner.trap = Some((cause, a));
                                Err(trap_error())
                            }
                        }
                    },
                )?,
            )?;
        }
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "write",
                lua.create_function(
                    move |_, (_t, width, addr, value, kind): (Table, i64, i64, i64, Option<String>)| -> LuaResult<()> {
                        let access = match kind.as_deref() {
                            Some("exec") => Access::Exec,
                            _ => Access::Store,
                        };
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let a = (addr as u64) & m;
                        let res = inner.mem_write(width as usize, a, (value as u64) & m, access);
                        match res {
                            Ok(()) => Ok(()),
                            Err(cause) => {
                                inner.trap = Some((cause, a));
                                Err(trap_error())
                            }
                        }
                    },
                )?,
            )?;
        }
        g.set("Mem", mem_tbl)?;

        // Csr { read(n), write(n, v) }
        let csr_tbl = lua.create_table()?;
        {
            let inner = inner.clone();
            csr_tbl.set(
                "read",
                lua.create_function(move |_, (_t, n): (Table, i64)| -> LuaResult<i64> {
                    let mut inner = inner.borrow_mut();
                    let res = inner.csr_read(n as u16);
                    match res {
                        Ok(v) => Ok(v as i64),
                        Err(tval) => {
                            let cause = if inner.legacy {
                                LEGACY_CAUSE_ILLEGAL
                            } else {
                                CAUSE_ILLEGAL as u64
                            };
                            inner.trap = Some((cause, tval));
                            Err(trap_error())
                        }
                    }
                })?,
            )?;
        }
        {
            let inner = inner.clone();
            csr_tbl.set(
                "words64",
                lua.create_function(move |_, (_t, n): (Table, i64)| -> LuaResult<(i64, i64)> {
                    let v = inner.borrow().csr_read(n as u16).unwrap_or(0);
                    Ok(((v & 0xFFFF_FFFF) as i64, ((v >> 32) & 0xFFFF_FFFF) as i64))
                })?,
            )?;
        }
        {
            let inner = inner.clone();
            csr_tbl.set(
                "write",
                lua.create_function(move |_, (_t, n, v, low32): (Table, i64, i64, Option<i64>)| -> LuaResult<()> {
                    let mut raw = v as u64;
                    if n == L_TOHOST as i64 {
                        if let Some(l) = low32 {
                            if raw >= (1u64 << 53) {
                                raw = (raw & !0xFFFF_FFFF) | (l as u64 & 0xFFFF_FFFF);
                            }
                        }
                    }
                    let mut inner = inner.borrow_mut();
                    let res = inner.csr_write(n as u16, raw);
                    match res {
                        Ok(()) => Ok(()),
                        Err(tval) => {
                            let cause = if inner.legacy {
                                LEGACY_CAUSE_ILLEGAL
                            } else {
                                CAUSE_ILLEGAL as u64
                            };
                            inner.trap = Some((cause, tval));
                            Err(trap_error())
                        }
                    }
                })?,
            )?;
        }
        g.set("Csr", csr_tbl)?;

        // Load the Lua kernel. Let `require("kernel.common")` resolve next to
        // the chosen kernel file regardless of the process working directory.
        let package: Table = g.get("package")?;
        let old_path: String = package.get("path").unwrap_or_default();
        let kernel_dir = kernel_path
            .as_ref()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut new_path = kernel_dir.join("?.lua").to_string_lossy().replace('\\', "/");
        new_path.push(';');
        new_path.push_str(&old_path);
        package.set("path", new_path)?;

        let src = std::fs::read_to_string(kernel_path.as_ref())
            .map_err(|e| mlua::Error::RuntimeError(format!("cannot read kernel: {e}")))?;
        lua.load(&src).exec()?;

        let xlen = xlen_cell.get();
        let legacy = legacy_cell.get();
        inner.borrow_mut().set_xlen(xlen);

        let isa_count: Function = g.get("isa_count")?;
        let insn_count: i64 = isa_count.call(())?;
        let step_fn: Function = g.get("step")?;

        Ok(Machine {
            lua,
            inner,
            step_fn,
            x: [0; 32],
            pc: 0,
            xlen,
            legacy,
            insn_count: insn_count as usize,
        })
    }

    // ------------------------------------------------------------ state sync
    fn sync_to_lua(&self) -> LuaResult<()> {
        let g = self.lua.globals();
        g.set("pc", self.pc as i64)?;
        let xt: Table = g.get("X")?;
        let xlo: Option<Table> = g.get("XLO").ok();
        let xhi: Option<Table> = g.get("XHI").ok();
        for i in 0..32 {
            let v = self.x[i];
            xt.set(i as i64, v as i64)?;
            if let (Some(lo), Some(hi)) = (&xlo, &xhi) {
                lo.set(i as i64, (v & 0xFFFF_FFFF) as i64)?;
                hi.set(i as i64, (v >> 32) as i64)?;
            }
        }
        Ok(())
    }

    fn sync_from_lua(&mut self) -> LuaResult<()> {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let g = self.lua.globals();
        let cur_pc: i64 = g.get("pc")?;
        self.pc = (cur_pc as u64) & m;
        let xlo: Option<Table> = g.get("XLO").ok();
        let xhi: Option<Table> = g.get("XHI").ok();
        if let (Some(lo), Some(hi)) = (&xlo, &xhi) {
            for i in 0..32 {
                let l: i64 = lo.get(i as i64)?;
                let h: i64 = hi.get(i as i64)?;
                self.x[i] = (((h as u64) << 32) | (l as u64 & 0xFFFF_FFFF)) & m;
            }
        } else {
            let xt: Table = g.get("X")?;
            for i in 0..32 {
                let v: i64 = xt.get(i as i64)?;
                self.x[i] = (v as u64) & m;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------- execution
    pub fn step(&mut self) -> LuaResult<()> {
        let fault_pc = self.pc;
        self.sync_to_lua()?;
        let res = self.step_fn.call::<()>(());
        self.sync_from_lua()?;
        let trap = {
            let mut inner = self.inner.borrow_mut();
            inner.tick_timer();
            inner.trap.take()
        };
        if let Err(e) = res {
            if trap.is_none() {
                return Err(e);
            }
        }
        if let Some((cause, tval)) = trap {
            if self.legacy {
                self.handle_legacy_trap(cause, tval, fault_pc);
            } else {
                self.handle_trap(cause, tval, fault_pc);
            }
        }
        let mut inner = self.inner.borrow_mut();
        inner.instret += 1;
        inner.cycle += 1;
        Ok(())
    }

    pub fn run(&mut self, n: usize) -> LuaResult<()> {
        for _ in 0..n {
            self.step()?;
        }
        Ok(())
    }

    pub fn handle_trap(&mut self, cause: u64, tval: u64, fault_pc: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let mut inner = self.inner.borrow_mut();
        inner.csr.insert(CSR_MCAUSE, cause & m);
        inner.csr.insert(CSR_MEPC, fault_pc & !3 & m);
        inner.csr.insert(CSR_MTVAL, tval & m);
        let s = *inner.csr.get(&CSR_MSTATUS).unwrap();
        let mut s = (s & !MSTATUS_MPIE) | ((s & MSTATUS_MIE) << 4);
        s &= !MSTATUS_MIE;
        s = (s & !MSTATUS_MPP) | ((inner.priv_mode & 3) << 11);
        inner.csr.insert(CSR_MSTATUS, s & m);
        inner.priv_mode = 3;
        self.pc = *inner.csr.get(&CSR_MTVEC).unwrap_or(&0) & !3 & m;
    }

    fn handle_legacy_trap(&mut self, cause: u64, tval: u64, fault_pc: u64) {
        // STATUS/CAUSE are 32-bit in the angel ABI, but EPC/BADVADDR/PC are
        // sign-extended 64-bit addresses; truncating them loses the high half.
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let sm = M32 as u64;
        let mut inner = self.inner.borrow_mut();
        let status = inner.csr_get(L_STATUS);
        let mut s = status & !(SR_S | SR_PS | SR_EI | SR_PEI);
        if status & SR_S != 0 {
            s |= SR_PS;
        }
        if status & SR_EI != 0 {
            s |= SR_PEI;
        }
        s |= SR_S;
        inner.csr.insert(L_STATUS, s & sm);
        inner.csr.insert(L_EPC, fault_pc & m);
        inner.csr.insert(L_CAUSE, cause & m);
        if matches!(cause & 0x7FFF_FFFF, 8..=11) {
            inner.csr.insert(L_BADVADDR, tval & m);
        }
        self.pc = inner.csr_get(L_EVEC) & m;
    }

    // --------------------------------------------------------------- helpers
    pub fn xlen(&self) -> u8 {
        self.xlen
    }

    pub fn is_legacy(&self) -> bool {
        self.legacy
    }

    pub fn get_reg(&self, i: usize) -> u32 {
        self.x[i] as u32
    }

    pub fn get_reg64(&self, i: usize) -> u64 {
        self.x[i]
    }

    pub fn set_reg(&mut self, i: usize, v: u32) {
        self.x[i] = v as u64;
    }

    pub fn set_reg64(&mut self, i: usize, v: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.x[i] = v & m;
    }

    pub fn signed_reg(&self, i: usize) -> i64 {
        let v = self.x[i] as u32;
        if v & 0x8000_0000 != 0 {
            v as i64 - 0x1_0000_0000
        } else {
            v as i64
        }
    }

    pub fn pc(&self) -> u32 {
        self.pc as u32
    }

    pub fn pc64(&self) -> u64 {
        self.pc
    }

    pub fn set_pc(&mut self, v: u32) {
        self.pc = v as u64;
    }

    pub fn set_pc64(&mut self, v: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.pc = v & m;
    }

    pub fn instret(&self) -> u64 {
        self.inner.borrow().instret
    }

    pub fn csr(&self, n: u16) -> u32 {
        self.inner.borrow().csr_read(n).unwrap_or(0) as u32
    }

    pub fn csr64(&self, n: u16) -> u64 {
        self.inner.borrow().csr_read(n).unwrap_or(0)
    }

    pub fn set_csr(&mut self, n: u16, v: u32) {
        let _ = self.inner.borrow_mut().csr_write(n, v as u64);
    }

    pub fn set_csr64(&mut self, n: u16, v: u64) {
        let _ = self.inner.borrow_mut().csr_write(n, v);
    }

    pub fn mem(&self) -> Vec<u8> {
        self.inner.borrow().mem.clone()
    }

    pub fn mem_byte(&self, addr: u32) -> u8 {
        self.mem_read_bytes64(addr as u64, 1).first().copied().unwrap_or(0)
    }

    pub fn mem_write_bytes(&mut self, addr: u32, data: &[u8]) {
        self.mem_write_bytes64(addr as u64, data);
    }

    pub fn mem_write_bytes64(&mut self, addr: u64, data: &[u8]) {
        let a = addr as usize;
        let mut inner = self.inner.borrow_mut();
        let end = (a + data.len()).min(inner.mem.len());
        if a < end {
            inner.mem[a..end].copy_from_slice(&data[..end - a]);
        }
    }

    pub fn mem_read_bytes(&self, addr: u32, len: usize) -> Vec<u8> {
        self.mem_read_bytes64(addr as u64, len)
    }

    pub fn mem_read_bytes64(&self, addr: u64, len: usize) -> Vec<u8> {
        let a = addr as usize;
        let inner = self.inner.borrow();
        let start = a.min(inner.mem.len());
        let end = a.saturating_add(len).min(inner.mem.len());
        if start >= end {
            Vec::new()
        } else {
            inner.mem[start..end].to_vec()
        }
    }

    pub fn mem_read_u32(&self, addr: u32) -> u32 {
        let b = self.mem_read_bytes64(addr as u64, 4);
        let mut out = [0u8; 4];
        let n = b.len().min(4);
        out[..n].copy_from_slice(&b[..n]);
        u32::from_le_bytes(out)
    }

    pub fn mem_read_u64(&self, addr: u64) -> u64 {
        let b = self.mem_read_bytes64(addr, 8);
        let mut out = [0u8; 8];
        let n = b.len().min(8);
        out[..n].copy_from_slice(&b[..n]);
        u64::from_le_bytes(out)
    }
}
