//! Host-side architectural state + the bridge that embeds `kernel/rv32imac.lua`.
//!
//! The Lua kernel owns fetch / decode / execute. This module owns every bit of
//! architectural state the kernel touches through host-injected globals:
//! `X` (register file, a Lua table), `pc`, `Mem`, `Csr`, `raise`, `set_pc`,
//! `mret`, `wfi`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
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

const CSR_CYCLE: u16 = 0xC00;
const CSR_TIME: u16 = 0xC01;
const CSR_INSTRET: u16 = 0xC02;
const CSR_CYCLEH: u16 = 0xC80;
const CSR_TIMEH: u16 = 0xC81;
const CSR_INSTRETH: u16 = 0xC82;

const MSTATUS_MIE: u64 = 1 << 3;
const MSTATUS_MPIE: u64 = 1 << 7;
const MSTATUS_MPP: u64 = 3 << 11;

/// State shared between the Rust driver and the Lua callbacks.
pub struct Inner {
    pub mem: Vec<u8>,
    pub csr: HashMap<u16, u64>,
    pub priv_mode: u64,
    pub xlen: u8,
    pub instret: u64,
    pub cycle: u64,
    /// Pending trap: (cause, tval). Set by `raise` / faulting bus access.
    pub trap: Option<(u64, u64)>,
}

impl Inner {
    fn new(mem_size: usize, xlen: u8) -> Self {
        let mut inner = Inner {
            mem: vec![0u8; mem_size],
            csr: HashMap::new(),
            priv_mode: 3,
            xlen,
            instret: 0,
            cycle: 0,
            trap: None,
        };
        inner.set_misa();
        for reg in [
            CSR_MSTATUS, CSR_MIE, CSR_MTVEC, CSR_MSCRATCH, CSR_MEPC, CSR_MCAUSE, CSR_MTVAL,
            CSR_MIP, CSR_HARTID,
            // Legacy riscv-angel CSRs used by its vmlinux.
            0x500, 0x504, 0x506, 0x507, 0x50A, 0x50D,
        ] {
            inner.csr.insert(reg, 0);
        }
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
                let cur = *self.csr.get(&n).unwrap();
                v = (cur & !writable & m) | (v & writable);
            }
            CSR_MEPC | CSR_MTVEC => v &= !3, // IALIGN: bodies are 2-byte aligned
            CSR_MCAUSE => {}                 // fully writable
            _ => {}
        }
        self.csr.insert(n, v & m);
        Ok(())
    }

    fn mem_read(&self, width: usize, addr: u64) -> std::result::Result<u64, u64> {
        let a = addr as usize;
        if a.checked_add(width).map_or(true, |end| end > self.mem.len()) {
            return Err(addr);
        }
        let mut v = 0u64;
        for k in 0..width {
            v |= (self.mem[a + k] as u64) << (8 * k);
        }
        Ok(v & self.mask())
    }

    fn mem_write(&mut self, width: usize, addr: u64, value: u64) -> std::result::Result<(), u64> {
        let a = addr as usize;
        if a.checked_add(width).map_or(true, |end| end > self.mem.len()) {
            return Err(addr);
        }
        for k in 0..width {
            self.mem[a + k] = (value >> (8 * k)) as u8;
        }
        Ok(())
    }

    fn do_mret(&mut self) -> u64 {
        let m = self.mask();
        let s = *self.csr.get(&CSR_MSTATUS).unwrap();
        let mpp = (s & MSTATUS_MPP) >> 11;
        let target = *self.csr.get(&CSR_MEPC).unwrap() & m;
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
    pub insn_count: usize,
}

impl Machine {
    pub fn new<P: AsRef<Path>>(kernel_path: P) -> LuaResult<Self> {
        Self::with_mem_size(kernel_path, 1 << 20)
    }

    pub fn with_mem_size<P: AsRef<Path>>(kernel_path: P, mem_size: usize) -> LuaResult<Self> {
        let lua = Lua::new();
        let xlen_cell = Rc::new(Cell::new(XLEN32));
        let inner = Rc::new(RefCell::new(Inner::new(mem_size, XLEN32)));
        let g = lua.globals();

        // Register file: X[0..31] as a Lua table (kernel uses X[1..31]).
        let xt = lua.create_table()?;
        for i in 0..32i64 {
            xt.set(i, 0i64)?;
        }
        g.set("X", xt)?;
        g.set("pc", 0i64)?;

        // `profile` carries xlen from the kernel script.
        {
            let xlen_cell = xlen_cell.clone();
            g.set(
                "profile",
                lua.create_function(move |_, t: Table| -> LuaResult<()> {
                    let x: i64 = t.get("xlen").unwrap_or(32);
                    xlen_cell.set(if x == 64 { XLEN64 } else { XLEN32 });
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
                    inner.borrow_mut().trap = Some((cause as u64 & 0xFFFF & m, 0));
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

        // Mem { read(width, addr), write(width, addr, value) }
        let mem_tbl = lua.create_table()?;
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "read",
                lua.create_function(
                    move |_, (_t, width, addr): (Table, i64, i64)| -> LuaResult<i64> {
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let res = inner.mem_read(width as usize, (addr as u64) & m);
                        match res {
                            Ok(v) => Ok(v as i64),
                            Err(tval) => {
                                inner.trap = Some((CAUSE_ACCESS_LOAD as u64, tval));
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
                    move |_, (_t, width, addr, value): (Table, i64, i64, i64)| -> LuaResult<()> {
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let res = inner.mem_write(
                            width as usize,
                            (addr as u64) & m,
                            (value as u64) & m,
                        );
                        match res {
                            Ok(()) => Ok(()),
                            Err(tval) => {
                                inner.trap = Some((CAUSE_ACCESS_STORE as u64, tval));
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
                            inner.trap = Some((CAUSE_ILLEGAL as u64, tval));
                            Err(trap_error())
                        }
                    }
                })?,
            )?;
        }
        {
            let inner = inner.clone();
            csr_tbl.set(
                "write",
                lua.create_function(move |_, (_t, n, v): (Table, i64, i64)| -> LuaResult<()> {
                    let mut inner = inner.borrow_mut();
                    let res = inner.csr_write(n as u16, v as u64);
                    match res {
                        Ok(()) => Ok(()),
                        Err(tval) => {
                            inner.trap = Some((CAUSE_ILLEGAL as u64, tval));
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
            insn_count: insn_count as usize,
        })
    }

    // ------------------------------------------------------------ state sync
    fn sync_to_lua(&self) -> LuaResult<()> {
        let g = self.lua.globals();
        g.set("pc", self.pc as i64)?;
        let xt: Table = g.get("X")?;
        for i in 0..32 {
            xt.set(i as i64, self.x[i] as i64)?;
        }
        Ok(())
    }

    fn sync_from_lua(&mut self) -> LuaResult<()> {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let g = self.lua.globals();
        let cur_pc: i64 = g.get("pc")?;
        self.pc = (cur_pc as u64) & m;
        let xt: Table = g.get("X")?;
        for i in 0..32 {
            let v: i64 = xt.get(i as i64)?;
            self.x[i] = (v as u64) & m;
        }
        Ok(())
    }

    // ------------------------------------------------------------- execution
    pub fn step(&mut self) -> LuaResult<()> {
        self.sync_to_lua()?;
        let res = self.step_fn.call::<()>(());
        self.sync_from_lua()?;
        let trap = self.inner.borrow_mut().trap.take();
        if let Err(e) = res {
            if trap.is_none() {
                return Err(e);
            }
        }
        if let Some((cause, tval)) = trap {
            self.handle_trap(cause, tval);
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

    pub fn handle_trap(&mut self, cause: u64, tval: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let mut inner = self.inner.borrow_mut();
        inner.csr.insert(CSR_MCAUSE, cause & m);
        inner.csr.insert(CSR_MEPC, self.pc & !3 & m);
        inner.csr.insert(CSR_MTVAL, tval & m);
        let s = *inner.csr.get(&CSR_MSTATUS).unwrap();
        let mut s = (s & !MSTATUS_MPIE) | ((s & MSTATUS_MIE) << 4);
        s &= !MSTATUS_MIE;
        s = (s & !MSTATUS_MPP) | ((inner.priv_mode & 3) << 11);
        inner.csr.insert(CSR_MSTATUS, s & m);
        inner.priv_mode = 3;
        self.pc = *inner.csr.get(&CSR_MTVEC).unwrap_or(&0) & !3 & m;
    }

    // --------------------------------------------------------------- helpers
    pub fn xlen(&self) -> u8 {
        self.xlen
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
