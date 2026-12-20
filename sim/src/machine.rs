// Copyright (C) weas.top team. All rights reserved.

//! Host-side architectural state + the bridge that embeds `cores/rv32imac.lua`.
//!
//! The Lua kernel owns fetch / decode / execute. This module owns every bit of
//! architectural state the kernel touches through host-injected globals:
//! `X` / `FR` (register files with `read`/`write` methods), `pc`, `Mem`, `Csr`,
//! `raise`, `set_pc`, `mret`, `wfi`.

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use mlua::{Function, Lua, Result as LuaResult, Table};

pub const M32: u32 = 0xFFFF_FFFF;
pub const M64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// CSR addresses are 12 bits wide.
const CSR_SPACE: usize = 1 << 12;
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
const L_HTIF_CMD_READ: u64 = 0x00;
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

const LEGACY_TLB_SIZE: usize = 1 << 10;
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
const LEGACY_CAUSE_HOST: u64 = 0x8000_0000_0000_0006;

/// PC inside the guest's idle loop (Linux `cpu_idle`): console input is only
/// injected there, which is what riscv-angel's elferun.js does as well.
const LEGACY_IDLE_PC: u64 = 0x8015_2B58;

const CSR_FFLAGS: u16 = 0x001;
const CSR_FRM: u16 = 0x002;
const CSR_FCSR: u16 = 0x003;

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

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Access::Exec => "exec",
            Access::Load => "load",
            Access::Store => "store",
        })
    }
}

/// State shared between the Rust driver and the Lua callbacks.
pub struct Inner {
    pub mem: Vec<u8>,
    /// Optional chip-level model (memory map + peripherals). When present,
    /// guest physical accesses are dispatched to it before the flat RAM.
    pub chip: Option<crate::chip::Chip>,
    /// CSR file indexed by number (`csr[i]`) plus a validity bitmask: the guest
    /// touches a handful of CSRs every instruction, and a hash lookup there
    /// showed up in boot profiles.
    csr: Box<[u64; CSR_SPACE]>,
    csr_valid: Box<[u64; CSR_SPACE / 64]>,
    pub priv_mode: u64,
    pub xlen: u8,
    pub legacy: bool,
    pub instret: u64,
    pub cycle: u64,
    /// Pending trap: (cause, tval). Set by `raise` / faulting bus access.
    pub trap: Option<(u64, u64)>,
    tlb: Vec<u32>,
    tlb_tag: Vec<u64>,
    /// Physical address of the PTE each entry was translated from, so a PTE
    /// write can invalidate just that entry instead of the whole TLB.
    tlb_pte: Vec<u64>,
    itlb: [u32; 4],
    itlb_tag: [u64; 4],
    itlb_pte: [u64; 4],
    walk_pte_addr: u64,
    /// Physical pages used as page tables (discovered by walks). A write to
    /// one invalidates the TLB: PTE changes must be visible immediately.
    pt_pages: Vec<bool>,
    /// Optional PC trace, e.g. WEAS_TRACE_PC=0x80009f70,0x80009da4
    trace_pcs: Vec<u64>,
    cur_pc: u64,
    cur_regs: [u64; 32],
    /// Optional physical-write trace range, e.g. WEAS_TRACE_WRITE=0x2A6000,0x2A60A0
    trace_wr: Option<(u64, u64)>,
    /// Optional instruction trace by instret range, e.g. WEAS_TRACE_RANGE=100,200
    trace_rng: Option<(u64, u64)>,
    /// Log every taken trap when WEAS_TRACE_TRAP is set (filter text: own/user/all).
    trace_trap: Option<String>,
    /// Log HTIF packets (dev/cmd/payload) when WEAS_TRACE_HTIF is set.
    trace_htif: bool,
    /// `WEAS_TRACE_PTE=1`: log page-table permission failures (capped).
    trace_pte: bool,
    pte_log: u32,
    /// PC of the instruction currently being fetched (for synchronous traps).
    exec_pc: u64,
    /// Halt detection used by the batched `run` loop.
    stuck_pc: u64,
    stuck: u32,
    halted: bool,
    /// Host console input, forwarded to the guest when it idles.
    con_rx: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
    con_buf: std::collections::VecDeque<u8>,
    /// Tail of the last console read that may start a UTF-8 BOM.
    con_pending: Vec<u8>,
}

impl Inner {
    fn new(mem_size: usize, xlen: u8) -> Self {
        let mut inner = Inner {
            mem: vec![0u8; mem_size],
            chip: None,
            csr: Box::new([0; CSR_SPACE]),
            csr_valid: Box::new([0; CSR_SPACE / 64]),
            priv_mode: 3,
            xlen,
            legacy: false,
            instret: 0,
            cycle: 0,
            trap: None,
            tlb: vec![0; LEGACY_TLB_SIZE],
            tlb_tag: vec![u64::MAX; LEGACY_TLB_SIZE],
            tlb_pte: vec![0; LEGACY_TLB_SIZE],
            itlb: [0; 4],
            itlb_tag: [u64::MAX; 4],
            itlb_pte: [0; 4],
            walk_pte_addr: 0,
            pt_pages: vec![false; mem_size / 8192 + 1],
            trace_pcs: std::env::var("WEAS_TRACE_PC")
                .map(|s| {
                    s.split(',')
                        .filter_map(|p| {
                            u64::from_str_radix(p.trim().trim_start_matches("0x"), 16).ok()
                        })
                        .collect()
                })
                .unwrap_or_default(),
            cur_pc: 0,
            cur_regs: [0; 32],
            trace_wr: std::env::var("WEAS_TRACE_WRITE").ok().and_then(|s| {
                let mut it = s.split(',');
                let lo = u64::from_str_radix(it.next()?.trim().trim_start_matches("0x"), 16).ok()?;
                let hi = u64::from_str_radix(it.next()?.trim().trim_start_matches("0x"), 16).ok()?;
                Some((lo, hi))
            }),
            trace_rng: std::env::var("WEAS_TRACE_RANGE").ok().and_then(|s| {
                let mut it = s.split(',');
                let lo = it.next()?.trim().parse().ok()?;
                let hi = it.next()?.trim().parse().ok()?;
                Some((lo, hi))
            }),
            trace_trap: std::env::var("WEAS_TRACE_TRAP").ok(),
            trace_htif: std::env::var("WEAS_TRACE_HTIF").is_ok(),
            trace_pte: std::env::var("WEAS_TRACE_PTE").is_ok(),
            pte_log: 0,
            exec_pc: 0,
            stuck_pc: u64::MAX,
            stuck: 0,
            halted: false,
            con_rx: None,
            con_buf: std::collections::VecDeque::new(),
            con_pending: Vec::new(),
        };
        inner.set_misa();
        for reg in [
            CSR_MSTATUS, CSR_MIE, CSR_MTVEC, CSR_MSCRATCH, CSR_MEPC, CSR_MCAUSE, CSR_MTVAL,
            CSR_MIP, CSR_HARTID,
            0x500, 0x501, L_EPC, L_BADVADDR, L_PTBR, 0x505, L_COUNT, L_COMPARE,
            L_EVEC, L_CAUSE, L_STATUS, 0x50B, 0x50C, L_FATC, 0x50E, 0x50F,
            0x51C, 0x51D, L_TOHOST, L_FROMHOST,
            // Floating-point control/status: user-visible in the RISC-V ISA, and
            // userland (e.g. busybox's fesetround paths) does touch fcsr.  The
            // reference riscv-angel keeps a full CSR array, so any access is
            // harmless; rejecting them makes the guest take an illegal-instruction
            // trap and kills init.
            CSR_FFLAGS, CSR_FRM, CSR_FCSR,
            // Vendor-private CSRs come from the chip definition script and
            // are registered by `set_chip`, not hardcoded in the core.
        ] {
            inner.csr_set(reg, 0);
        }
        // riscv-angel boots in supervisor mode with 64-bit U/S state and
        // exceptions disabled (STATUS.S | STATUS.U64 | STATUS.S64).
        inner.csr_set(L_STATUS, SR_S | SR_U64 | SR_S64);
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
        self.csr_set(CSR_MISA, mxl | ext);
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

    #[inline]
    fn csr_get(&self, n: u16) -> u64 {
        self.csr[(n as usize) & (CSR_SPACE - 1)]
    }

    #[inline]
    fn csr_has(&self, n: u16) -> bool {
        let i = (n as usize) & (CSR_SPACE - 1);
        self.csr_valid[i >> 6] >> (i & 63) & 1 != 0
    }

    #[inline]
    fn csr_set(&mut self, n: u16, v: u64) {
        let i = (n as usize) & (CSR_SPACE - 1);
        self.csr[i] = v;
        self.csr_valid[i >> 6] |= 1u64 << (i & 63);
    }

    pub fn csr_read(&self, n: u16) -> std::result::Result<u64, u64> {
        let m = self.mask();
        let v = match n {
            CSR_CYCLE | CSR_INSTRET => Ok(self.instret as u64 & m),
            CSR_TIME => Ok(self.cycle as u64 & m),
            CSR_CYCLEH | CSR_INSTRETH => Ok((self.instret >> 32) as u64 & m),
            CSR_TIMEH => Ok((self.cycle >> 32) as u64 & m),
            _ => {
                if self.csr_has(n) {
                    Ok(self.csr_get(n) & m)
                } else {
                    Err(n as u64)
                }
            }
        };
        if self.trace_htif && (n == L_FROMHOST || n == L_TOHOST) {
            eprintln!(
                "HTIFRD pc=0x{:016X} instret={} csr=0x{:X} val=0x{:X}",
                self.cur_pc,
                self.instret,
                n,
                v.unwrap_or(u64::MAX)
            );
        }
        v
    }

    fn legacy_htif(&mut self, v: u64) {
        if v == 0 {
            return;
        }
        let device = (v >> 56) & 0xFF;
        let cmd = (v >> 48) & 0xFF;
        let payload = v & 0x0000_FFFF_FFFF_FFFF;
        if self.trace_htif {
            eprintln!(
                "HTIF pc=0x{:016X} instret={} dev={} cmd=0x{:X} payload=0x{:X}",
                self.cur_pc, self.instret, device, cmd, payload
            );
        }
        match cmd {
            L_HTIF_CMD_WRITE if device == L_HTIF_DEV_CONSOLE => {
                let byte = (payload & 0xFF) as u8;
                // The console is a board component: the board script decides
                // whether to print, log, or drop HTIF output bytes.
                let consumed = self
                    .chip
                    .as_mut()
                    .map_or(false, |c| c.console_tx(0, byte));
                if !consumed {
                    print!("{}", byte as char);
                    let _ = std::io::stdout().flush();
                }
            }
            L_HTIF_CMD_IDENTITY => self.legacy_htif_identity(device, payload),
            // The console ISR acknowledges a delivered byte by writing TOHOST;
            // drop FROMHOST so the next keystroke can be queued.
            L_HTIF_CMD_READ if device == L_HTIF_DEV_CONSOLE => {
                self.csr_set(L_FROMHOST, 0);
                let s = self.csr_get(L_STATUS) & !0x4000_0000;
                self.csr_set(L_STATUS, s);
            }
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
        self.csr_set(L_FROMHOST, response);
    }

    /// Move any bytes the stdin thread has already delivered into the queue.
    fn console_poll(&mut self) {
        const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
        let mut chunk = Vec::new();
        if let Some(rx) = &self.con_rx {
            while let Ok(c) = rx.try_recv() {
                chunk.extend_from_slice(&c);
            }
        }
        if chunk.is_empty() {
            return;
        }
        // PowerShell pipes feed the guest a UTF-8 BOM (sometimes more than
        // once), which the shell would happily treat as part of the command
        // name.  Nobody types those three bytes by hand, so drop them.
        let mut buf = std::mem::take(&mut self.con_pending);
        buf.extend_from_slice(&chunk);
        let mut i = 0;
        while i < buf.len() {
            if buf[i..].starts_with(&BOM) {
                i += BOM.len();
                continue;
            }
            // A BOM may straddle two reads: hold the tail back until the next
            // chunk arrives.
            if buf.len() - i < BOM.len() && BOM.starts_with(&buf[i..]) {
                break;
            }
            self.con_buf.push_back(buf[i]);
            i += 1;
        }
        self.con_pending = buf[i..].to_vec();
    }

    /// Hand one queued console byte to the guest as a host interrupt.
    ///
    /// Only done while the guest sits in its idle loop (see `LEGACY_IDLE_PC`),
    /// which is what riscv-angel does: injecting mid-boot would corrupt the
    /// HTIF device handshake.  Returns true when an interrupt was raised.
    fn service_console(&mut self, pc: u64) -> bool {
        if (pc & 0xFFFF_FFFF) != LEGACY_IDLE_PC {
            return false;
        }
        self.console_poll();
        if self.trap.is_some() || self.csr_get(L_FROMHOST) != 0 {
            return false;
        }
        let Some(b) = self.con_buf.pop_front() else {
            return false;
        };
        if self.trace_htif {
            eprintln!(
                "INJECT instret={} pc=0x{:016X} byte=0x{:02X} status=0x{:X}",
                self.instret,
                pc,
                b,
                self.csr_get(L_STATUS)
            );
        }
        self.csr_set(
            L_FROMHOST,
            (L_HTIF_DEV_CONSOLE << L_HTIF_DEV_SHIFT) | (1 << 8) | b as u64,
        );
        // Same interrupt-pending bit riscv-angel sets for a host (console)
        // interrupt.
        let s = self.csr_get(L_STATUS) | 0x4000_0000;
        self.csr_set(L_STATUS, s);
        self.trap = Some((LEGACY_CAUSE_HOST, 0));
        true
    }

    pub fn csr_write(&mut self, n: u16, v: u64) -> std::result::Result<(), u64> {
        if self.trace_htif && (n == L_FROMHOST || n == L_TOHOST) {
            eprintln!(
                "HTIFWR pc=0x{:016X} instret={} csr=0x{:X} val=0x{:X}",
                self.cur_pc, self.instret, n, v
            );
        }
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
        if !self.csr_has(n) {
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
            // RV32C: IALIGN=16, so `mepc` must keep 2-byte-aligned targets.
            // Forcing 4-byte alignment turns `main` at 0x74A into 0x748,
            // landing in the middle of a compressed instruction.
            CSR_MEPC => v &= !1,
            // mtvec's low bits are the vector mode. QingKe (CH32V30x) boots
            // with base|3 and expects every trap to jump through the vector
            // table; clearing them sends exceptions to the reset vector.
            CSR_MTVEC => {}
            CSR_MCAUSE => {}
            L_STATUS if self.legacy => v = (v | SR_U64 | SR_S64) & M32 as u64,
            L_PTBR | L_FATC if self.legacy => self.flush_tlb(),
            L_COMPARE if self.legacy => {
                let s = self.csr_get(L_STATUS) & !SR_TIMER_IP;
                self.csr_set(L_STATUS, s & M32 as u64);
            }
            L_TOHOST if self.legacy => {
                self.legacy_htif(v);
                v = 0; // host clears TOHOST after servicing it
            }
            _ => {}
        }
        self.csr_set(n, v & m);
        Ok(())
    }

    fn mem_read_raw(&mut self, width: usize, addr: u64) -> std::result::Result<u64, u64> {
        // Chip mode: MMIO and the Flash/SRAM regions live inside the chip
        // model, not in the flat RAM array used by the Linux/angel profile.
        if let Some(chip) = &mut self.chip {
            return match chip.read(width, addr) {
                Some(v) => v,
                None => Err(addr),
            };
        }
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

    fn invalidate_pte(&mut self, addr: u64) {
        // A PTE write must be visible to the very next access. The 3.4 kernel
        // does not always issue an FATC write when relaxing a PTE, so do not
        // rely on an explicit guest flush.
        let pg = (addr >> 13) as usize;
        if pg >= self.pt_pages.len() || !self.pt_pages[pg] {
            return;
        }
        let pte_addr = addr & !7;
        for i in 0..self.tlb.len() {
            if self.tlb_pte[i] == pte_addr {
                self.tlb_tag[i] = u64::MAX;
            }
        }
        for i in 0..4 {
            if self.itlb_pte[i] == pte_addr {
                self.itlb_tag[i] = u64::MAX;
            }
        }
    }

    fn mem_write_raw(&mut self, width: usize, addr: u64, value: u64) -> std::result::Result<(), u64> {
        let pte_write = {
            let pg = (addr >> 13) as usize;
            pg < self.pt_pages.len() && self.pt_pages[pg]
        };
        let result = if let Some(chip) = &mut self.chip {
            match chip.write(width, addr, value) {
                Some(v) => v,
                None => Err(addr),
            }
        } else {
            let a = addr as usize;
            if a.checked_add(width).map_or(true, |end| end > self.mem.len()) {
                Err(addr)
            } else {
                for k in 0..width {
                    self.mem[a + k] = (value >> (8 * k)) as u8;
                }
                Ok(())
            }
        };
        if result.is_ok() && pte_write {
            self.invalidate_pte(addr);
        }
        if let Some((lo, hi)) = self.trace_wr {
            let end = addr + width as u64;
            if addr < hi && end > lo {
                eprintln!(
                    "WR pc=0x{:016X} ra=0x{:016X} instret={} addr=0x{:X} w={} val=0x{:X}",
                    self.cur_pc, self.cur_regs[1], self.instret, addr, width, value
                );
            }
        }
        result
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
            let pg = (base >> 13) as usize;
            if pg < self.pt_pages.len() {
                self.pt_pages[pg] = true;
            }
            let pte_addr = base + index * 8;
            let pte = match self.mem_read_raw(8, pte_addr) {
                Ok(v) => v as u32,
                Err(_) => return 0,
            } as u64;
            if pte & LEGACY_PTE_V == 0 {
                return 0;
            }
            if pte & LEGACY_PTE_T != 0 {
                base = pte & 0xFFFF_E000;
            } else {
                self.walk_pte_addr = pte_addr;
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
        // The angel ABI uses sv42: valid VAs include the sign-extended kernel
        // window (0xFFFFFFFF8...) and 42-bit direct-mapped addresses
        // (0x3FFF...).  Keying the TLB by only the low 32-bit VPN aliases
        // those windows and silently translates a bogus pointer into a valid
        // page (which corrupts kernel memory instead of faulting).  Keep the
        // set index cheap but tag entries with the *full* VPN.
        let vpn = vaddr >> 13;
        let supervisor = self.csr_get(L_STATUS) & SR_S != 0;
        let mut pte = match access {
            Access::Exec => {
                let i = (vpn & 3) as usize;
                if self.itlb_tag[i] == vpn {
                    self.itlb[i] as u64
                } else {
                    let p = self.legacy_walk(vaddr);
                    if p == 0 {
                        if self.trace_pte && supervisor && self.pte_log < 40 {
                            self.pte_log += 1;
                            eprintln!(
                                "PTENONE vaddr=0x{:X} access={:?} pc=0x{:X}",
                                vaddr, access, self.cur_pc
                            );
                        }
                        return Err(cause);
                    }
                    self.itlb[i] = p as u32;
                    self.itlb_tag[i] = vpn;
                    self.itlb_pte[i] = self.walk_pte_addr;
                    p
                }
            }
            Access::Load | Access::Store => {
                let i = (vpn & (LEGACY_TLB_SIZE as u64 - 1)) as usize;
                if self.tlb_tag[i] == vpn {
                    self.tlb[i] as u64
                } else {
                    let p = self.legacy_walk(vaddr);
                    if p == 0 {
                        if self.trace_pte && supervisor && self.pte_log < 40 {
                            self.pte_log += 1;
                            eprintln!(
                                "PTENONE vaddr=0x{:X} access={:?} pc=0x{:X}",
                                vaddr, access, self.cur_pc
                            );
                        }
                        return Err(cause);
                    }
                    self.tlb[i] = p as u32;
                    self.tlb_tag[i] = vpn;
                    self.tlb_pte[i] = self.walk_pte_addr;
                    p
                }
            }
        };

        let required = match (access, supervisor) {
            (Access::Exec, true) => LEGACY_PTE_SX,
            (Access::Exec, false) => LEGACY_PTE_UX,
            (Access::Load, true) => LEGACY_PTE_SR,
            (Access::Load, false) => LEGACY_PTE_UR,
            (Access::Store, true) => LEGACY_PTE_SW,
            (Access::Store, false) => LEGACY_PTE_UW,
        };
        if pte & required == 0 {
            // The kernel can relax a PTE in place (copy-on-write) without a
            // flush this simulator recognises.  Re-walk before declaring a
            // fault: hardware would have been invalidated by the kernel's
            // sfence, and a stale read-only entry otherwise traps forever.
            let fresh = self.legacy_walk(vaddr);
            if fresh & required != 0 {
                pte = fresh;
                match access {
                    Access::Exec => {
                        let i = (vpn & 3) as usize;
                        self.itlb[i] = fresh as u32;
                        self.itlb_tag[i] = vpn;
                        self.itlb_pte[i] = self.walk_pte_addr;
                    }
                    _ => {
                        let i = (vpn & (LEGACY_TLB_SIZE as u64 - 1)) as usize;
                        self.tlb[i] = fresh as u32;
                        self.tlb_tag[i] = vpn;
                        self.tlb_pte[i] = self.walk_pte_addr;
                    }
                }
            } else {
                if self.trace_pte && self.pte_log < 40 {
                    self.pte_log += 1;
                    eprintln!(
                        "PTEFAIL vaddr=0x{:X} pte=0x{:X} fresh=0x{:X} access={:?} sup={} need=0x{:X}",
                        vaddr, pte, fresh, access, supervisor, required
                    );
                }
                return Err(cause);
            }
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
        self.csr_set(L_COUNT, count);
        let status = self.csr_get(L_STATUS);
        // Exact match, like riscv-angel: COUNT is bumped once per instruction,
        // so the comparison can never be skipped.  Using `>=` would re-fire on
        // every instruction while the handler is still running (or wedged).
        let compare = self.csr_get(L_COMPARE);
        if compare != 0
            && count == compare
            && status & SR_EI != 0
            && status & SR_TIMER_IE != 0
            && self.trap.is_none()
        {
            self.csr_set(L_STATUS, status | SR_TIMER_IP);
            self.trap = Some((LEGACY_CAUSE_TIMER, 0));
        }
    }

    /// Advance chip peripherals and take a pending interrupt as an async trap.
    /// CH32 firmware installs a vector table in `mtvec`; `mcause` carries the
    /// interrupt number with bit 31 set, which the QingKe `irq_handler` decodes.
    fn tick_chip(&mut self, pc: u64) {
        let Some(chip) = &mut self.chip else { return };
        chip.tick();
        let Some(irq) = chip.pending_irq() else { return };
        // QingKe V4 fast interrupts are gated by mstatus.MIE only; firmware
        // enables individual sources through PFIC ISER, not the standard
        // `mie` CSR (there is no CLINT in these chips).
        let mstatus = self.csr_get(CSR_MSTATUS);
        if mstatus & MSTATUS_MIE == 0 {
            return;
        }
        if self.trap.is_some() {
            return;
        }
        self.csr_set(CSR_MIP, self.csr_get(CSR_MIP) | (1 << 11));
        self.csr_set(CSR_MEPC, pc);
        self.trap = Some((0x8000_0000 | irq as u64, irq as u64));
        // Edge-triggered sources sample as pending once; the handler acks them
        // through the peripheral status register, so drop our software copy.
        self.chip.as_mut().unwrap().clear_pending(irq);
    }

    fn do_mret(&mut self) -> u64 {
        if self.legacy {
            let mut s = self.csr_get(L_STATUS);
            if s & SR_PS != 0 { s |= SR_S } else { s &= !SR_S }
            if s & SR_PEI != 0 { s |= SR_EI } else { s &= !SR_EI }
            self.csr_set(L_STATUS, s & M32 as u64);
            return self.csr_get(L_EPC) & self.mask();
        }
        let m = self.mask();
        let s = self.csr_get(CSR_MSTATUS);
        let mpp = (s & MSTATUS_MPP) >> 11;
        let target = self.csr_get(CSR_MEPC) & m;
        let mut s2 = (s & !MSTATUS_MIE) | ((s & MSTATUS_MPIE) >> 4);
        s2 &= !MSTATUS_MPP;
        s2 |= MSTATUS_MPIE;
        self.csr_set(CSR_MSTATUS, s2 & m);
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
    run_fn: Function,
    x: [u64; 32],
    pc: u64,
    /// Rust-side `x`/`pc` changed since the last push into the Lua state.
    /// The Lua tables are the authoritative register file during stepping;
    /// avoiding a 32-register round trip on every instruction is essential
    /// for boot-time performance (24M+ instructions).
    dirty: bool,
    xlen: u8,
    legacy: bool,
    pub insn_count: usize,
    chip_name: String,
    board_name: Option<String>,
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

        // Register file as an object with methods.  Numeric slots X[0..31]
        // hold the exact i64 value for the host<->Lua sync path; `read`/`write`
        // are the only API the kernel scripts use.  `read` returns two 32-bit
        // halves (lo, hi) so a Lua double never silently rounds a 64-bit
        // register; `write` accepts (lo[, hi]).  x0 reads as zero and discards
        // writes.
        let xt = lua.create_table()?;
        for i in 0..32i64 {
            xt.set(i, 0i64)?;
        }
        // XLO/XHI hold the exact 32-bit halves; the host sync keeps them in
        // step with X[i].  X:read/write expose them to the kernel as the
        // canonical register API (x0 is hardwired to zero).
        let xlot = lua.create_table()?;
        let xhit = lua.create_table()?;
        for i in 0..32i64 {
            xlot.set(i, 0i64)?;
            xhit.set(i, 0i64)?;
        }
        {
            let xl_read = xlot.clone();
            let xh_read = xhit.clone();
            xt.set(
                "read",
                lua.create_function(move |_, (_t, i): (Table, i64)| -> LuaResult<(i64, i64)> {
                    if i == 0 {
                        return Ok((0, 0));
                    }
                    let lo: i64 = xl_read.get(i)?;
                    let hi: i64 = xh_read.get(i)?;
                    Ok((lo, hi))
                })?,
            )?;
            let xl = xlot.clone();
            let xh = xhit.clone();
            xt.set(
                "write",
                lua.create_function(
                    move |_, (t, i, lo, hi): (Table, i64, i64, Option<i64>)| -> LuaResult<()> {
                        if i == 0 {
                            return Ok(());
                        }
                        let lo = lo & M32 as i64;
                        let hi = hi.unwrap_or(0) & M32 as i64;
                        xl.set(i, lo)?;
                        xh.set(i, hi)?;
                        let raw = (lo as u64) | ((hi as u64) << 32);
                        t.set(i, raw as i64)?;
                        Ok(())
                    },
                )?,
            )?;
        }
        g.set("X", xt)?;
        g.set("XLO", xlot)?;
        g.set("XHI", xhit)?;

        // Floating-point registers hold Lua doubles; FR:read/write hide the
        // table indexing and give x0-style zero-on-unset semantics.
        let frt = lua.create_table()?;
        frt.set(
            "read",
            lua.create_function(|_, (t, i): (Table, i64)| -> LuaResult<f64> {
                Ok(t.get::<f64>(i).unwrap_or(0.0))
            })?,
        )?;
        frt.set(
            "write",
            lua.create_function(|_, (t, i, v): (Table, i64, f64)| -> LuaResult<()> {
                t.set(i, v)?;
                Ok(())
            })?,
        )?;
        g.set("FR", frt)?;
        g.set("pc", 0i64)?;

        // `profile` carries xlen and ABI from the kernel script.
        {
            let xlen_cell = xlen_cell.clone();
            let legacy_cell = legacy_cell.clone();
            let inner = inner.clone();
            g.set(
                "profile",
                lua.create_function(move |lua, t: Table| -> LuaResult<()> {
                    let x: i64 = t.get("xlen").unwrap_or(32);
                    let xlen = if x == 64 { XLEN64 } else { XLEN32 };
                    xlen_cell.set(xlen);
                    let abi: String = t.get("abi").unwrap_or_default();
                    let legacy = abi == "angel";
                    legacy_cell.set(legacy);
                    inner.borrow_mut().set_legacy(legacy);
                    // Kernels read `legacy` right after calling profile().
                    lua.globals().set("legacy", legacy)?;
                    // The `core` helper object is installed by `require("core").isa{...}`,
                    // which calls this profile primitive first and then builds `core`
                    // for `xlen` (see `cores/core.lua`).
                    Ok(())
                })?,
            )?;
        }
        // Register the shared ISA module so `require("core")` works inside
        // the kernel script without touching the filesystem.
        crate::helpers::register(&lua)?;
        // tick(pc) — per-instruction host hook used by the batched `run`
        // entry point injected by the host: services the legacy timer, detects
        // a wedged PC, and tells Lua to hand control back to the host when a
        // trap is pending.
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            g.set(
                "tick",
                lua.create_function(move |_, pc: i64| -> LuaResult<bool> {
                    let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                    let pc = (pc as u64) & m;
                    let mut i = inner.borrow_mut();
                    let idle = (pc & 0xFFFF_FFFF) == LEGACY_IDLE_PC;
                    // Bare-metal firmware legitimately spins in tight loops
                    // (delay-by-polling a counter, `wfi`, idle `j .`).  The
                    // legacy idle-PC heuristic would stop the run after 5
                    // iterations, so it must not apply in chip mode.
                    if !idle && i.chip.is_none() {
                        if pc == i.stuck_pc {
                            i.stuck += 1;
                            if i.stuck > 4 {
                                i.halted = true;
                            }
                        } else {
                            i.stuck = 0;
                            i.stuck_pc = pc;
                        }
                    }
                    if idle {
                        i.service_console(pc);
                    }
                    i.instret += 1;
                    i.cycle += 1;
                    i.tick_timer();
                    if !i.legacy {
                        i.tick_chip(pc);
                    }
                    Ok(i.trap.is_some() || i.halted)
                })?,
            )?;
        }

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

        // Mem { read(width, addr), write(width, addr, value), fetch(pc), ... }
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
                        let a = (addr as u64) & m;
                        match inner.mem_read(width as usize, a, Access::Load) {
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
            // Instruction fetch: 16-bit prefix decides 16/32-bit length, and
            // the reported trap address stays at the instruction start.
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "fetch",
                lua.create_function(move |_, (_t, addr): (Table, i64)| -> LuaResult<(i64, i64)> {
                    let mut inner = inner.borrow_mut();
                    let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                    let a = (addr as u64) & m;
                    inner.exec_pc = a;
                    inner.cur_pc = a;
                    let lo = match inner.mem_read(2, a, Access::Exec) {
                        Ok(v) => (v & 0xFFFF) as u64,
                        Err(cause) => {
                            inner.trap = Some((cause, a));
                            return Err(trap_error());
                        }
                    };
                    if lo & 3 != 3 {
                        return Ok((lo as i64, 2));
                    }
                    let hi = match inner.mem_read(2, a.wrapping_add(2), Access::Load) {
                        Ok(v) => (v & 0xFFFF) as u64,
                        Err(cause) => {
                            inner.trap = Some((cause, a.wrapping_add(2)));
                            return Err(trap_error());
                        }
                    };
                    Ok(((((hi << 16) | lo) & 0xFFFF_FFFF) as i64, 4))
                })?,
            )?;
        }
        {
            let inner = inner.clone();
            let xlen_cell = xlen_cell.clone();
            mem_tbl.set(
                "words64",
                lua.create_function(
                    move |lua, (_t, addr): (Table, mlua::Value)| -> LuaResult<(i64, i64)> {
                        let addr_i64: i64 = match &addr {
                            mlua::Value::Integer(n) => *n,
                            mlua::Value::Number(n) => *n as i64,
                            other => {
                                let tonum: Function = lua.globals().get("tonumber")?;
                                let n: f64 = tonum.call(other.clone())?;
                                n as i64
                            }
                        };
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let a = (addr_i64 as u64) & m;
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
                    move |_, (_t, width, addr, value): (Table, i64, i64, i64)| -> LuaResult<()> {
                        let mut inner = inner.borrow_mut();
                        let m = if xlen_cell.get() == XLEN64 { M64 } else { M32 as u64 };
                        let a = (addr as u64) & m;
                        let res = inner.mem_write(width as usize, a, (value as u64) & m, Access::Store);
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
                // Signature: write(n, lo[, hi]).  The rv64 kernel always passes
                // both halves so no 64-bit value ever passes through a Lua
                // double; the rv32 kernel passes one 32-bit word.
                lua.create_function(move |_, (_t, n, lo, hi): (Table, i64, i64, Option<i64>)| -> LuaResult<()> {
                    let mut raw = lo as u64 & 0xFFFF_FFFF;
                    if let Some(h) = hi {
                        raw |= (h as u64 & 0xFFFF_FFFF) << 32;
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

        // The kernel script only declares its ISA and instruction table; the
        // decode/step/disasm engine lives in the shared `core` module.  After
        // the script registers its insns, ask the module to build the engine
        // and expose step/isa_count/isa_has/disasm as globals (what the host
        // loops and tooling consume).
        let src = std::fs::read_to_string(kernel_path.as_ref())
            .map_err(|e| mlua::Error::RuntimeError(format!("cannot read kernel: {e}")))?;
        lua.load(&src).exec()?;
        lua.load(r#"require("core").install()"#).exec()?;

        // The batched `run(n)` loop is host-provided; it drives the kernel's
        // step() and calls tick(pc) once per instruction.
        lua.load(
            r#"
            run = function(n)
              local i = 0
              while i < n do
                step()
                i = i + 1
                if tick and tick(pc) then break end
              end
              return i
            end
            "#,
        )
        .exec()?;

        let xlen = xlen_cell.get();
        let legacy = legacy_cell.get();
        inner.borrow_mut().set_xlen(xlen);

        let isa_count: Function = g.get("isa_count")?;
        let insn_count: i64 = isa_count.call(())?;
        let step_fn: Function = g.get("step")?;
        let run_fn: Function = g.get("run")?;

        Ok(Machine {
            lua,
            inner,
            step_fn,
            run_fn,
            x: [0; 32],
            pc: 0,
            dirty: true,
            xlen,
            legacy,
            insn_count: insn_count as usize,
            chip_name: String::new(),
            board_name: None,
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
                // Lua only writes registers actually used so far; an unset
                // half means zero, not a conversion error.
                let l: i64 = lo.get(i as i64).unwrap_or(0);
                let h: i64 = hi.get(i as i64).unwrap_or(0);
                self.x[i] = (((h as u64) << 32) | (l as u64 & 0xFFFF_FFFF)) & m;
            }
        } else {
            let xt: Table = g.get("X")?;
            for i in 0..32 {
                let v: i64 = xt.get(i as i64).unwrap_or(0);
                self.x[i] = (v as u64) & m;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------- execution
    pub fn step(&mut self) -> LuaResult<()> {
        // Console input is delivered the same way as in the batched path: as a
        // host interrupt taken *instead of* the instruction at the idle PC.
        if self.legacy {
            let raised = self.inner.borrow_mut().service_console(self.pc);
            if raised {
                let fault_pc = self.pc;
                self.handle_legacy_trap(LEGACY_CAUSE_HOST, 0, fault_pc);
                let mut inner = self.inner.borrow_mut();
                inner.instret += 1;
                inner.cycle += 1;
                inner.tick_timer();
                return Ok(());
            }
        }
        let (trace_regs, trace_pc) = {
            let inner = self.inner.borrow();
            (
                !inner.trace_pcs.is_empty() || inner.trace_rng.is_some() || inner.trace_wr.is_some(),
                inner.trace_htif || inner.trace_wr.is_some() || inner.trace_rng.is_some(),
            )
        };
        self.sync_to_lua()?;
        self.dirty = false;
        let fault_pc = self.pc;
        {
            let mut inner = self.inner.borrow_mut();
            if trace_pc {
                inner.cur_pc = self.pc;
            }
            if trace_regs && inner.trace_wr.is_some() {
                inner.cur_regs = self.x;
            }
            if !inner.trace_pcs.is_empty() && inner.trace_pcs.contains(&self.pc) {
                let r = &self.x;
                eprintln!(
                    "TRACE pc=0x{:016X} instret={} ra={:016X} sp={:016X} a0={:016X} a1={:016X} a2={:016X} a3={:016X} a4={:016X} a5={:016X} a6={:016X} a7={:016X} s2={:016X} s3={:016X} s4={:016X}",
                    self.pc, inner.instret, r[1], r[2], r[10], r[11], r[12], r[13], r[14], r[15], r[16], r[17], r[18], r[19], r[20]
                );
            }
            if let Some((lo, hi)) = inner.trace_rng {
                let n = inner.instret;
                if n >= lo && n <= hi {
                    let pa = (self.pc & 0x7FFF_FFFF) as usize;
                    let insn = if pa + 4 <= inner.mem.len() {
                        u32::from_le_bytes([
                            inner.mem[pa],
                            inner.mem[pa + 1],
                            inner.mem[pa + 2],
                            inner.mem[pa + 3],
                        ])
                    } else {
                        0
                    };
                    let mut s = format!("STEP n={} pc=0x{:016X} insn=0x{:08X}", n, self.pc, insn);
                    for i in 1..32 {
                        s.push_str(&format!(" x{}=0x{:X}", i, self.x[i]));
                    }
                    eprintln!("{s}");
                }
            }
        }
        let res = self.step_fn.call::<()>(());
        // Single-step path keeps the Rust mirror of the register file exact:
        // it is pushed back into Lua at the start of the next instruction.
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
            {
                let inner = self.inner.borrow();
                if let Some(filter) = &inner.trace_trap {
                    let user = inner.csr_get(L_STATUS) & SR_S == 0;
                    let want = match filter.as_str() {
                        "user" => user,
                        "own" => !user,
                        _ => true,
                    };
                    if want {
                        eprintln!(
                            "TRAP pc=0x{:016X} cause=0x{:X} tval=0x{:X} user={} instret={}",
                            fault_pc,
                            cause,
                            tval,
                            user as u8,
                            inner.instret
                        );
                    }
                }
            }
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

    /// Execute up to `n` instructions inside a single host->Lua call.  The Lua
    /// side loops over `step()` and calls back into `tick()` once per
    /// instruction (timer service, halt detection); it returns early whenever
    /// the host has to take over (pending trap or halted PC).
    pub fn run_chunk(&mut self, n: usize) -> LuaResult<usize> {
        if self.dirty {
            // Only PC: the Lua tables own the register file while batching, and
            // pushing the stale Rust mirror would clobber it.
            self.sync_pc_to_lua()?;
            self.dirty = false;
        }
        // Count executed instructions through `instret` (bumped by the Lua-side
        // `tick` hook): when an instruction raises, the Lua call unwinds and
        // cannot return a count, but the work done still has to be accounted.
        let before = self.inner.borrow().instret;
        let res = self.run_fn.call::<i64>(n as i64);
        let (trap, exec_pc, after) = {
            let mut inner = self.inner.borrow_mut();
            (inner.trap.take(), inner.exec_pc, inner.instret)
        };
        let steps = (after - before) as usize;
        if let Err(e) = res {
            if trap.is_none() {
                return Err(e);
            }
        }
        let cur_pc: i64 = self.lua.globals().get("pc")?;
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.pc = (cur_pc as u64) & m;
        if let Some((cause, tval)) = trap {
            // A timer interrupt lands between instructions: resume at the
            // instruction that did not run yet.  Synchronous traps report the
            // instruction that faulted.
            // Report the instruction that was executing when the trap was
            // detected, matching the single-step path: `exec_pc` is refreshed
            // by every instruction fetch.
            let fault_pc = exec_pc;

            if self.legacy {
                self.handle_legacy_trap(cause, tval, fault_pc);
            } else {
                self.handle_trap(cause, tval, fault_pc);
            }
        }
        Ok(steps)
    }

    /// True once the program counter has stopped advancing (idle/wedge).
    pub fn halted(&self) -> bool {
        self.inner.borrow().halted
    }

    /// Forward the host's stdin to the guest console.  Bytes are queued and
    /// delivered from the idle loop via a host interrupt (see `tick`).
    pub fn enable_console(&mut self) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; 64];
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            loop {
                match lock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        self.inner.borrow_mut().con_rx = Some(rx);
    }

    pub fn run(&mut self, n: usize) -> LuaResult<()> {
        for _ in 0..n {
            self.step()?;
        }
        Ok(())
    }

    /// Developer micro-benchmark for the per-instruction host callbacks.
    /// Invoked through `weas-sim --bench N`.
    pub fn bench(&mut self, n: usize) -> LuaResult<()> {
        use std::time::Instant;
        let report = |what: &str, t: std::time::Duration, n: usize| {
            println!(
                "{what:<24} {n:>9} calls  {:>8.1} ns/call  ({:?})",
                t.as_nanos() as f64 / n as f64,
                t
            );
        };
        let st: String = self
            .lua
            .load("local ok, j = pcall(require, 'jit'); return ok and tostring(j.status()) or 'no jit'")
            .eval()?;
        println!("lua engine: {st}");
        let g = self.lua.globals();
        let mem: Table = g.get("Mem")?;
        let read: Function = mem.get("read")?;
        let write: Function = mem.get("write")?;
        let tick: Option<Function> = g.get("tick").ok();

        let pc: i64 = 0x1000;
        let t = Instant::now();
        for _ in 0..n {
            let _: i64 = read.call((&mem, 2i64, pc, "exec"))?;
        }
        report("Mem:read(exec)", t.elapsed(), n);

        let t = Instant::now();
        for _ in 0..n {
            let _: i64 = read.call((&mem, 4i64, pc, "load"))?;
        }
        report("Mem:read(load)", t.elapsed(), n);

        let t = Instant::now();
        for _ in 0..n {
            write.call::<()>((&mem, 1i64, pc, 0x41i64))?;
        }
        report("Mem:write", t.elapsed(), n);

        if let Some(tick) = tick {
            let t = Instant::now();
            for _ in 0..n {
                let _: bool = tick.call(pc)?;
            }
            report("tick", t.elapsed(), n);
        }

        // Boundary costs: Rust->Lua call into an empty function, and a Lua->host
        // callback (set_pc) that only stores a value.
        let nop: Function = self.lua.load("return function() end").eval()?;
        let t = Instant::now();
        for _ in 0..n {
            nop.call::<()>(())?;
        }
        report("empty Lua call", t.elapsed(), n);
        let set_pc: Function = g.get("set_pc")?;
        let t = Instant::now();
        for _ in 0..n {
            set_pc.call::<()>(0i64)?;
        }
        report("set_pc callback", t.elapsed(), n);

        // Full interpreter turn: a `jal x0, 0` at address 0 loops on itself.
        {
            let mut inner = self.inner.borrow_mut();
            inner.mem[..4].copy_from_slice(&0x0000_006Fu32.to_le_bytes());
        }
        self.pc = 0;
        self.dirty = true;
        self.sync_pc_to_lua()?;
        self.dirty = false;
        let t = Instant::now();
        let mut done = 0usize;
        while done < n {
            match self.step_fn.call::<()>(()) {
                Ok(()) => done += 1,
                Err(_) => break,
            }
        }
        report("step() (host callback)", t.elapsed(), done.max(1));
        Ok(())
    }

    pub fn handle_trap(&mut self, cause: u64, tval: u64, fault_pc: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let mut inner = self.inner.borrow_mut();
        inner.csr_set(CSR_MCAUSE, cause & m);
        inner.csr_set(CSR_MEPC, fault_pc & !1 & m);
        inner.csr_set(CSR_MTVAL, tval & m);
        let s = inner.csr_get(CSR_MSTATUS);
        let mut s = (s & !MSTATUS_MPIE) | ((s & MSTATUS_MIE) << 4);
        s &= !MSTATUS_MIE;
        s = (s & !MSTATUS_MPP) | ((inner.priv_mode & 3) << 11);
        inner.csr_set(CSR_MSTATUS, s & m);
        inner.priv_mode = 3;
        let mtvec = inner.csr_get(CSR_MTVEC);
        self.pc = if inner.chip.is_some() && mtvec & 3 == 3 {
            // QingKe V4F vector mode 3: the table at mtvec.base holds 32-bit
            // handler *addresses*, not RISC-V jump instructions. Standard
            // vectored mode (bit0 only) keeps the ISA semantics.
            let entry = (mtvec & !3) + ((cause & 0x7F) << 2);
            inner.mem_read_raw(4, entry & m).unwrap_or(0) & m
        } else if cause & 0x8000_0000_0000_0000 != 0 && mtvec & 1 != 0 {
            // Standard RISC-V vectored interrupt: instructions at base+4*cause.
            ((mtvec & !3) + ((cause & 0x7F) << 2)) & m
        } else {
            mtvec & !3 & m
        };
        self.dirty = true;
    }

    fn handle_legacy_trap(&mut self, cause: u64, tval: u64, fault_pc: u64) {
        // STATUS/CAUSE are 32-bit in the angel ABI, but EPC/BADVADDR/PC are
        // sign-extended 64-bit addresses; truncating them loses the high half.
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let sm = M32 as u64;
        // The 3.4 kernel's handle_exception swaps a4 with SUP1 and expects the
        // scratch slot to hold a kernel stack pointer.  Nothing writes SUP1
        // during early boot, so the first trap would otherwise swap in 0 and
        // the handler would store to a bogus address, trapping forever.  Seed
        // it from SUP0 (init_task) or, before that is initialised, from the
        // guest's current sp.
        let (sup0, sup1) = {
            let i = self.inner.borrow();
            (i.csr_get(0x500), i.csr_get(0x501))
        };
        if sup1 < 0x1000 {
            let mut seed = sup0;
            if seed < 0x1000 {
                if self.sync_from_lua().is_ok() {
                    seed = self.x[2];
                }
            }
            if seed >= 0x1000 {
                self.inner.borrow_mut().csr_set(0x501, seed);
            }
        }
        let mut inner = self.inner.borrow_mut();
        if inner.trace_htif {
            eprintln!(
                "LEGACYTRAP pc=0x{:016X} cause=0x{:X} tval=0x{:X} evec=0x{:X} status=0x{:X}",
                fault_pc,
                cause,
                tval,
                inner.csr_get(L_EVEC),
                inner.csr_get(L_STATUS)
            );
        }
        let status = inner.csr_get(L_STATUS);
        let mut s = status & !(SR_S | SR_PS | SR_EI | SR_PEI);
        if status & SR_S != 0 {
            s |= SR_PS;
        }
        if status & SR_EI != 0 {
            s |= SR_PEI;
        }
        s |= SR_S;
        inner.csr_set(L_STATUS, s & sm);
        inner.csr_set(L_EPC, fault_pc & m);
        inner.csr_set(L_CAUSE, cause & m);
        if matches!(cause & 0x7FFF_FFFF, 8..=11) {
            inner.csr_set(L_BADVADDR, tval & m);
        }
        self.pc = inner.csr_get(L_EVEC) & m;
        self.dirty = true;
    }

    // --------------------------------------------------------------- helpers
    /// Load a chip definition script and assemble the chip model from it.
    /// Must be called before loading the firmware.
    pub fn set_chip(&mut self, script: &str) -> Result<(), String> {
        let def = crate::defs::load_chip(script)?;
        self.set_chip_def(def)
    }

    fn set_chip_def(&mut self, def: crate::defs::ChipDef) -> Result<(), String> {
        let vendor_csrs = def.vendor_csrs.clone();
        let reset_pc = def.reset_pc;
        let name = def.name.clone();
        {
            let mut inner = self.inner.borrow_mut();
            inner.chip = Some(crate::chip::Chip::from_def(def));
            for csr in vendor_csrs {
                inner.csr_set(csr, 0);
            }
        }
        self.set_pc64(reset_pc);
        self.chip_name = name;
        Ok(())
    }

    /// Load a board netlist script and assemble everything it references.
    ///
    /// A board is the single entry point: its `chip` field names the chip
    /// definition script, which in turn carries the memory map, peripherals,
    /// IRQs and vendor CSRs. Passing only a board script is therefore enough
    /// to run firmware; an explicit `--chip` is still honoured and validated.
    pub fn set_board(&mut self, script: &str) -> Result<(), String> {
        let def = crate::defs::load_board(script)?;
        let name = def.name.clone();
        if self.inner.borrow().chip.is_none() {
            let Some(chip) = def.chip.as_deref() else {
                // Chip-less boards are legacy profiles (e.g. Linux/HTIF):
                // kernel, memory and console are configured by the board.
                self.board_name = Some(name);
                return Ok(());
            };
            let base = def.path.parent();
            let chip_def = crate::defs::load_chip_from(chip, base)?;
            self.set_chip_def(chip_def)?;
        }
        if let Some(chip) = def.chip.as_deref() {
            let current = self.inner.borrow().chip.as_ref().unwrap().name().to_string();
            if !current.eq_ignore_ascii_case(chip)
                && !current.eq_ignore_ascii_case(&format!("{chip}vct6"))
            {
                return Err(format!(
                    "board `{}` expects chip `{}` but `{}` is loaded",
                    def.name, chip, current
                ));
            }
        }
        if def.chip.is_some() {
            let inner = self.inner.borrow();
            let chip = inner.chip.as_ref().unwrap();
            crate::defs::validate_board(&def, chip.def())?;
        }
        let mut inner = self.inner.borrow_mut();
        let chip = inner.chip.as_mut().unwrap();
        chip.attach_board(crate::board::Board::from_def(def.clone()));
        chip.attach_script(&def)?;
        self.board_name = Some(name);
        Ok(())
    }

    pub fn has_chip(&self) -> bool {
        self.inner.borrow().chip.is_some()
    }

    pub fn chip_name(&self) -> &str {
        &self.chip_name
    }

    pub fn board_name(&self) -> Option<&str> {
        self.board_name.as_deref()
    }

    pub fn board_leds(&self) -> Vec<(String, bool)> {
        self.inner
            .borrow()
            .chip
            .as_ref()
            .map(|c| c.board_leds())
            .unwrap_or_default()
    }

    pub fn board_set_button(&mut self, name: &str, pressed: bool) -> Result<(), String> {
        let mut inner = self.inner.borrow_mut();
        let chip = inner
            .chip
            .as_mut()
            .ok_or_else(|| "no chip loaded".to_string())?;
        chip.board_set_button(name, pressed)
    }

    /// Transmitted bytes from the console UART, for diagnostics/tests.
    pub fn chip_tx_bytes(&self) -> Vec<u8> {
        self.inner.borrow().chip.as_ref().map(|c| c.tx_bytes().to_vec()).unwrap_or_default()
    }

    /// Lowest enabled PFIC interrupt currently pending, for board-level tests.
    pub fn chip_pending_irq(&self) -> Option<u32> {
        self.inner
            .borrow()
            .chip
            .as_ref()
            .and_then(|c| c.pending_irq())
    }

    /// Advance one chip tick without executing an instruction, for peripheral
    /// regression tests (timer/DMA/EXTI).
    pub fn chip_tick(&mut self) -> Option<u32> {
        self.inner
            .borrow_mut()
            .chip
            .as_mut()
            .and_then(|c| c.tick())
    }

    /// Clear a PFIC pending bit, for interrupt edge regression tests.
    pub fn chip_clear_irq(&mut self, irq: u32) {
        if let Some(chip) = self.inner.borrow_mut().chip.as_mut() {
            chip.clear_pending(irq);
        }
    }

    pub fn xlen(&self) -> u8 {
        self.xlen
    }

    pub fn is_legacy(&self) -> bool {
        self.legacy
    }

    /// Pull the register file back from Lua when the host has not touched it
    /// since the last step (the Lua tables are authoritative while running).
    /// Push only the program counter into the Lua state.
    fn sync_pc_to_lua(&self) -> LuaResult<()> {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.lua.globals().set("pc", (self.pc & m) as i64)
    }

    fn refresh_regs(&mut self) {
        if !self.dirty {
            let _ = self.sync_from_lua();
        }
    }

    pub fn get_reg(&mut self, i: usize) -> u32 {
        self.refresh_regs();
        self.x[i] as u32
    }

    pub fn get_reg64(&mut self, i: usize) -> u64 {
        self.refresh_regs();
        self.x[i]
    }

    pub fn set_reg(&mut self, i: usize, v: u32) {
        self.x[i] = v as u64;
        self.dirty = true;
    }

    pub fn set_reg64(&mut self, i: usize, v: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.x[i] = v & m;
        self.dirty = true;
    }

    pub fn signed_reg(&mut self, i: usize) -> i64 {
        self.refresh_regs();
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
        self.dirty = true;
    }

    pub fn set_pc64(&mut self, v: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.pc = v & m;
        self.dirty = true;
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

    /// Write a full 32-bit MMIO register in one bus transaction. `mem_write_bytes`
    /// intentionally writes byte-by-byte, which is wrong for OR-to-set PFIC
    /// registers used by the EVT IRQ tests and by guest `sw` instructions.
    pub fn mem_write_u32(&mut self, addr: u32, value: u32) {
        let mut inner = self.inner.borrow_mut();
        if let Some(chip) = &mut inner.chip {
            let _ = chip.write(4, addr as u64, value as u64);
            return;
        }
        let a = addr as usize;
        if a.checked_add(4).map_or(false, |end| end <= inner.mem.len()) {
            inner.mem[a..a + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    pub fn mem_write_bytes64(&mut self, addr: u64, data: &[u8]) {
        let mut inner = self.inner.borrow_mut();
        if let Some(chip) = &mut inner.chip {
            for (i, b) in data.iter().enumerate() {
                let _ = chip.write(1, addr + i as u64, *b as u64);
            }
            return;
        }
        let a = addr as usize;
        let end = (a + data.len()).min(inner.mem.len());
        if a < end {
            inner.mem[a..end].copy_from_slice(&data[..end - a]);
        }
    }

    pub fn mem_read_bytes(&self, addr: u32, len: usize) -> Vec<u8> {
        self.mem_read_bytes64(addr as u64, len)
    }

    pub fn mem_read_bytes64(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut inner = self.inner.borrow_mut();
        if let Some(chip) = &mut inner.chip {
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                out.push(chip.read(1, addr + i as u64).unwrap_or(Ok(0)).unwrap_or(0) as u8);
            }
            return out;
        }
        let a = addr as usize;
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
