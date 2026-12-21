// Copyright (C) weas.top team. All rights reserved.

//! Host-side architectural state for the pure-Rust RISC-V simulator.
//!
//! Instruction fetch / decode / execute lives in `isa.rs`; this module owns
//! every bit of architectural state: memory, CSRs, chip, TLB, HTIF, console,
//! timers and traps.

use std::cell::RefCell;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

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

// RISC-V Debug Spec 0.13 CSRs used by the debug module / debugger.
pub const CSR_DCSR: u16 = 0x7B0;
pub const CSR_DPC: u16 = 0x7B1;
pub const CSR_DSCRATCH0: u16 = 0x7B2;
pub const CSR_DSCRATCH1: u16 = 0x7B3;
// Hardware trigger CSRs: the engine does not implement triggers, so they read
// back as zero (tselect/tdata1..3 all zero advertises "no triggers").
const CSR_TRIGGERS: [u16; 4] = [0x7A0, 0x7A1, 0x7A2, 0x7A3];
const DCSR_XDEBUGVER: u64 = 4 << 28;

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
#[allow(dead_code)]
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
pub(crate) enum Access {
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

/// Architectural state of the machine (registers, memory, CSRs and chip model).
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
    pub(crate) instret: u64,
    pub(crate) cycle: u64,
    /// Pending trap: (cause, tval). Set by `raise` / faulting bus access.
    pub(crate) trap: Option<(u64, u64)>,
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
    pub(crate) cur_pc: u64,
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
    pub(crate) exec_pc: u64,
    /// Halt detection used by the batched `run` loop.
    #[allow(dead_code)]
    stuck_pc: u64,
    #[allow(dead_code)]
    stuck: u32,
    halted: bool,
    /// Core halt state (Debug Mode, dcsr.cause valid).  Part of the core state
    /// that a snapshot must preserve.
    pub(crate) debug_halted: bool,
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
            debug_halted: false,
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
            // Debug mode state (Debug Spec 0.13).
            CSR_DCSR, CSR_DPC, CSR_DSCRATCH0, CSR_DSCRATCH1,
            CSR_TRIGGERS[0], CSR_TRIGGERS[1], CSR_TRIGGERS[2], CSR_TRIGGERS[3],
            // Vendor-private CSRs come from the chip definition script and
            // are registered by `set_chip`, not hardcoded in the core.
        ] {
            inner.csr_set(reg, 0);
        }
        inner.csr_set(CSR_DCSR, DCSR_XDEBUGVER);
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
    pub(crate) fn service_console(&mut self, pc: u64) -> bool {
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
        // Triggers are not implemented: writes are ignored so tselect/tdata1
        // stay zero and debuggers enumerate no hardware triggers.
        if CSR_TRIGGERS.contains(&n) {
            return Ok(());
        }
        match n {
            // Debug CSRs: dpc keeps IALIGN alignment; dcsr.xdebugver is fixed
            // to 4 (Debug Spec 0.13) while the debugger owns the other bits.
            CSR_DPC => v &= !1,
            CSR_DCSR => v = (v & !DCSR_XDEBUGVER) | DCSR_XDEBUGVER,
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

    pub(crate) fn mem_read_raw(&mut self, width: usize, addr: u64) -> std::result::Result<u64, u64> {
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

    pub(crate) fn mem_write_raw(&mut self, width: usize, addr: u64, value: u64) -> std::result::Result<(), u64> {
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

    pub(crate) fn mem_read(&mut self, width: usize, addr: u64, access: Access) -> std::result::Result<u64, u64> {
        let cause = self.access_cause(access);
        let pa = self.translate(addr, access).map_err(|_| cause)?;
        self.mem_read_raw(width, pa).map_err(|_| cause)
    }

    pub(crate) fn mem_write(&mut self, width: usize, addr: u64, value: u64, access: Access) -> std::result::Result<(), u64> {
        let cause = self.access_cause(access);
        let pa = self.translate(addr, access).map_err(|_| cause)?;
        self.mem_write_raw(width, pa, value).map_err(|_| cause)
    }

    pub(crate) fn tick_timer(&mut self) {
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
    #[allow(dead_code)]
    pub(crate) fn tick_chip(&mut self, pc: u64) {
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

    pub(crate) fn do_mret(&mut self) -> u64 {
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

/// A RISC-V machine executing instructions with the pure-Rust engine.
pub struct Machine {
    inner: Rc<RefCell<Inner>>,
    cpu: crate::isa::Cpu,
    xlen: u8,
    legacy: bool,
    pub insn_count: usize,
    chip_name: String,
    board_name: Option<String>,
    /// PC a hart reset (debug module ndmreset / GDB reset) returns to.
    debug_reset_pc: u64,
}

impl Machine {
    /// Create a machine.  `kernel_path` selects the ISA profile by file name:
    /// a path containing "rv64" selects RV64IMAC (angel ABI), otherwise
    /// RV32IMAC.  Instruction semantics are compiled into Rust, so no Lua
    /// script is loaded.
    pub fn new<P: AsRef<Path>>(kernel_path: P) -> Result<Self, String> {
        Self::with_mem_size(kernel_path, 1 << 20)
    }

    pub fn with_mem_size<P: AsRef<Path>>(kernel_path: P, mem_size: usize) -> Result<Self, String> {
        let name = kernel_path
            .as_ref()
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or_default()
            .to_string();
        let rv64 = name.contains("rv64") || name.contains("RV64");
        let xlen = if rv64 { XLEN64 } else { XLEN32 };
        let legacy = rv64; // the rv64imac kernel uses the angel ABI
        let mut inner = Inner::new(mem_size, xlen);
        inner.set_legacy(legacy);
        let insn_count = if rv64 { 141 } else { 92 };
        Ok(Machine {
            inner: Rc::new(RefCell::new(inner)),
            cpu: crate::isa::Cpu::new(xlen, legacy),
            xlen,
            legacy,
            insn_count,
            chip_name: String::new(),
            board_name: None,
            debug_reset_pc: 0,
        })
    }

    /// Execute one instruction.
    pub fn step(&mut self) -> Result<(), String> {
        if self.inner.borrow().debug_halted {
            return Ok(());
        }
        if self.legacy {
            let raised = self.inner.borrow_mut().service_console(self.cpu.pc);
            if raised {
                let fault_pc = self.cpu.pc;
                self.handle_legacy_trap(LEGACY_CAUSE_HOST, 0, fault_pc);
                let mut inner = self.inner.borrow_mut();
                inner.instret += 1;
                inner.cycle += 1;
                inner.tick_timer();
                return Ok(());
            }
        }
        let fault_pc = self.cpu.pc;
        {
            let mut inner = self.inner.borrow_mut();
            if inner.trace_htif || inner.trace_wr.is_some() || inner.trace_rng.is_some() {
                inner.cur_pc = self.cpu.pc;
            }
            if inner.trace_wr.is_some() {
                inner.cur_regs = self.cpu.x;
            }
            if !inner.trace_pcs.is_empty() && inner.trace_pcs.contains(&self.cpu.pc) {
                let r = &self.cpu.x;
                eprintln!(
                    "TRACE pc=0x{:016X} instret={} ra={:016X} sp={:016X} a0={:016X} a1={:016X} a2={:016X} a3={:016X} a4={:016X} a5={:016X} a6={:016X} a7={:016X} s2={:016X} s3={:016X} s4={:016X}",
                    self.cpu.pc, inner.instret, r[1], r[2], r[10], r[11], r[12], r[13], r[14], r[15], r[16], r[17], r[18], r[19], r[20]
                );
            }
            if let Some((lo, hi)) = inner.trace_rng {
                let n = inner.instret;
                if n >= lo && n <= hi {
                    let pa = (self.cpu.pc & 0x7FFF_FFFF) as usize;
                    let insn = if pa + 4 <= inner.mem.len() {
                        u32::from_le_bytes([inner.mem[pa], inner.mem[pa + 1], inner.mem[pa + 2], inner.mem[pa + 3]])
                    } else { 0 };
                    let mut s = format!("STEP n={} pc=0x{:016X} insn=0x{:08X}", n, self.cpu.pc, insn);
                    for i in 1..32 { s.push_str(&format!(" x{}=0x{:X}", i, self.cpu.x[i])); }
                    eprintln!("{s}");
                }
            }
        }
        let res = {
            let mut inner = self.inner.borrow_mut();
            crate::isa::step(&mut self.cpu, &mut inner)
        };
        let (trap, exec_pc) = {
            let mut inner = self.inner.borrow_mut();
            inner.tick_timer();
            // A synchronous exception from `isa::step` always wins.  If none
            // was raised, advance the chip's counter-based peripherals and let
            // a pending PFIC interrupt become an asynchronous trap.  Without
            // this, SysTick/TIM/DMA firmware spins forever in its wait loop.
            if !self.legacy && inner.chip.is_some() && inner.trap.is_none() {
                inner.tick_chip(self.cpu.pc);
            }
            (inner.trap.take(), inner.exec_pc)
        };
        if res.is_err() && trap.is_none() {
            return Err("instruction raised without trap".to_string());
        }
        if let Some((cause, tval)) = trap {
            {
                let inner = self.inner.borrow();
                if let Some(filter) = &inner.trace_trap {
                    let user = inner.csr_get(L_STATUS) & SR_S == 0;
                    let want = match filter.as_str() { "user" => user, "own" => !user, _ => true };
                    if want {
                        eprintln!(
                            "TRAP pc=0x{:016X} cause=0x{:X} tval=0x{:X} user={} instret={}",
                            fault_pc.max(exec_pc), cause, tval, user as u8, inner.instret
                        );
                    }
                }
            }
            if !self.legacy && cause == 3 && self.debug_ebreak_enabled() {
                // `ebreak` with dcsr.ebreak{m,s,u}=1 enters Debug Mode instead
                // of raising a breakpoint trap.  This is how OpenOCD/GDB
                // software breakpoints stop the hart.
                self.debug_enter(1, fault_pc);
            } else if self.legacy {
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

    /// Execute up to `n` instructions, returning how many actually ran.
    pub fn run_chunk(&mut self, n: usize) -> Result<usize, String> {
        let before = self.inner.borrow().instret;
        let mut done = 0usize;
        for _ in 0..n {
            {
                let inner = self.inner.borrow();
                if inner.halted || inner.debug_halted {
                    break;
                }
            }
            self.step()?;
            done += 1;
            if self.inner.borrow().trap.is_some() { break; }
        }
        let _ = before;
        Ok(done)
    }

    pub fn halted(&self) -> bool { self.inner.borrow().halted }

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
                    Ok(n) => { if tx.send(buf[..n].to_vec()).is_err() { break; } }
                }
            }
        });
        self.inner.borrow_mut().con_rx = Some(rx);
    }

    pub fn run(&mut self, n: usize) -> Result<(), String> {
        for _ in 0..n { self.step()?; }
        Ok(())
    }

    /// Developer micro-benchmark for the pure-Rust engine.
    pub fn bench(&mut self, n: usize) -> Result<(), String> {
        use std::time::Instant;
        let report = |what: &str, t: std::time::Duration, n: usize| {
            println!("{what:<24} {n:>9} calls  {:>8.1} ns/call  ({:?})", t.as_nanos() as f64 / n as f64, t);
        };
        println!("engine: rust (no lua)");
        let saved_pc = self.cpu.pc;
        let saved_word = {
            let inner = self.inner.borrow();
            let a = 0usize;
            if a + 4 <= inner.mem.len() {
                Some((inner.mem[a], inner.mem[a + 1], inner.mem[a + 2], inner.mem[a + 3]))
            } else { None }
        };
        {
            let mut inner = self.inner.borrow_mut();
            inner.mem[..4].copy_from_slice(&0x0000_006Fu32.to_le_bytes());
        }
        self.cpu.pc = 0;
        let t = Instant::now();
        let mut done = 0usize;
        for _ in 0..n {
            let mut inner = self.inner.borrow_mut();
            if crate::isa::step(&mut self.cpu, &mut inner).is_ok() { done += 1; } else { break; }
            inner.trap = None;
        }
        report("step() (rust)", t.elapsed(), done.max(1));
        if let Some(w) = saved_word {
            let mut inner = self.inner.borrow_mut();
            inner.mem[..4].copy_from_slice(&[w.0, w.1, w.2, w.3]);
        }
        self.cpu.pc = saved_pc;
        Ok(())
    }

    // ---------------------------------------------------------- core debug API

    /// Set the address a hart reset (debug module ndmreset / GDB reset)
    /// returns to.  Normally the firmware entry point.
    pub fn set_debug_reset_pc(&mut self, pc: u64) {
        self.debug_reset_pc = pc;
    }

    /// Core halt state (Debug Mode).
    pub fn debug_halted(&self) -> bool {
        self.inner.borrow().debug_halted
    }

    /// Current PC as seen by a debugger (`pc` while running, `dpc` while
    /// halted, so a debugger reading pc gets the resume address).
    pub fn debug_pc(&self) -> u64 {
        let inner = self.inner.borrow();
        if inner.debug_halted {
            inner.csr_get(CSR_DPC) & self.cpu.mask()
        } else {
            self.cpu.pc & self.cpu.mask()
        }
    }

    fn debug_ebreak_enabled(&self) -> bool {
        let inner = self.inner.borrow();
        let dcsr = inner.csr_get(CSR_DCSR);
        match inner.priv_mode & 3 {
            3 => dcsr & (1 << 15) != 0,
            1 => dcsr & (1 << 13) != 0,
            0 => dcsr & (1 << 12) != 0,
            _ => false,
        }
    }

    /// Enter Debug Mode with `cause` and `pc` saved to dpc.
    pub fn debug_enter(&mut self, cause: u64, pc: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let pc = pc & !1 & m;
        self.cpu.pc = pc;
        let mut inner = self.inner.borrow_mut();
        inner.debug_halted = true;
        inner.trap = None;
        let prv = inner.priv_mode & 3;
        let mut dcsr = inner.csr_get(CSR_DCSR);
        dcsr &= !((0x7u64 << 6) | 3);
        dcsr = (dcsr & !DCSR_XDEBUGVER) | DCSR_XDEBUGVER;
        dcsr |= ((cause & 7) << 6) | prv;
        inner.csr_set(CSR_DCSR, dcsr & m);
        inner.csr_set(CSR_DPC, pc & m);
    }

    /// Halt the hart (debugger halt request, cause 3).  No-op if halted.
    pub fn debug_halt(&mut self, cause: u64) {
        if self.debug_halted() {
            return;
        }
        let pc = self.cpu.pc;
        self.debug_enter(cause, pc);
    }

    /// Resume from dpc.
    pub fn debug_resume(&mut self) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let mut inner = self.inner.borrow_mut();
        let dpc = inner.csr_get(CSR_DPC) & m;
        self.cpu.pc = dpc;
        inner.debug_halted = false;
        inner.trap = None;
    }

    /// Execute exactly one instruction while halted, then re-enter Debug Mode
    /// with dcsr.cause = 4 (single step).
    pub fn debug_step_once(&mut self) -> Result<(), String> {
        {
            let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
            let mut inner = self.inner.borrow_mut();
            if !inner.debug_halted {
                return Err("hart is not halted".to_string());
            }
            // Resume PC authority is dpc (a debugger may have just written it).
            self.cpu.pc = inner.csr_get(CSR_DPC) & m;
            inner.debug_halted = false;
            inner.trap = None;
        }
        let res = self.step();
        if !self.inner.borrow().debug_halted {
            let pc = self.cpu.pc;
            self.debug_enter(4, pc);
        }
        res
    }

    pub fn debug_read_gpr(&mut self, reg: usize) -> u64 {
        if reg == 0 || reg >= 32 {
            return 0;
        }
        self.cpu.x[reg] & self.cpu.mask()
    }

    pub fn debug_write_gpr(&mut self, reg: usize, value: u64) {
        if reg == 0 || reg >= 32 {
            return;
        }
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        self.cpu.x[reg] = value & m;
    }

    pub fn debug_read_csr(&mut self, csr: u16) -> Option<u64> {
        self.inner.borrow().csr_read(csr).ok()
    }

    pub fn debug_write_csr(&mut self, csr: u16, value: u64) -> bool {
        self.inner.borrow_mut().csr_write(csr, value).is_ok()
    }

    /// Physical memory read through the chip bus / flat RAM (no MMU), used by
    /// the debug module SBA and the GDB stub.
    pub fn debug_read_mem(&mut self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut inner = self.inner.borrow_mut();
        let mut i = 0usize;
        while i < len {
            let a = addr.wrapping_add(i as u64);
            let width = if a & 7 == 0 && i + 8 <= len {
                8
            } else if a & 3 == 0 && i + 4 <= len {
                4
            } else if a & 1 == 0 && i + 2 <= len {
                2
            } else {
                1
            };
            match inner.mem_read_raw(width, a) {
                Ok(v) => {
                    for k in 0..width {
                        out[i + k] = (v >> (8 * k)) as u8;
                    }
                    i += width;
                }
                Err(_) => {
                    out[i] = 0;
                    i += 1;
                }
            }
        }
        out
    }

    /// Physical memory write through the chip bus / flat RAM.
    pub fn debug_write_mem(&mut self, addr: u64, data: &[u8]) -> bool {
        let mut inner = self.inner.borrow_mut();
        let mut i = 0usize;
        let mut ok = true;
        while i < data.len() {
            let a = addr.wrapping_add(i as u64);
            let width = if a & 7 == 0 && i + 8 <= data.len() {
                8
            } else if a & 3 == 0 && i + 4 <= data.len() {
                4
            } else if a & 1 == 0 && i + 2 <= data.len() {
                2
            } else {
                1
            };
            let mut v = 0u64;
            for k in 0..width {
                v |= (data[i + k] as u64) << (8 * k);
            }
            if inner.mem_write_raw(width, a, v).is_err() {
                ok = false;
            }
            i += width;
        }
        ok
    }

    /// Hart reset requested by the debug module's ndmreset bit.
    pub fn debug_reset_hart(&mut self) {
        let reset_pc = self.debug_reset_pc;
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        for r in self.cpu.x.iter_mut() {
            *r = 0;
        }
        for f in self.cpu.f.iter_mut() {
            *f = 0;
        }
        self.cpu.reservation = None;
        self.cpu.pc = reset_pc & !1 & m;
        let mut inner = self.inner.borrow_mut();
        inner.debug_halted = false;
        inner.trap = None;
        inner.priv_mode = 3;
        for c in [
            CSR_MSTATUS, CSR_MIE, CSR_MTVEC, CSR_MSCRATCH, CSR_MEPC, CSR_MCAUSE, CSR_MTVAL,
            CSR_MIP, CSR_FCSR, CSR_FFLAGS, CSR_FRM,
        ] {
            inner.csr_set(c, 0);
        }
        inner.csr_set(CSR_DCSR, DCSR_XDEBUGVER);
        inner.csr_set(CSR_DPC, reset_pc & !1 & m);
        inner.csr_set(CSR_DSCRATCH0, 0);
        inner.csr_set(CSR_DSCRATCH1, 0);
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
        self.cpu.pc = if inner.chip.is_some() && mtvec & 3 == 3 {
            let entry = (mtvec & !3) + ((cause & 0x7F) << 2);
            inner.mem_read_raw(4, entry & m).unwrap_or(0) & m
        } else if cause & 0x8000_0000_0000_0000 != 0 && mtvec & 1 != 0 {
            ((mtvec & !3) + ((cause & 0x7F) << 2)) & m
        } else {
            mtvec & !3 & m
        };
    }

    fn handle_legacy_trap(&mut self, cause: u64, tval: u64, fault_pc: u64) {
        let m = if self.xlen == XLEN64 { M64 } else { M32 as u64 };
        let sm = M32 as u64;
        let (sup0, sup1) = {
            let i = self.inner.borrow();
            (i.csr_get(0x500), i.csr_get(0x501))
        };
        if sup1 < 0x1000 {
            let mut seed = sup0;
            if seed < 0x1000 { seed = self.cpu.x[2]; }
            if seed >= 0x1000 { self.inner.borrow_mut().csr_set(0x501, seed); }
        }
        let mut inner = self.inner.borrow_mut();
        if inner.trace_htif {
            eprintln!("LEGACYTRAP pc=0x{:016X} cause=0x{:X} tval=0x{:X} evec=0x{:X} status=0x{:X}",
                fault_pc, cause, tval, inner.csr_get(L_EVEC), inner.csr_get(L_STATUS));
        }
        let status = inner.csr_get(L_STATUS);
        let mut s = status & !(SR_S | SR_PS | SR_EI | SR_PEI);
        if status & SR_S != 0 { s |= SR_PS; }
        if status & SR_EI != 0 { s |= SR_PEI; }
        s |= SR_S;
        inner.csr_set(L_STATUS, s & sm);
        inner.csr_set(L_EPC, fault_pc & m);
        inner.csr_set(L_CAUSE, cause & m);
        if matches!(cause & 0x7FFF_FFFF, 8..=11) { inner.csr_set(L_BADVADDR, tval & m); }
        self.cpu.pc = inner.csr_get(L_EVEC) & m;
    }

    // --------------------------------------------------------------- helpers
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
            for csr in vendor_csrs { inner.csr_set(csr, 0); }
        }
        self.set_pc64(reset_pc);
        self.chip_name = name;
        Ok(())
    }

    pub fn set_board(&mut self, script: &str) -> Result<(), String> {
        let def = crate::defs::load_board(script)?;
        let name = def.name.clone();
        if self.inner.borrow().chip.is_none() {
            let Some(chip) = def.chip.as_deref() else {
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
                && !current.eq_ignore_ascii_case(&format!("{chip}vct6")) {
                return Err(format!("board `{}` expects chip `{}` but `{}` is loaded", def.name, chip, current));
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

    pub fn has_chip(&self) -> bool { self.inner.borrow().chip.is_some() }
    pub fn chip_name(&self) -> &str { &self.chip_name }
    pub fn board_name(&self) -> Option<&str> { self.board_name.as_deref() }

    pub fn board_leds(&self) -> Vec<(String, bool)> {
        self.inner.borrow().chip.as_ref().map(|c| c.board_leds()).unwrap_or_default()
    }

    pub fn board_set_button(&mut self, name: &str, pressed: bool) -> Result<(), String> {
        let mut inner = self.inner.borrow_mut();
        let chip = inner.chip.as_mut().ok_or_else(|| "no chip loaded".to_string())?;
        chip.board_set_button(name, pressed)
    }

    pub fn chip_tx_bytes(&self) -> Vec<u8> {
        self.inner.borrow().chip.as_ref().map(|c| c.tx_bytes().to_vec()).unwrap_or_default()
    }

    pub fn chip_pending_irq(&self) -> Option<u32> {
        self.inner.borrow().chip.as_ref().and_then(|c| c.pending_irq())
    }

    pub fn chip_tick(&mut self) -> Option<u32> {
        self.inner.borrow_mut().chip.as_mut().and_then(|c| c.tick())
    }

    pub fn chip_clear_irq(&mut self, irq: u32) {
        if let Some(chip) = self.inner.borrow_mut().chip.as_mut() { chip.clear_pending(irq); }
    }

    pub fn xlen(&self) -> u8 { self.xlen }
    pub fn is_legacy(&self) -> bool { self.legacy }

    pub fn get_reg(&mut self, i: usize) -> u32 { self.cpu.x[i] as u32 }
    pub fn get_reg64(&mut self, i: usize) -> u64 { self.cpu.x[i] & self.cpu.mask() }
    pub fn set_reg(&mut self, i: usize, v: u32) { self.cpu.x[i] = v as u64 & self.cpu.mask(); }
    pub fn set_reg64(&mut self, i: usize, v: u64) { self.cpu.x[i] = v & self.cpu.mask(); }

    pub fn signed_reg(&mut self, i: usize) -> i64 {
        let v = self.cpu.x[i] as u32;
        if v & 0x8000_0000 != 0 { v as i64 - 0x1_0000_0000 } else { v as i64 }
    }

    pub fn pc(&self) -> u32 { self.cpu.pc as u32 }
    pub fn pc64(&self) -> u64 { self.cpu.pc }
    pub fn set_pc(&mut self, v: u32) { self.cpu.pc = v as u64 & self.cpu.mask(); }
    pub fn set_pc64(&mut self, v: u64) { self.cpu.pc = v & self.cpu.mask(); }

    pub fn instret(&self) -> u64 { self.inner.borrow().instret }
    pub fn csr(&self, n: u16) -> u32 { self.inner.borrow().csr_read(n).unwrap_or(0) as u32 }
    pub fn csr64(&self, n: u16) -> u64 { self.inner.borrow().csr_read(n).unwrap_or(0) }
    pub fn set_csr(&mut self, n: u16, v: u32) { let _ = self.inner.borrow_mut().csr_write(n, v as u64); }
    pub fn set_csr64(&mut self, n: u16, v: u64) { let _ = self.inner.borrow_mut().csr_write(n, v); }

    pub fn mem(&self) -> Vec<u8> { self.inner.borrow().mem.clone() }
    pub fn mem_byte(&self, addr: u32) -> u8 { self.mem_read_bytes64(addr as u64, 1).first().copied().unwrap_or(0) }

    pub fn mem_write_bytes(&mut self, addr: u32, data: &[u8]) { self.mem_write_bytes64(addr as u64, data); }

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
            for (i, b) in data.iter().enumerate() { let _ = chip.write(1, addr + i as u64, *b as u64); }
            return;
        }
        let a = addr as usize;
        let end = (a + data.len()).min(inner.mem.len());
        if a < end { inner.mem[a..end].copy_from_slice(&data[..end - a]); }
    }

    pub fn mem_read_bytes(&self, addr: u32, len: usize) -> Vec<u8> { self.mem_read_bytes64(addr as u64, len) }

    pub fn mem_read_bytes64(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut inner = self.inner.borrow_mut();
        if let Some(chip) = &mut inner.chip {
            let mut out = Vec::with_capacity(len);
            for i in 0..len { out.push(chip.read(1, addr + i as u64).unwrap_or(Ok(0)).unwrap_or(0) as u8); }
            return out;
        }
        let a = addr as usize;
        let start = a.min(inner.mem.len());
        let end = a.saturating_add(len).min(inner.mem.len());
        if start >= end { Vec::new() } else { inner.mem[start..end].to_vec() }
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

impl crate::debug::DebugHart for Machine {
    fn xlen(&self) -> u8 {
        self.xlen
    }

    fn debug_halted(&self) -> bool {
        Machine::debug_halted(self)
    }

    fn debug_halt(&mut self, cause: u64) {
        Machine::debug_halt(self, cause);
    }

    fn debug_resume(&mut self) {
        Machine::debug_resume(self);
    }

    fn debug_step_once(&mut self) -> Result<(), String> {
        Machine::debug_step_once(self)
    }

    fn read_gpr(&mut self, reg: usize) -> u64 {
        self.debug_read_gpr(reg)
    }

    fn write_gpr(&mut self, reg: usize, value: u64) {
        self.debug_write_gpr(reg, value);
    }

    fn read_csr(&mut self, csr: u16) -> Option<u64> {
        self.debug_read_csr(csr)
    }

    fn write_csr(&mut self, csr: u16, value: u64) -> bool {
        self.debug_write_csr(csr, value)
    }

    fn read_mem(&mut self, addr: u64, len: usize) -> Vec<u8> {
        self.debug_read_mem(addr, len)
    }

    fn write_mem(&mut self, addr: u64, data: &[u8]) -> bool {
        self.debug_write_mem(addr, data)
    }

    fn reset_hart(&mut self) {
        self.debug_reset_hart();
    }
}
