//! RISC-V Debug Module (spec 0.13) and pluggable debug-wire codecs.
//!
//! The debug subsystem is split in three layers:
//!
//! * [`DebugHart`] is the core debug API implemented by [`Machine`]
//!   (halt/resume/step, GPR/CSR/memory access).  Halted is core state.
//! * [`DebugModule`] is the chip-level debug device: DM registers reached over
//!   DMI (dmcontrol/dmstatus/abstractcs/command/data/progbuf/SBA).  It drives
//!   the hart only through `DebugHart`.
//! * [`WireCodec`] translates a debug wire protocol into DMI transactions on
//!   the same [`DebugModule`].  `JtagDtmCodec` implements the 5-wire JTAG
//!   DTM (remote_bitbang); `SwdCodec` implements a two-wire SWD DP/AP codec
//!   that maps its MEM-AP DRW/TAR onto DMI.  Adding another debug wire only
//!   means implementing `WireCodec`.

/// Core-side debug operations.  Breakpoint comparison lives in the debug
/// module, never in the core.
pub trait DebugHart {
    fn xlen(&self) -> u8;
    fn debug_halted(&self) -> bool;
    /// Enter debug mode (halt) with the given dcsr.cause.
    fn debug_halt(&mut self, cause: u64);
    /// Leave debug mode, resuming at dpc.
    fn debug_resume(&mut self);
    /// Execute one instruction from dpc and re-enter debug mode (dcsr.step).
    fn debug_step_once(&mut self) -> Result<(), String>;
    fn read_gpr(&mut self, reg: usize) -> u64;
    fn write_gpr(&mut self, reg: usize, value: u64);
    fn read_csr(&mut self, csr: u16) -> Option<u64>;
    fn write_csr(&mut self, csr: u16, value: u64) -> bool;
    fn read_mem(&mut self, addr: u64, len: usize) -> Vec<u8>;
    fn write_mem(&mut self, addr: u64, data: &[u8]) -> bool;
    /// Hart reset (ndmreset): reset architectural state to `reset_pc`.
    fn reset_hart(&mut self);
}

// ---------------------------------------------------------------- DMI/DM map

pub const DMI_DATA0: u8 = 0x04;
pub const DMI_DATA1: u8 = 0x05;
pub const DMI_DATA11: u8 = 0x0f;
pub const DMI_DMCONTROL: u8 = 0x10;
pub const DMI_DMSTATUS: u8 = 0x11;
pub const DMI_HARTINFO: u8 = 0x12;
pub const DMI_HALTSUM0: u8 = 0x40;
pub const DMI_ABSTRACTCS: u8 = 0x16;
pub const DMI_COMMAND: u8 = 0x17;
pub const DMI_ABSTRACTAUTO: u8 = 0x18;
pub const DMI_NEXTDM: u8 = 0x1d;
pub const DMI_SBCS: u8 = 0x38;
pub const DMI_SBADDRESS0: u8 = 0x39;
pub const DMI_SBADDRESS1: u8 = 0x3a;
pub const DMI_SBDATA0: u8 = 0x3c;
pub const DMI_SBDATA1: u8 = 0x3d;
pub const DMI_SBDATA2: u8 = 0x3e;
pub const DMI_SBDATA3: u8 = 0x3f;

const DMCONTROL_ACTIVE: u32 = 1 << 0;
const DMCONTROL_NDMRESET: u32 = 1 << 1;
const DMCONTROL_ACKHAVERESET: u32 = 1 << 28;
const DMCONTROL_RESUMEREQ: u32 = 1 << 30;
const DMCONTROL_HALTREQ: u32 = 1 << 31;

const DMSTATUS_VERSION: u32 = 2; // Debug Spec 0.13
const DMSTATUS_IMPEBREAK: u32 = 1 << 22;
const DMSTATUS_ALLHAVERESET: u32 = 1 << 19;
const DMSTATUS_ANYHAVERESET: u32 = 1 << 18;
const DMSTATUS_ALLRESUMEACK: u32 = 1 << 17;
const DMSTATUS_ANYRESUMEACK: u32 = 1 << 16;
const DMSTATUS_ALLRUNNING: u32 = 1 << 11;
const DMSTATUS_ANYRUNNING: u32 = 1 << 10;
const DMSTATUS_ALLHALTED: u32 = 1 << 9;
const DMSTATUS_ANYHALTED: u32 = 1 << 8;
const DMSTATUS_AUTHENTICATED: u32 = 1 << 7;

const CMDERR_NONE: u8 = 0;
const CMDERR_NOT_SUPPORTED: u8 = 2;
const CMDERR_BUS: u8 = 5;

const CMD_CMDTYPE: u32 = 0xff << 24;
const CMD_CMDTYPE_ACCESS_REGISTER: u32 = 0;
const CMD_CMDTYPE_ACCESS_MEMORY: u32 = 2 << 24;
const CMD_AARSIZE: u32 = 7 << 20;
const CMD_AARPOSTINCREMENT: u32 = 1 << 19;
const CMD_POSTEXEC: u32 = 1 << 18;
const CMD_TRANSFER: u32 = 1 << 17;
const CMD_WRITE: u32 = 1 << 16;
const CMD_REGNO: u32 = 0xffff;

const SBCS_SBVERSION: u32 = 1 << 29;
const SBCS_SBBUSYERROR: u32 = 1 << 22;
const SBCS_SBREADONADDR: u32 = 1 << 20;
const SBCS_SBACCESS: u32 = 7 << 17;
const SBCS_SBAUTOINCREMENT: u32 = 1 << 16;
const SBCS_SBREADONDATA: u32 = 1 << 15;
const SBCS_SBERROR: u32 = 7 << 12;
const SBCS_SBACCESS64: u32 = 1 << 3;
const SBCS_SBACCESS32: u32 = 1 << 2;
const SBCS_SBACCESS16: u32 = 1 << 1;
const SBCS_SBACCESS8: u32 = 1 << 0;
const SBCS_WRITABLE: u32 = SBCS_SBREADONADDR
    | SBCS_SBACCESS
    | SBCS_SBAUTOINCREMENT
    | SBCS_SBREADONDATA
    | SBCS_SBERROR
    | SBCS_SBBUSYERROR;

const CSR_DCSR: u16 = 0x7b0;
const DCSR_STEP: u64 = 1 << 2;

/// The chip-level RISC-V Debug Module.  All DMI register semantics follow
/// Debug Spec v0.13.  `progbufsize = 0` and `hartinfo = 0`: the DM implements
/// abstract register commands, abstract memory commands and system bus access
/// (SBA version 1).
pub struct DebugModule {
    active: bool,
    havereset: bool,
    resumeack: bool,
    cmderr: u8,
    data: [u32; 12],
    abstractauto: u32,
    /// Last abstract command written, replayed by abstractauto.
    auto_command: u32,
    sbcs_ctrl: u32,
    sbaddress: u64,
    sbdata: [u32; 4],
    /// ndmreset currently asserted.
    in_reset: bool,
    idcode: u32,
}

impl Default for DebugModule {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugModule {
    pub fn new() -> Self {
        Self {
            active: false,
            havereset: false,
            resumeack: false,
            cmderr: CMDERR_NONE,
            data: [0; 12],
            abstractauto: 0,
            auto_command: 0,
            sbcs_ctrl: 0,
            sbaddress: 0,
            sbdata: [0; 4],
            in_reset: false,
            idcode: 0x1000_0001,
        }
    }

    pub fn idcode(&self) -> u32 {
        self.idcode
    }

    pub fn set_idcode(&mut self, idcode: u32) {
        self.idcode = idcode;
    }

    fn dmstatus(&mut self, hart: &mut dyn DebugHart) -> u32 {
        let mut s = DMSTATUS_VERSION | DMSTATUS_AUTHENTICATED | DMSTATUS_IMPEBREAK;
        if self.havereset {
            s |= DMSTATUS_ANYHAVERESET | DMSTATUS_ALLHAVERESET;
        }
        if self.resumeack {
            s |= DMSTATUS_ANYRESUMEACK | DMSTATUS_ALLRESUMEACK;
        }
        if hart.debug_halted() {
            s |= DMSTATUS_ANYHALTED | DMSTATUS_ALLHALTED;
        } else {
            s |= DMSTATUS_ANYRUNNING | DMSTATUS_ALLRUNNING;
        }
        s
    }

    fn sbcs_read(&self, hart: &dyn DebugHart) -> u32 {
        let xlen = hart.xlen() as u32;
        let mut cap = SBCS_SBVERSION | SBCS_SBACCESS8 | SBCS_SBACCESS16 | SBCS_SBACCESS32;
        if xlen == 64 {
            cap |= (64 << 5) | SBCS_SBACCESS64;
        } else {
            cap |= 32 << 5;
        }
        cap | (self.sbcs_ctrl & SBCS_WRITABLE)
    }

    fn sb_access_bytes(&self) -> usize {
        1usize << ((self.sbcs_ctrl & SBCS_SBACCESS) >> 17)
    }

    fn sba_read_now(&mut self, hart: &mut dyn DebugHart) {
        let bytes = self.sb_access_bytes().min(16);
        let addr = self.sbaddress;
        let buf = hart.read_mem(addr, bytes);
        let mut words = [0u32; 4];
        for (i, chunk) in buf.chunks(4).take(4).enumerate() {
            let mut w = [0u8; 4];
            w[..chunk.len()].copy_from_slice(chunk);
            words[i] = u32::from_le_bytes(w);
        }
        self.sbdata = words;
        if self.sbcs_ctrl & SBCS_SBAUTOINCREMENT != 0 {
            self.sbaddress = addr.wrapping_add(bytes as u64);
        }
    }

    fn sba_write_commit(&mut self, hart: &mut dyn DebugHart) {
        let bytes = self.sb_access_bytes().min(16);
        let mut buf = Vec::with_capacity(bytes);
        for w in self.sbdata.iter() {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        buf.truncate(bytes);
        let addr = self.sbaddress;
        if !hart.write_mem(addr, &buf) {
            self.sbcs_ctrl = (self.sbcs_ctrl & !SBCS_SBERROR) | (2 << 12);
        }
        if self.sbcs_ctrl & SBCS_SBAUTOINCREMENT != 0 {
            self.sbaddress = addr.wrapping_add(bytes as u64);
        }
    }

    /// DMI read.  Returns `None` when the module reports a failed operation.
    pub fn dmi_read(&mut self, hart: &mut dyn DebugHart, addr: u8) -> Option<u32> {
        let out = self.dmi_read_inner(hart, addr);
        if dmi_trace() {
            match out {
                Some(v) => eprintln!("dmi_read  0x{addr:02x} -> 0x{v:08x}"),
                None => eprintln!("dmi_read  0x{addr:02x} -> error"),
            }
        }
        out
    }

    fn dmi_read_inner(&mut self, hart: &mut dyn DebugHart, addr: u8) -> Option<u32> {
        match addr {
            DMI_DATA0..=DMI_DATA11 => Some(self.data[(addr - DMI_DATA0) as usize]),
            // Single-hart DM: hartsel/hasel are WARL fields that read as 0.
            DMI_DMCONTROL => Some(self.active as u32),
            DMI_DMSTATUS => Some(self.dmstatus(hart)),
            DMI_HARTINFO => Some(0),
            DMI_HALTSUM0 => Some(hart.debug_halted() as u32),
            DMI_ABSTRACTCS => Some(((self.cmderr as u32) << 8) | 12),
            DMI_ABSTRACTAUTO => Some(self.abstractauto),
            DMI_NEXTDM => Some(0),
            DMI_SBCS => Some(self.sbcs_read(hart)),
            DMI_SBADDRESS0 => Some(self.sbaddress as u32),
            DMI_SBADDRESS1 => Some((self.sbaddress >> 32) as u32),
            DMI_SBDATA0 => {
                let value = self.sbdata[0];
                if self.sbcs_ctrl & SBCS_SBREADONDATA != 0 {
                    self.sba_read_now(hart);
                }
                Some(value)
            }
            DMI_SBDATA1..=DMI_SBDATA3 => Some(self.sbdata[(addr - DMI_SBDATA0) as usize]),
            _ => None,
        }
    }

    /// DMI write.  Returns false when the operation failed.
    pub fn dmi_write(&mut self, hart: &mut dyn DebugHart, addr: u8, value: u32) -> bool {
        let ok = self.dmi_write_inner(hart, addr, value);
        if dmi_trace() {
            eprintln!("dmi_write 0x{addr:02x} <- 0x{value:08x} ({ok})");
        }
        ok
    }

    fn dmi_write_inner(&mut self, hart: &mut dyn DebugHart, addr: u8, value: u32) -> bool {
        match addr {
            DMI_DATA0..=DMI_DATA11 => {
                let idx = (addr - DMI_DATA0) as usize;
                self.data[idx] = value;
                if self.abstractauto & (1 << idx) != 0 {
                    let cmd = self.auto_command;
                    self.execute_command(hart, cmd);
                }
                true
            }
            DMI_DMCONTROL => self.write_dmcontrol(hart, value),
            DMI_ABSTRACTCS => {
                self.cmderr &= !(((value >> 8) & 7) as u8);
                true
            }
            DMI_COMMAND => {
                self.auto_command = value;
                self.execute_command(hart, value);
                true
            }
            DMI_ABSTRACTAUTO => {
                self.abstractauto = value;
                true
            }
            DMI_SBCS => {
                if value & SBCS_SBBUSYERROR != 0 {
                    self.sbcs_ctrl &= !SBCS_SBBUSYERROR;
                }
                if value & SBCS_SBERROR != 0 {
                    self.sbcs_ctrl &= !SBCS_SBERROR;
                }
                let wr = value & SBCS_WRITABLE;
                self.sbcs_ctrl = (self.sbcs_ctrl & !(SBCS_WRITABLE & !(SBCS_SBERROR | SBCS_SBBUSYERROR)))
                    | (wr & !(SBCS_SBERROR | SBCS_SBBUSYERROR));
                true
            }
            DMI_SBADDRESS0 => {
                self.sbaddress = (self.sbaddress & !0xffff_ffff) | value as u64;
                if self.sbcs_ctrl & SBCS_SBREADONADDR != 0 {
                    self.sba_read_now(hart);
                }
                true
            }
            DMI_SBADDRESS1 => {
                self.sbaddress = (self.sbaddress & 0xffff_ffff) | ((value as u64) << 32);
                true
            }
            DMI_SBDATA0 => {
                self.sbdata[0] = value;
                self.sba_write_commit(hart);
                true
            }
            DMI_SBDATA1..=DMI_SBDATA3 => {
                self.sbdata[(addr - DMI_SBDATA0) as usize] = value;
                true
            }
            _ => false,
        }
    }

    fn write_dmcontrol(&mut self, hart: &mut dyn DebugHart, value: u32) -> bool {
        if value & DMCONTROL_ACTIVE == 0 {
            // Writing dmactive=0 resets the DM; other fields are ignored.
            let idcode = self.idcode;
            *self = DebugModule::new();
            self.idcode = idcode;
            return true;
        }
        self.active = true;
        if value & DMCONTROL_ACKHAVERESET != 0 {
            self.havereset = false;
        }

        let ndmreset = value & DMCONTROL_NDMRESET != 0;
        let haltreq = value & DMCONTROL_HALTREQ != 0;
        let resumereq = value & DMCONTROL_RESUMEREQ != 0;

        if ndmreset && !self.in_reset {
            self.in_reset = true;
            hart.reset_hart();
            self.havereset = true;
            // While ndmreset is asserted the hart stays in reset.
            if haltreq {
                hart.debug_halt(3);
            }
            return true;
        }
        if !ndmreset && self.in_reset {
            self.in_reset = false;
            if haltreq {
                hart.debug_halt(3);
            } else if hart.debug_halted() {
                hart.debug_resume();
                self.resumeack = true;
            }
            return true;
        }
        if self.in_reset {
            return true;
        }
        if haltreq {
            hart.debug_halt(3);
        }
        if resumereq {
            if hart.debug_halted() {
                let step = hart.read_csr(CSR_DCSR).map_or(false, |d| d & DCSR_STEP != 0);
                if step {
                    let _ = hart.debug_step_once();
                } else {
                    hart.debug_resume();
                }
            }
            self.resumeack = true;
        }
        true
    }

    /// Register access command (cmdtype 0) / memory access command (cmdtype 2).
    fn execute_command(&mut self, hart: &mut dyn DebugHart, command: u32) {
        if self.cmderr != CMDERR_NONE {
            // Commands are ignored while an error is latched.
            return;
        }
        let cmdtype = command & CMD_CMDTYPE;
        if cmdtype == CMD_CMDTYPE_ACCESS_REGISTER {
            self.exec_register_command(hart, command);
        } else if cmdtype == CMD_CMDTYPE_ACCESS_MEMORY {
            self.exec_memory_command(hart, command);
        } else if command & CMD_POSTEXEC != 0 {
            // Nothing to execute: no program buffer is implemented.
            self.cmderr = CMDERR_NOT_SUPPORTED;
        } else {
            self.cmderr = CMDERR_NOT_SUPPORTED;
        }
    }

    fn exec_register_command(&mut self, hart: &mut dyn DebugHart, command: u32) {
        let xlen = hart.xlen() as u32;
        let aarsize = (command & CMD_AARSIZE) >> 20;
        let write = command & CMD_WRITE != 0;
        let transfer = command & CMD_TRANSFER != 0;
        let postinc = command & CMD_AARPOSTINCREMENT != 0;
        let regno = (command & CMD_REGNO) as u16;

        if !transfer {
            if command & CMD_POSTEXEC != 0 {
                self.cmderr = CMDERR_NOT_SUPPORTED;
            }
            return;
        }
        // 64-bit accesses are only supported on an RV64 hart.
        if aarsize == 3 && xlen < 64 {
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        }
        if aarsize > 3 {
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        }

        if regno < 0x1000 {
            let csr = regno;
            if write {
                let mut value = self.data[0] as u64;
                if aarsize == 3 {
                    value |= (self.data[1] as u64) << 32;
                }
                if !hart.write_csr(csr, value) {
                    self.cmderr = CMDERR_NOT_SUPPORTED;
                }
            } else {
                let Some(value) = hart.read_csr(csr) else {
                    self.cmderr = CMDERR_NOT_SUPPORTED;
                    return;
                };
                self.data[0] = value as u32;
                if aarsize == 3 {
                    self.data[1] = (value >> 32) as u32;
                }
            }
        } else if (0x1000..0x1020).contains(&regno) {
            let n = (regno - 0x1000) as usize;
            if write {
                let mut value = self.data[0] as u64;
                if aarsize == 3 {
                    value |= (self.data[1] as u64) << 32;
                }
                hart.write_gpr(n, value);
            } else {
                let value = hart.read_gpr(n);
                self.data[0] = value as u32;
                if aarsize == 3 {
                    self.data[1] = (value >> 32) as u32;
                }
            }
        } else if (0x1020..0x1040).contains(&regno) {
            // No floating point unit is modelled.
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        } else {
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        }

        if postinc && (0x1000..0x1020).contains(&regno) {
            let n = (regno - 0x1000) as usize;
            let cur = hart.read_gpr(n);
            let raw = if aarsize == 3 { cur } else { cur & 0xffff_ffff };
            hart.write_gpr(n, raw.wrapping_add(1 << aarsize));
        }
    }

    fn exec_memory_command(&mut self, hart: &mut dyn DebugHart, command: u32) {
        let xlen = hart.xlen() as u32;
        let aamsize = (command & CMD_AARSIZE) >> 20;
        let write = command & CMD_WRITE != 0;
        let postinc = command & CMD_AARPOSTINCREMENT != 0;
        let regno = (command & CMD_REGNO) as u16;
        let bytes = 1usize << aamsize;
        if bytes > 8 || (bytes > 4 && xlen < 64) {
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        }
        // The memory address comes from a GPR (regno 0x1000+n) or the program
        // buffer (unimplemented).  For register-indexed memory access the
        // spec puts the address in the named GPR.
        let addr = if (0x1000..0x1020).contains(&regno) {
            let n = (regno - 0x1000) as usize;
            hart.read_gpr(n)
        } else if regno < 0x1000 {
            // Program buffer style arg0 in GPR 0x1000+regno is not used here.
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        } else {
            self.cmderr = CMDERR_NOT_SUPPORTED;
            return;
        };
        if write {
            let mut buf = Vec::with_capacity(bytes);
            buf.extend_from_slice(&self.data[0].to_le_bytes());
            buf.extend_from_slice(&self.data[1].to_le_bytes());
            buf.truncate(bytes);
            if !hart.write_mem(addr, &buf) {
                self.cmderr = CMDERR_BUS;
                return;
            }
        } else {
            let buf = hart.read_mem(addr, bytes);
            if buf.len() != bytes {
                self.cmderr = CMDERR_BUS;
                return;
            }
            let mut w0 = [0u8; 4];
            let mut w1 = [0u8; 4];
            for (i, b) in buf.iter().enumerate() {
                if i < 4 {
                    w0[i] = *b;
                } else {
                    w1[i - 4] = *b;
                }
            }
            self.data[0] = u32::from_le_bytes(w0);
            self.data[1] = u32::from_le_bytes(w1);
        }
        if postinc && (0x1000..0x1020).contains(&regno) {
            let n = (regno - 0x1000) as usize;
            hart.write_gpr(n, addr.wrapping_add(bytes as u64));
        }
    }
}

fn dmi_trace() -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("WEAS_DMI_TRACE").is_ok())
}

// -------------------------------------------------------------- wire codecs

/// Pluggable debug-wire protocol codec.  One `feed` call consumes one byte
/// from the transport, drives the shared [`DebugModule`] through DMI, and
/// returns the bytes to send back on the wire (if any).
pub trait WireCodec {
    fn name(&self) -> &'static str;
    fn reset(&mut self);
    fn feed(&mut self, byte: u8, dm: &mut DebugModule, hart: &mut dyn DebugHart) -> Vec<u8>;
}

pub fn codec_by_name(name: &str, idcode: u32) -> Option<Box<dyn WireCodec>> {
    match name {
        "jtag" | "jtag-dtm" | "remote_bitbang" => Some(Box::new(JtagDtmCodec::new(idcode))),
        "swd" => Some(Box::new(SwdCodec::new())),
        _ => None,
    }
}

pub const WIRE_CODEC_NAMES: &[&str] = &["jtag", "swd"];

// ------------------------------------------------------------------ JTAG DTM

const IR_IDCODE: u32 = 0x01;
const IR_DTMCS: u32 = 0x10;
const IR_DMI: u32 = 0x11;

const DMI_OP_STATUS_SUCCESS: u64 = 0;
const DMI_OP_STATUS_FAILED: u64 = 2;
const DMI_OP_READ: u64 = 1;
const DMI_OP_WRITE: u64 = 2;

const DTM_DMI_DATA_OFFSET: u32 = 2;
const DTM_DMI_ADDRESS_OFFSET: u32 = 34;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TapState {
    TestLogicReset,
    RunTestIdle,
    SelectDrScan,
    CaptureDr,
    ShiftDr,
    Exit1Dr,
    PauseDr,
    Exit2Dr,
    UpdateDr,
    SelectIrScan,
    CaptureIr,
    ShiftIr,
    Exit1Ir,
    PauseIr,
    Exit2Ir,
    UpdateIr,
}

const TAP_NEXT: [[TapState; 2]; 16] = {
    use TapState::*;
    [
        [RunTestIdle, TestLogicReset], // TestLogicReset
        [RunTestIdle, SelectDrScan],   // RunTestIdle
        [CaptureDr, SelectIrScan],     // SelectDrScan
        [ShiftDr, Exit1Dr],            // CaptureDr
        [ShiftDr, Exit1Dr],            // ShiftDr
        [PauseDr, UpdateDr],           // Exit1Dr
        [PauseDr, Exit2Dr],            // PauseDr
        [ShiftDr, UpdateDr],           // Exit2Dr
        [RunTestIdle, SelectDrScan],   // UpdateDr
        [CaptureIr, TestLogicReset],   // SelectIrScan
        [ShiftIr, Exit1Ir],            // CaptureIr
        [ShiftIr, Exit1Ir],            // ShiftIr
        [PauseIr, UpdateIr],           // Exit1Ir
        [PauseIr, Exit2Ir],            // PauseIr
        [ShiftIr, UpdateIr],           // Exit2Ir
        [RunTestIdle, SelectDrScan],   // UpdateIr
    ]
};

/// JTAG Debug Transport Module (Debug Spec 0.13, 5-bit IR, 41-bit DMI scan)
/// decoding OpenOCD's remote_bitbang pin protocol.
pub struct JtagDtmCodec {
    abits: u32,
    idcode: u32,
    tck: bool,
    tms: bool,
    tdi: bool,
    tdo: bool,
    state: TapState,
    dr: u64,
    dr_length: u32,
    ir: u32,
    ir_shift: u32,
    dtmcontrol: u64,
    /// Response register captured on the next DMI DR scan.
    dmi: u64,
    dmistat: u64,
}

impl JtagDtmCodec {
    pub fn new(idcode: u32) -> Self {
        Self {
            abits: 7,
            idcode,
            tck: false,
            tms: false,
            tdi: false,
            tdo: false,
            state: TapState::TestLogicReset,
            dr: 0,
            dr_length: 0,
            ir: IR_IDCODE,
            ir_shift: 1,
            dtmcontrol: (7u64 << 4) | 1,
            dmi: 0,
            dmistat: DMI_OP_STATUS_SUCCESS,
        }
    }

    fn capture_dr(&mut self) {
        match self.ir {
            IR_IDCODE => {
                self.dr = self.idcode as u64;
                self.dr_length = 32;
            }
            IR_DTMCS => {
                // version[3:0], abits[9:4], dmistat[11:10], idle[14:12],
                // dmireset[16], dmihardreset[17] (Debug Spec 0.13).
                let v = (self.dtmcontrol & !(3 << 10)) | (self.dmistat << 10);
                self.dr = v;
                self.dr_length = 32;
            }
            IR_DMI => {
                let v = (self.dmi & !3) | self.dmistat;
                self.dr = v;
                self.dr_length = self.abits + 34;
            }
            _ => {
                self.dr = 0;
                self.dr_length = 1;
            }
        }
    }

    fn update_dr(&mut self, dm: &mut DebugModule, hart: &mut dyn DebugHart) {
        if self.ir == IR_DTMCS {
            if self.dr & (1 << 16) != 0 {
                self.dmistat = DMI_OP_STATUS_SUCCESS;
            }
            if self.dr & (1 << 17) != 0 {
                self.reset();
            }
        } else if self.ir == IR_DMI && self.dmistat == DMI_OP_STATUS_SUCCESS {
            let op = self.dr & 3;
            let data = ((self.dr >> DTM_DMI_DATA_OFFSET) & 0xffff_ffff) as u32;
            let address = ((self.dr >> DTM_DMI_ADDRESS_OFFSET) & 0x7f) as u8;
            self.dmi = self.dr;
            let mut success = true;
            if op == DMI_OP_READ {
                match dm.dmi_read(hart, address) {
                    Some(value) => {
                        self.dmi = (self.dmi & !(0xffff_ffffu64 << DTM_DMI_DATA_OFFSET))
                            | ((value as u64) << DTM_DMI_DATA_OFFSET);
                    }
                    None => success = false,
                }
            } else if op == DMI_OP_WRITE {
                success = dm.dmi_write(hart, address, data);
            }
            if !success {
                self.dmistat = DMI_OP_STATUS_FAILED;
            }
        }
    }

    fn set_pins(&mut self, tck: bool, tms: bool, tdi: bool, dm: &mut DebugModule, hart: &mut dyn DebugHart) {
        if !self.tck && tck {
            // Rising edge: target samples TMS/TDI and advances the TAP.
            match self.state {
                TapState::ShiftDr => {
                    self.dr >>= 1;
                    self.dr |= (tdi as u64) << (self.dr_length - 1);
                }
                TapState::CaptureIr => {
                    self.ir_shift = 1;
                }
                TapState::ShiftIr => {
                    self.ir_shift >>= 1;
                    self.ir_shift |= (tdi as u32) << 4;
                }
                _ => {}
            }
            self.state = TAP_NEXT[self.state as usize][tms as usize];
        } else if self.tck && !tck {
            // Falling edge: TDO updates / capture / update actions.
            match self.state {
                TapState::TestLogicReset => {
                    self.ir = IR_IDCODE;
                    self.dr = 0;
                }
                TapState::CaptureDr => self.capture_dr(),
                TapState::ShiftDr => self.tdo = self.dr & 1 != 0,
                TapState::UpdateDr => self.update_dr(dm, hart),
                TapState::ShiftIr => self.tdo = self.ir_shift & 1 != 0,
                TapState::UpdateIr => self.ir = self.ir_shift & 0x1f,
                _ => {}
            }
        }
        self.tck = tck;
        self.tms = tms;
        self.tdi = tdi;
    }
}

impl WireCodec for JtagDtmCodec {
    fn name(&self) -> &'static str {
        "jtag-dtm013"
    }

    fn reset(&mut self) {
        self.state = TapState::TestLogicReset;
        self.dmistat = DMI_OP_STATUS_SUCCESS;
        self.dmi = 0;
        self.ir = IR_IDCODE;
        self.ir_shift = 1;
        self.tdo = false;
    }

    fn feed(&mut self, byte: u8, dm: &mut DebugModule, hart: &mut dyn DebugHart) -> Vec<u8> {
        match byte {
            b'0'..=b'7' => {
                let v = byte - b'0';
                let tck = v & 4 != 0;
                let tms = v & 2 != 0;
                let tdi = v & 1 != 0;
                self.set_pins(tck, tms, tdi, dm, hart);
                Vec::new()
            }
            b'R' => vec![if self.tdo { b'1' } else { b'0' }],
            // remote_bitbang reset commands: 'r' none, 's' srst, 't' trst,
            // 'u' both.  Only TAP reset matters here (reset_config none sends
            // 'r' at init, trst resets the TAP).
            b'r' | b't' | b'u' => {
                self.reset();
                Vec::new()
            }
            b's' => Vec::new(),
            b'B' | b'b' => Vec::new(), // blink LED
            _ => Vec::new(),
        }
    }
}

// ------------------------------------------------------------------ SWD DP/AP

const SWD_DPIDR: u32 = 0x0bc1_2477;
const SWD_ACK_OK: u32 = 0b001; // transmitted LSB first: 1,0,0

#[derive(Clone, Copy, PartialEq, Eq)]
enum SwdState {
    Idle,
    Request,
    /// Target drives ACK then (for a read) or host turns around (for write).
    Ack,
    TurnToWrite,
    DataWrite,
    DataRead,
    TurnAfterRead,
}

/// Two-wire SWD (ARM ADIv5-ish DP + one MEM-AP) codec.  The AP's DRW/TAR
/// pair maps onto the DM DMI address space, so the same debug module is
/// reachable over SWD.  Host pin commands follow OpenOCD's remote_bitbang
/// SWD extension: `O`/`o` drive direction, `d`..`g` = swclk/swdio,
/// `c`/`R` sample SWDIO.
pub struct SwdCodec {
    clk: bool,
    host_io: bool,
    host_drives: bool,
    target_out: bool,
    state: SwdState,
    ones_run: u32,
    in_line_reset: bool,
    req_bits: u32,
    req_count: u8,
    ack_index: u8,
    ack_bits: u32,
    data_index: u8,
    data_in: u32,
    read_value: u32,
    request: SwdRequest,
    // DP/AP registers
    dp_select: u32,
    ctrl_stat: u32,
    ap_csw: u32,
    ap_tar: u32,
    rdbuff: u32,
    last_ap_read: u32,
}

#[derive(Clone, Copy, Default)]
struct SwdRequest {
    apndp: bool,
    rnw: bool,
    addr: u8, // A[3:2] in bits 3:2
}

impl Default for SwdCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl SwdCodec {
    pub fn new() -> Self {
        Self {
            clk: false,
            host_io: false,
            host_drives: true,
            target_out: false,
            state: SwdState::Idle,
            ones_run: 0,
            in_line_reset: false,
            req_bits: 0,
            req_count: 0,
            ack_index: 0,
            ack_bits: SWD_ACK_OK,
            data_index: 0,
            data_in: 0,
            read_value: 0,
            request: SwdRequest::default(),
            dp_select: 0,
            ctrl_stat: 0,
            ap_csw: 0,
            ap_tar: 0,
            rdbuff: 0,
            last_ap_read: 0,
        }
    }

    /// Current SWDIO line value: target drives while host is not driving.
    fn line(&self) -> bool {
        if self.host_drives {
            self.host_io
        } else {
            self.target_out
        }
    }

    fn parity32(v: u32) -> bool {
        v.count_ones() & 1 != 0
    }

    fn finish_request(&mut self, dm: &mut DebugModule, hart: &mut dyn DebugHart) {
        // Decode the request: start(1), apndp, rnw, a2, a3, parity, stop(0), park(1)
        let bits = self.req_bits;
        let start = bits & 1 != 0;
        let apndp = bits & (1 << 1) != 0;
        let rnw = bits & (1 << 2) != 0;
        let a2 = bits & (1 << 3) != 0;
        let a3 = bits & (1 << 4) != 0;
        let parity = bits & (1 << 5) != 0;
        let stop = bits & (1 << 6) != 0;
        let park = bits & (1 << 7) != 0;
        let expect_parity = apndp ^ rnw ^ a2 ^ a3;
        if !start || stop || !park || parity != expect_parity {
            self.state = SwdState::Idle;
            return;
        }
        let addr = ((a3 as u8) << 3) | ((a2 as u8) << 2);
        self.request = SwdRequest { apndp, rnw, addr };
        if rnw {
            self.read_value = self.do_read(dm, hart);
        }
        self.state = SwdState::Ack;
        self.ack_index = 0;
        self.ack_bits = SWD_ACK_OK;
        self.data_index = 0;
        self.data_in = 0;
    }

    fn do_read(&mut self, dm: &mut DebugModule, hart: &mut dyn DebugHart) -> u32 {
        let ap_reg = (((self.dp_select >> 4) & 0xf) << 4) | (self.request.addr & 0xc) as u32;
        if !self.request.apndp {
            match self.request.addr & 0xc {
                0x0 => SWD_DPIDR,
                0x4 => 0xa000_0000 | (self.ctrl_stat & 0x0f00_0000),
                0x8 => self.dp_select,
                0xc => self.rdbuff,
                _ => 0,
            }
        } else {
            match ap_reg {
                0x00 => self.ap_csw,
                0x04 => self.ap_tar,
                0x0c => {
                    let v = dm.dmi_read(hart, (self.ap_tar & 0x7f) as u8).unwrap_or(0xffff_ffff);
                    self.last_ap_read = v;
                    self.rdbuff = v;
                    v
                }
                0xfc => 0x0000_0000,
                _ => 0,
            }
        }
    }

    fn do_write(&mut self, dm: &mut DebugModule, hart: &mut dyn DebugHart, value: u32) {
        let ap_reg = (((self.dp_select >> 4) & 0xf) << 4) | (self.request.addr & 0xc) as u32;
        if !self.request.apndp {
            match self.request.addr & 0xc {
                0x0 => {} // ABORT
                0x4 => self.ctrl_stat = value,
                0x8 => self.dp_select = value,
                0xc => {}
                _ => {}
            }
        } else {
            match ap_reg {
                0x00 => self.ap_csw = value,
                0x04 => self.ap_tar = value,
                0x0c => {
                    let _ = dm.dmi_write(hart, (self.ap_tar & 0x7f) as u8, value);
                    if (self.ap_csw >> 4) & 3 != 0 {
                        let sz = 1u32 << (self.ap_csw & 7);
                        self.ap_tar = self.ap_tar.wrapping_add(sz);
                    }
                }
                _ => {}
            }
        }
    }

    /// Rising SWCLK edge while the host drives SWDIO.
    fn host_edge(&mut self, io: bool, dm: &mut DebugModule, hart: &mut dyn DebugHart) {
        if io {
            self.ones_run = self.ones_run.saturating_add(1);
        } else {
            if self.ones_run >= 50 {
                self.in_line_reset = true;
            }
            self.ones_run = 0;
        }
        if self.ones_run >= 50 {
            // Line reset: discard partial requests and park in idle.
            self.state = SwdState::Idle;
            self.req_count = 0;
            self.req_bits = 0;
            return;
        }
        if self.in_line_reset {
            if !io {
                self.in_line_reset = false;
            }
            return;
        }
        if self.state == SwdState::TurnAfterRead {
            // The host turnaround cycle after a read is done; the next bit
            // driven by the host starts a new request.
            self.state = SwdState::Idle;
        }
        match self.state {
            SwdState::Idle => {
                if io {
                    self.state = SwdState::Request;
                    self.req_bits = 1;
                    self.req_count = 1;
                }
            }
            SwdState::Request => {
                self.req_bits |= (io as u32) << self.req_count;
                self.req_count += 1;
                if self.req_count == 8 {
                    self.finish_request(dm, hart);
                }
            }
            SwdState::DataWrite => {
                if self.data_index < 32 {
                    if io {
                        self.data_in |= 1 << self.data_index;
                    }
                    self.data_index += 1;
                } else {
                    // Parity bit completes the write.
                    let expect = Self::parity32(self.data_in);
                    let _ = expect == io;
                    let value = self.data_in;
                    self.do_write(dm, hart, value);
                    self.state = SwdState::Idle;
                }
            }
            _ => {}
        }
    }

    /// Rising SWCLK edge while the target drives SWDIO.
    fn target_edge(&mut self) {
        match self.state {
            SwdState::Ack => {
                // The rising edge at the end of each cycle prepares the bit
                // the host will sample in the next cycle: the turnaround
                // cycle is the one where the host reads the released line.
                self.target_out = (self.ack_bits >> self.ack_index) & 1 != 0;
                self.ack_index += 1;
                if self.ack_index == 3 {
                    if self.request.rnw {
                        self.state = SwdState::DataRead;
                        self.data_index = 0;
                    } else {
                        self.state = SwdState::TurnToWrite;
                    }
                }
            }
            SwdState::DataRead => {
                if self.data_index < 32 {
                    self.target_out = (self.read_value >> self.data_index) & 1 != 0;
                    self.data_index += 1;
                } else if self.data_index == 32 {
                    self.target_out = Self::parity32(self.read_value);
                    self.data_index += 1;
                } else {
                    self.target_out = false;
                    self.state = SwdState::TurnAfterRead;
                }
            }
            _ => {}
        }
    }
}

// Extra SWD decoder state kept outside the main struct to keep the protocol
// machine readable.
impl SwdCodec {
    fn swd_clock(&mut self, clk: bool, io: bool, dm: &mut DebugModule, hart: &mut dyn DebugHart) {
        let rising = !self.clk && clk;
        self.clk = clk;
        self.host_io = io;
        if !rising {
            return;
        }
        if self.host_drives {
            self.host_edge(io, dm, hart);
        } else {
            self.target_edge();
        }
    }
}

impl WireCodec for SwdCodec {
    fn name(&self) -> &'static str {
        "swd"
    }

    fn reset(&mut self) {
        let mut fresh = SwdCodec::new();
        std::mem::swap(self, &mut fresh);
    }

    fn feed(&mut self, byte: u8, dm: &mut DebugModule, hart: &mut dyn DebugHart) -> Vec<u8> {
        match byte {
            b'O' => {
                // Host drives SWDIO.  After a write ACK and its turnaround
                // cycle the next host-driven bits are the 32 data bits plus
                // parity.
                self.host_drives = true;
                if self.state == SwdState::TurnToWrite {
                    self.state = SwdState::DataWrite;
                    self.data_index = 0;
                    self.data_in = 0;
                }
                Vec::new()
            }
            b'o' => {
                // Host releases SWDIO; target may drive.
                self.host_drives = false;
                self.target_out = false;
                Vec::new()
            }
            b'c' | b'R' => vec![if self.line() { b'1' } else { b'0' }],
            b'd'..=b'g' => {
                let v = byte - b'd';
                let clk = v & 2 != 0;
                let io = v & 1 != 0;
                self.swd_clock(clk, io, dm, hart);
                Vec::new()
            }
            b'r' | b't' | b'u' => {
                self.reset();
                Vec::new()
            }
            b's' | b'B' | b'b' => Vec::new(),
            _ => Vec::new(),
        }
    }
}
