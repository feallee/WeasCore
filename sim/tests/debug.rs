// Copyright (C) weas.top team. All rights reserved.

//! Debug subsystem tests: Debug Module (DMI/abstract commands/SBA), pluggable
//! wire codecs (JTAG DTM remote_bitbang and SWD), and the GDB RSP server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use weas_sim::debug::{
    codec_by_name, DebugModule, WireCodec, DMI_ABSTRACTCS, DMI_COMMAND, DMI_DATA0, DMI_DMCONTROL,
    DMI_DMSTATUS, DMI_SBADDRESS0, DMI_SBCS, DMI_SBDATA0,
};
use weas_sim::gdb::{GdbControl, GdbServer};
use weas_sim::Machine;

fn machine() -> Machine {
    let mut m = Machine::with_mem_size("rv32imac", 1 << 20).unwrap();
    // pc=0: addi x1, x1, 1 ; pc=4: jal x0, -4 (infinite increment loop)
    let mut code = Vec::new();
    code.extend_from_slice(&0x0010_8093u32.to_le_bytes());
    code.extend_from_slice(&0xFFDF_F06Fu32.to_le_bytes());
    m.mem_write_bytes(0, &code);
    m
}

fn halt_at_entry(m: &mut Machine) {
    m.debug_halt(3);
    assert!(m.debug_halted());
    assert_eq!(m.debug_pc(), 0);
}

// ---------------------------------------------------------------- DebugModule

#[test]
fn dm_abstract_register_access() {
    let mut m = machine();
    halt_at_entry(&mut m);
    let mut dm = DebugModule::new();
    // Activate the DM.
    assert!(dm.dmi_write(&mut m, DMI_DMCONTROL, 1));
    assert_eq!(dm.dmi_read(&mut m, DMI_DMCONTROL), Some(1));

    // Write x5 = 0x1234_5678 via cmdtype 0 (aarsize=2 -> 32 bit, write).
    assert!(dm.dmi_write(&mut m, DMI_DATA0, 0x1234_5678));
    let cmd = (2 << 20) | (1 << 17) | (1 << 16) | 0x1005;
    assert!(dm.dmi_write(&mut m, DMI_COMMAND, cmd));
    assert_eq!(dm.dmi_read(&mut m, DMI_ABSTRACTCS).unwrap() >> 8, 0);
    assert_eq!(m.debug_read_gpr(5), 0x1234_5678);

    // Read it back (transfer without write).
    let cmd = (2 << 20) | (1 << 17) | 0x1005;
    assert!(dm.dmi_write(&mut m, DMI_DATA0, 0));
    assert!(dm.dmi_write(&mut m, DMI_COMMAND, cmd));
    assert_eq!(dm.dmi_read(&mut m, DMI_DATA0), Some(0x1234_5678));

    // Read misa (CSR 0x301) through the abstract command.
    let cmd = (2 << 20) | (1 << 17) | 0x0301;
    assert!(dm.dmi_write(&mut m, DMI_COMMAND, cmd));
    let misa = dm.dmi_read(&mut m, DMI_DATA0).unwrap();
    assert_eq!(m.debug_read_csr(0x301), Some(misa as u64));
    assert_ne!(misa, 0);

    // Unsupported 64-bit access on RV32 sets cmderr=2; commands are ignored
    // until cmderr is cleared by writing 1 to it.
    let bad = (3 << 20) | (1 << 17) | 0x1005;
    assert!(dm.dmi_write(&mut m, DMI_COMMAND, bad));
    assert_eq!((dm.dmi_read(&mut m, DMI_ABSTRACTCS).unwrap() >> 8) & 7, 2);
    // Clear cmderr (write 0b111 << 8).
    assert!(dm.dmi_write(&mut m, DMI_ABSTRACTCS, 0x700));
    assert_eq!((dm.dmi_read(&mut m, DMI_ABSTRACTCS).unwrap() >> 8) & 7, 0);
}

#[test]
fn dm_memory_abstract_command() {
    let mut m = machine();
    halt_at_entry(&mut m);
    let mut dm = DebugModule::new();
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1);
    let addr = 0x0002_0000u64;
    m.debug_write_gpr(5, addr);
    // Write word 0xAABBCCDD to *x5 (cmdtype 2, aamsize=2, write).
    dm.dmi_write(&mut m, DMI_DATA0, 0xAABB_CCDD);
    let cmd = (2 << 24) | (2 << 20) | (1 << 17) | (1 << 16) | 0x1005;
    assert!(dm.dmi_write(&mut m, DMI_COMMAND, cmd));
    assert_eq!(
        m.debug_read_mem(addr, 4),
        vec![0xDD, 0xCC, 0xBB, 0xAA]
    );
    // Read it back.
    let cmd = (2 << 24) | (2 << 20) | (1 << 17) | 0x1005;
    assert!(dm.dmi_write(&mut m, DMI_DATA0, 0));
    assert!(dm.dmi_write(&mut m, DMI_COMMAND, cmd));
    assert_eq!(dm.dmi_read(&mut m, DMI_DATA0), Some(0xAABB_CCDD));
}

#[test]
fn dm_sba_memory_read_write() {
    let mut m = machine();
    halt_at_entry(&mut m);
    let mut dm = DebugModule::new();
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1);
    let base = 0x0002_1000u64;
    // sbaccess = 2 (32-bit), autoincrement, write two words.
    let sbcs = (2 << 17) | (1 << 16);
    assert!(dm.dmi_write(&mut m, DMI_SBCS, sbcs));
    assert!(dm.dmi_write(&mut m, DMI_SBADDRESS0, base as u32));
    assert!(dm.dmi_write(&mut m, DMI_SBDATA0, 0x1111_2222));
    assert!(dm.dmi_write(&mut m, DMI_SBDATA0, 0x3333_4444));
    assert_eq!(
        m.debug_read_mem(base, 8),
        vec![0x22, 0x22, 0x11, 0x11, 0x44, 0x44, 0x33, 0x33]
    );
    // Read back using sbreadonaddr + autoincrement.
    let sbcs = (2 << 17) | (1 << 16) | (1 << 20);
    assert!(dm.dmi_write(&mut m, DMI_SBCS, sbcs));
    assert!(dm.dmi_write(&mut m, DMI_SBADDRESS0, base as u32));
    assert_eq!(dm.dmi_read(&mut m, DMI_SBDATA0), Some(0x1111_2222));
    // The write of sbaddress triggered the read and autoincremented; the next
    // read uses the incremented address.
    assert!(dm.dmi_write(&mut m, DMI_SBADDRESS0, (base + 4) as u32));
    assert_eq!(dm.dmi_read(&mut m, DMI_SBDATA0), Some(0x3333_4444));
}

#[test]
fn dm_halt_resume_step_and_reset() {
    let mut m = machine();
    m.set_debug_reset_pc(0);
    halt_at_entry(&mut m);
    let mut dm = DebugModule::new();
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1);
    // Halted bit in dmstatus.
    let st = dm.dmi_read(&mut m, DMI_DMSTATUS).unwrap();
    assert_eq!((st >> 8) & 3, 3); // anyhalted | allhalted

    // Resume: resumereq, then check running and resumeack.
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1 | (1 << 30));
    assert!(!m.debug_halted());
    let st = dm.dmi_read(&mut m, DMI_DMSTATUS).unwrap();
    assert_eq!((st >> 10) & 3, 3); // anyrunning | allrunning
    assert_eq!((st >> 16) & 3, 3); // anyresumeack | allresumeack

    // Halt request.
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1 | (1 << 31));
    assert!(m.debug_halted());
    // Clear haltreq.
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1);

    // Single step via dcsr.step + resumereq.
    assert!(m.debug_write_csr(0x7b0, (4 << 28) | (1 << 2) | (3 << 6) | 3));
    let pc_before = m.debug_pc();
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1 | (1 << 30));
    assert!(m.debug_halted());
    assert_ne!(m.debug_pc(), pc_before);
    let dcsr = m.debug_read_csr(0x7b0).unwrap();
    assert_eq!((dcsr >> 6) & 7, 4); // cause = single step

    // ndmreset resets the hart back to the reset PC and raises havereset.
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1 | 2); // dmactive | ndmreset
    let st = dm.dmi_read(&mut m, DMI_DMSTATUS).unwrap();
    assert_ne!(st & (1 << 18), 0); // anyhavereset
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1); // release reset
    let _ = dm.dmi_read(&mut m, DMI_DMSTATUS).unwrap();
    assert_eq!(m.debug_pc(), 0);
    // ackhavereset clears the havereset flag.
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1 | (1 << 28));
    let st = dm.dmi_read(&mut m, DMI_DMSTATUS).unwrap();
    assert_eq!(st & (1 << 18), 0);
}

#[test]
fn dm_dmactive_reset_clears_state() {
    let mut m = machine();
    halt_at_entry(&mut m);
    let mut dm = DebugModule::new();
    dm.dmi_write(&mut m, DMI_DMCONTROL, 1);
    dm.dmi_write(&mut m, DMI_DATA0, 0xCAFE_BABE);
    assert_eq!(dm.dmi_read(&mut m, DMI_DATA0), Some(0xCAFE_BABE));
    dm.dmi_write(&mut m, DMI_DMCONTROL, 0);
    assert_eq!(dm.dmi_read(&mut m, DMI_DATA0), Some(0));
    assert_eq!(dm.dmi_read(&mut m, DMI_DMCONTROL), Some(0));
}

// -------------------------------------------------------------- c.ebreak decode

#[test]
fn compressed_ebreak_traps_and_enters_debug_mode() {
    let mut m = machine();
    // c.ebreak (0x9002) at address 0.
    m.mem_write_bytes(0, &0x9002u16.to_le_bytes());
    // Enable dcsr.ebreakm (bit 15).
    assert!(m.debug_write_csr(0x7b0, (4u64 << 28) | (1 << 15) | (3 << 6) | 3));
    // Run one instruction: the trap must enter debug mode, not jump to x0.
    m.step().unwrap();
    assert!(m.debug_halted());
    assert_eq!(m.debug_pc(), 0);
    let dcsr = m.debug_read_csr(0x7b0).unwrap();
    assert_eq!((dcsr >> 6) & 7, 1); // cause = ebreak
    // Without ebreakm enabled it falls back to a normal breakpoint trap.
    let mut m = machine();
    m.mem_write_bytes(0, &0x9002u16.to_le_bytes());
    let _ = m.debug_write_csr(0x7b0, (4u64 << 28) | 3);
    m.debug_write_csr(0x305, 0x100); // mtvec
    m.step().unwrap();
    assert!(!m.debug_halted());
    assert_eq!(m.pc64(), 0x100);
}

// ---------------------------------------------------------------- JTAG DTM

struct JtagHarness {
    codec: Box<dyn WireCodec>,
    dm: DebugModule,
    m: Machine,
}

impl JtagHarness {
    fn new() -> Self {
        let mut m = machine();
        halt_at_entry(&mut m);
        let dm = DebugModule::new();
        let idcode = dm.idcode();
        Self {
            codec: codec_by_name("jtag", idcode).unwrap(),
            dm,
            m,
        }
    }
    fn feed(&mut self, b: u8) -> Vec<u8> {
        self.codec.feed(b, &mut self.dm, &mut self.m)
    }
    /// One full TCK cycle: low -> rising -> low.  TMS/TDI are sampled on the
    /// rising edge; TDO/capture/update happen on the falling edge.
    fn tick(&mut self, tms: bool, tdi: bool) {
        let base = (tms as u8) * 2 + (tdi as u8);
        self.feed(b'0' + base);
        self.feed(b'0' + 4 + base);
        self.feed(b'0' + base);
    }
    fn reset_tap(&mut self) {
        for _ in 0..6 {
            self.tick(true, false);
        }
        self.tick(false, false);
    }
    fn shift_bits(&mut self, bits: u64, n: u32) -> u64 {
        let mut out = 0u64;
        for i in 0..n {
            if self.feed(b'R')[0] == b'1' {
                out |= 1 << i;
            }
            let last = i == n - 1;
            self.tick(last, (bits >> i) & 1 != 0);
        }
        out
    }
    fn ir_scan(&mut self, ir: u32) {
        self.tick(true, false); // Select-DR
        self.tick(true, false); // Select-IR
        self.tick(false, false); // Capture-IR
        self.tick(false, false); // Shift-IR
        let cap = self.shift_bits(ir as u64, 5);
        assert_eq!(cap & 1, 1, "IR capture LSB must be 1");
        self.tick(true, false); // Update-IR
        self.tick(false, false); // Run-Test/Idle
    }
    fn dr_scan(&mut self, bits: u64, n: u32) -> u64 {
        self.tick(true, false); // Select-DR
        self.tick(false, false); // Capture-DR
        self.tick(false, false); // Shift-DR
        let out = self.shift_bits(bits, n);
        self.tick(true, false); // Update-DR
        self.tick(false, false); // Run-Test/Idle
        out
    }
    fn dmi_scan(&mut self, op: u64, addr: u64, data: u32) -> u64 {
        let bits = (op & 3) | ((data as u64) << 2) | ((addr & 0x7f) << 34);
        self.dr_scan(bits, 41)
    }
    fn dmi_read(&mut self, addr: u8) -> u32 {
        self.dmi_scan(1, addr as u64, 0);
        let cap = self.dmi_scan(0, 0, 0);
        assert_eq!(cap & 3, 0, "dmistat must be success");
        ((cap >> 2) & 0xffff_ffff) as u32
    }
    fn dmi_write(&mut self, addr: u8, value: u32) {
        self.dmi_scan(2, addr as u64, value);
        let cap = self.dmi_scan(0, 0, 0);
        assert_eq!(cap & 3, 0, "dmistat must be success");
    }
}

#[test]
fn jtag_idcode_dtmcs_dmi_and_debug_ops() {
    let mut h = JtagHarness::new();
    h.reset_tap();

    // IDCODE scan.
    h.ir_scan(0x01);
    let idcode = h.dr_scan(0, 32);
    assert_eq!(idcode, 0x1000_0001);

    // DTMCS: version=1, abits=7 -> 0x71, dmistat at [11:10] is 0.
    h.ir_scan(0x10);
    let dtmcs = h.dr_scan(0, 32);
    assert_eq!(dtmcs & 0xf, 1);
    assert_eq!((dtmcs >> 4) & 0x3f, 7);
    assert_eq!((dtmcs >> 10) & 3, 0);

    // DMI: activate DM, then read dmcontrol back.
    h.ir_scan(0x11);
    h.dmi_write(0x10, 1);
    assert_eq!(h.dmi_read(0x10) & 1, 1);

    // dmstatus reports version 2 and halted (machine halted by test setup).
    let st = h.dmi_read(0x11);
    assert_eq!(st & 0xf, 2);
    assert_ne!(st & (1 << 8), 0, "anyhalted");

    // Resume via dmcontrol.resumereq, then check running; halt again.
    h.dmi_write(0x10, 1 | (1 << 30));
    assert!(!h.m.debug_halted());
    let st = h.dmi_read(0x11);
    assert_ne!(st & (1 << 10), 0, "anyrunning");
    h.dmi_write(0x10, 1 | (1 << 31));
    assert!(h.m.debug_halted());
    let st = h.dmi_read(0x11);
    assert_ne!(st & (1 << 8), 0, "anyhalted");

    // Abstract command: read x0..x31 CSR? Read misa (0x301) via JTAG DMI.
    h.dmi_write(0x17, (2 << 20) | (1 << 17) | 0x0301);
    let misa = h.dmi_read(0x04);
    assert_eq!(h.m.debug_read_csr(0x301), Some(misa as u64));
}

#[test]
fn jtag_dmactive_zero_resets_dm() {
    let mut h = JtagHarness::new();
    h.reset_tap();
    h.ir_scan(0x11);
    h.dmi_write(0x10, 1);
    h.dmi_write(0x04, 0x1234_5678);
    assert_eq!(h.dmi_read(0x04), 0x1234_5678);
    h.dmi_write(0x10, 0);
    assert_eq!(h.dmi_read(0x04), 0);
}

// ------------------------------------------------------------------ SWD DP/AP

struct SwdHarness {
    codec: Box<dyn WireCodec>,
    dm: DebugModule,
    m: Machine,
}

impl SwdHarness {
    fn new() -> Self {
        let mut m = machine();
        halt_at_entry(&mut m);
        let dm = DebugModule::new();
        let idcode = dm.idcode();
        Self {
            codec: codec_by_name("swd", idcode).unwrap(),
            dm,
            m,
        }
    }
    fn feed(&mut self, b: u8) -> Vec<u8> {
        self.codec.feed(b, &mut self.dm, &mut self.m)
    }
    fn sample(&mut self) -> bool {
        let v = self.feed(b'c');
        v[0] == b'1'
    }
    fn clock0(&mut self, io: bool) {
        self.feed(if io { b'e' } else { b'd' });
    }
    fn clock1(&mut self, io: bool) {
        self.feed(if io { b'g' } else { b'f' });
    }
    fn line_reset(&mut self) {
        self.feed(b'O');
        for _ in 0..51 {
            self.clock0(true);
            self.clock1(true);
        }
        self.clock0(false);
        self.clock1(false);
    }
    fn req_byte(apndp: bool, rnw: bool, a: u32) -> u8 {
        let a2 = ((a >> 2) & 1) != 0;
        let a3 = ((a >> 3) & 1) != 0;
        let parity = apndp ^ rnw ^ a2 ^ a3;
        let mut b = 1u8;
        if apndp {
            b |= 1 << 1;
        }
        if rnw {
            b |= 1 << 2;
        }
        if a2 {
            b |= 1 << 3;
        }
        if a3 {
            b |= 1 << 4;
        }
        if parity {
            b |= 1 << 5;
        }
        b |= 1 << 7; // park
        b
    }
    fn send_request(&mut self, byte: u8) {
        self.feed(b'O');
        for i in 0..8 {
            let bit = (byte >> i) & 1 != 0;
            self.clock0(bit);
            self.clock1(bit);
        }
    }
    /// Read one DP/AP register, returning (ack, data).
    fn read(&mut self, apndp: bool, a: u32) -> (u32, u32) {
        let cmd = Self::req_byte(apndp, true, a);
        self.send_request(cmd);
        self.feed(b'o');
        let mut bits = 0u64;
        // turnaround + 3 ack + 32 data + parity + turnaround
        for i in 0..38 {
            self.clock0(false);
            let b = self.sample();
            if b {
                bits |= 1 << i;
            }
            self.clock1(false);
        }
        self.feed(b'O');
        let ack = ((bits >> 1) & 7) as u32;
        let data = ((bits >> 4) & 0xffff_ffff) as u32;
        let parity = (bits >> 36) & 1;
        if ack == 0b001 {
            assert_eq!(parity as u32, (data.count_ones() & 1), "read parity");
            assert_eq!((bits >> 37) & 1, 0, "final turnaround");
        }
        (ack, data)
    }
    fn write(&mut self, apndp: bool, a: u32, value: u32) {
        let cmd = Self::req_byte(apndp, false, a);
        self.send_request(cmd);
        self.feed(b'o');
        let mut bits = 0u64;
        for i in 0..5 {
            self.clock0(false);
            if self.sample() {
                bits |= 1 << i;
            }
            self.clock1(false);
        }
        let ack = ((bits >> 1) & 7) as u32;
        assert_eq!(ack, 0b001, "write ack");
        self.feed(b'O');
        // 32 data bits + parity, LSB first.
        for i in 0..32 {
            let bit = (value >> i) & 1 != 0;
            self.clock0(bit);
            self.clock1(bit);
        }
        let p = (value.count_ones() & 1) != 0;
        self.clock0(p);
        self.clock1(p);
    }
}

#[test]
fn swd_dpidr_and_dmi_access() {
    let mut h = SwdHarness::new();
    h.line_reset();
    // DPIDR read from DP register 0x00.
    let (ack, dpidr) = h.read(false, 0x00);
    assert_eq!(ack, 0b001);
    assert_eq!(dpidr, 0x0bc1_2477);

    // Write DP SELECT = 0 (AP 0, register bank 0) then AP TAR = 0x10
    // (dmcontrol) and AP DRW = 1 (dmactive).
    h.write(false, 0x08, 0);
    h.write(true, 0x04, 0x10);
    h.write(true, 0x0c, 1);
    // AP TAR = 0x10, read AP DRW -> DMI dmcontrol should be 1.
    h.write(true, 0x04, 0x10);
    let (ack, dmcontrol) = h.read(true, 0x0c);
    assert_eq!(ack, 0b001);
    assert_eq!(dmcontrol, 1);

    // Read DMI dmstatus (0x11) through the AP.
    h.write(true, 0x04, 0x11);
    let (ack, dmstatus) = h.read(true, 0x0c);
    assert_eq!(ack, 0b001);
    assert_eq!(dmstatus & 0xf, 2); // debug spec version 2
    assert_ne!(dmstatus & (1 << 8), 0); // anyhalted

    // Halt request through DMI dmcontrol (haltreq is bit 31): resume first.
    h.write(true, 0x04, 0x10);
    h.write(true, 0x0c, 1 | (1 << 30)); // resumereq
    assert!(!h.m.debug_halted());
    h.write(true, 0x04, 0x10);
    h.write(true, 0x0c, 1 | (1 << 31)); // haltreq
    assert!(h.m.debug_halted());
}

#[test]
fn swd_bad_parity_request_is_ignored() {
    let mut h = SwdHarness::new();
    h.line_reset();
    // Valid request byte with flipped parity bit must not produce an ACK.
    let mut cmd = SwdHarness::req_byte(false, true, 0x00);
    cmd ^= 1 << 5;
    h.send_request(cmd);
    h.feed(b'o');
    let mut ack = 0u32;
    for i in 0..38 {
        h.clock0(false);
        if h.sample() {
            if i >= 1 && i <= 3 {
                ack |= 1 << (i - 1);
            }
        }
        h.clock1(false);
    }
    assert_ne!(ack, 0b001, "bad request must not be acknowledged");
    // The codec must still answer a valid request afterwards.
    let (ack, dpidr) = h.read(false, 0x00);
    assert_eq!(ack, 0b001);
    assert_eq!(dpidr, 0x0bc1_2477);
}

// ------------------------------------------------------------------ GDB RSP

fn rsp_frame(payload: &[u8]) -> Vec<u8> {
    let mut esc = Vec::new();
    let mut sum = 0u8;
    for &b in payload {
        if matches!(b, b'$' | b'#' | b'}' | b'*') {
            esc.push(b'}');
            esc.push(b ^ 0x20);
        } else {
            esc.push(b);
        }
    }
    for &b in &esc {
        sum = sum.wrapping_add(b);
    }
    let mut frame = vec![b'$'];
    frame.extend_from_slice(&esc);
    frame.push(b'#');
    frame.extend_from_slice(format!("{:02x}", sum).as_bytes());
    frame
}

fn gdb_send(client: &mut TcpStream, gdb: &mut GdbServer, m: &mut Machine, payload: &[u8]) -> Vec<u8> {
    client.write_all(&rsp_frame(payload)).unwrap();
    // Wait for the server to read the bytes.
    for _ in 0..200 {
        gdb.poll_read();
        if gdb.has_pending() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = gdb.process(m);
    read_rsp(client)
}

fn read_rsp(client: &mut TcpStream) -> Vec<u8> {
    let mut byte = [0u8; 1];
    loop {
        if client.read(&mut byte).unwrap() == 0 {
            return Vec::new();
        }
        if byte[0] == b'$' {
            break;
        }
    }
    let mut raw = Vec::new();
    loop {
        client.read_exact(&mut byte).unwrap();
        if byte[0] == b'#' {
            break;
        }
        raw.push(byte[0]);
    }
    let mut ck = [0u8; 2];
    client.read_exact(&mut ck).unwrap();
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'}' && i + 1 < raw.len() {
            out.push(raw[i + 1] ^ 0x20);
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn gdb_connect(m: &mut Machine) -> (GdbServer, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (srv, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(Duration::from_millis(1000))).unwrap();
    let _ = srv.set_nonblocking(true);
    (GdbServer::new(srv, m.xlen()), client)
}

fn hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&b[i * 2..i * 2 + 2]).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn gdb_rsp_registers_memory_and_breakpoints() {
    let mut m = machine();
    halt_at_entry(&mut m);
    m.debug_write_gpr(5, 0x1234_5678);
    let (mut gdb, mut client) = gdb_connect(&mut m);

    // No-ack mode.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"QStartNoAckMode");
    assert_eq!(resp, b"OK");

    // qSupported and target.xml.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"qSupported:multiprocess+");
    assert!(String::from_utf8_lossy(&resp).contains("qXfer:features:read+"));
    let resp = gdb_send(
        &mut client,
        &mut gdb,
        &mut m,
        b"qXfer:features:read:target.xml:0,2000",
    );
    assert_eq!(resp[0], b'l');
    let xml = String::from_utf8_lossy(&resp[1..]).into_owned();
    assert!(xml.contains("riscv:rv32"));
    assert!(xml.contains("regnum=\"32\""));

    // Read x5 via `p5` (little-endian hex).
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"p5");
    assert_eq!(String::from_utf8_lossy(&resp), "78563412");

    // Write x6 via `P6=...`.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"P6=efcdab89");
    assert_eq!(resp, b"OK");
    assert_eq!(m.debug_read_gpr(6), 0x89AB_CDEF);

    // Write pc via `P20=...`.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"P20=04000000");
    assert_eq!(resp, b"OK");
    assert_eq!(m.debug_pc(), 4);

    // Memory write/read: M and m.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"M20000,4:44332211");
    assert_eq!(resp, b"OK");
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"m20000,4");
    assert_eq!(resp, b"44332211");

    // Binary write `X` and read back.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"X20010,4:abcd");
    assert_eq!(resp, b"OK");
    assert_eq!(m.debug_read_mem(0x0002_0010, 4), vec![b'a', b'b', b'c', b'd']);

    // Flash download sequence.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"vFlashErase:20200,8");
    assert_eq!(resp, b"OK");
    assert_eq!(m.debug_read_mem(0x0002_0200, 8), vec![0xFFu8; 8]);
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"vFlashWrite:20200:hello");
    assert_eq!(resp, b"OK");
    assert_eq!(m.debug_read_mem(0x0002_0200, 5), b"hello".to_vec());
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"vFlashDone");
    assert_eq!(resp, b"OK");

    // Breakpoints.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"Z0,346,2");
    assert_eq!(resp, b"OK");
    assert!(gdb.breakpoints.contains(&0x346));
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"z0,346,2");
    assert_eq!(resp, b"OK");
    assert!(gdb.breakpoints.is_empty());
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"Z2,0,4");
    assert!(resp.is_empty());

    // Register dump `g`: 33 registers * 4 bytes = 264 hex chars.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"g");
    assert_eq!(resp.len(), 33 * 4 * 2);
    let raw = hex(&String::from_utf8_lossy(&resp));
    let x5 = u32::from_le_bytes([raw[5 * 4], raw[5 * 4 + 1], raw[5 * 4 + 2], raw[5 * 4 + 3]]);
    assert_eq!(x5, 0x1234_5678);
    let pc = u32::from_le_bytes([raw[32 * 4], raw[32 * 4 + 1], raw[32 * 4 + 2], raw[32 * 4 + 3]]);
    assert_eq!(pc, 4);

    // Detach.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"D");
    assert_eq!(resp, b"OK");
}

#[test]
fn gdb_rsp_step_continue_and_interrupt() {
    let mut m = machine();
    // pc = 0: addi x1, x1, 1; pc = 4: jal x0, -4 (loop forever incrementing).
    halt_at_entry(&mut m);
    let (mut gdb, mut client) = gdb_connect(&mut m);
    assert_eq!(gdb_send(&mut client, &mut gdb, &mut m, b"QStartNoAckMode"), b"OK");

    // Single step: x1 increments and pc advances to 4, still halted.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"s");
    assert!(resp.starts_with(b"T05"));
    assert!(m.debug_halted());
    assert_eq!(m.debug_read_gpr(1), 1);
    assert_eq!(m.debug_pc(), 4);
    // vCont step.
    let resp = gdb_send(&mut client, &mut gdb, &mut m, b"vCont;s:1");
    assert!(resp.starts_with(b"T05"));

    // Continue returns Running and un-halts the hart.
    client.write_all(&rsp_frame(b"vCont;c:1")).unwrap();
    for _ in 0..200 {
        gdb.poll_read();
        if gdb.has_pending() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let ctrl = gdb.process(&mut m);
    assert_eq!(ctrl, GdbControl::Running);
    assert!(gdb.running);
    assert!(!m.debug_halted());
    assert_eq!(m.debug_read_gpr(1), 1);
    // Let the target run a few instructions, then interrupt with Ctrl-C.
    for _ in 0..8 {
        m.step().unwrap();
    }
    assert_eq!(m.debug_read_gpr(1), 5);
    client.write_all(&[0x03]).unwrap();
    for _ in 0..200 {
        gdb.poll_read();
        if gdb.has_pending() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let ctrl = gdb.process(&mut m);
    assert_eq!(ctrl, GdbControl::Stay);
    assert!(!gdb.running);
    assert!(m.debug_halted());
    let resp = read_rsp(&mut client);
    assert!(resp.starts_with(b"T02"), "interrupt stop reply: {:?}", resp);
}
