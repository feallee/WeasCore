//! GDB Remote Serial Protocol (RSP) server.
//!
//! The server talks to the core through `Machine`'s debug API
//! (halt/resume/step/GPR/CSR/memory).  Supported: `g`/`G`, `p`/`P`, `m`/`M`/`X`,
//! `Z0`/`z0` software breakpoints (compared outside the core), `s`/`c`/`vCont`,
//! Ctrl-C interrupt, `qXfer:features:read:target.xml`, `QStartNoAckMode`, and
//! the `vFlashErase`/`vFlashWrite`/`vFlashDone` flash-download sequence.

use crate::machine::{Machine, CSR_DPC};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Control returned to the debug session loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GdbControl {
    /// Target remains halted; keep servicing packets.
    Stay,
    /// Target was resumed and is running.
    Running,
    /// Detach / kill / connection closed: end the session.
    Exit,
}

pub struct GdbServer {
    stream: TcpStream,
    rx: Vec<u8>,
    no_ack: bool,
    xlen: u8,
    /// Software (and hardware) execute breakpoints known to the stub.
    pub breakpoints: BTreeSet<u64>,
    pub running: bool,
    pub closed: bool,
}

impl GdbServer {
    pub fn new(stream: TcpStream, xlen: u8) -> Self {
        let _ = stream.set_nonblocking(true);
        let _ = stream.set_nodelay(true);
        Self {
            stream,
            rx: Vec::new(),
            no_ack: false,
            xlen,
            breakpoints: BTreeSet::new(),
            running: false,
            closed: false,
        }
    }

    /// Drain available bytes from the socket into the receive buffer.
    pub fn poll_read(&mut self) {
        let mut buf = [0u8; 4096];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(n) => self.rx.extend_from_slice(&buf[..n]),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.rx.is_empty()
    }

    fn write_bytes(&mut self, data: &[u8]) {
        let mut off = 0usize;
        let mut spins = 0;
        while off < data.len() {
            match self.stream.write(&data[off..]) {
                Ok(n) => {
                    off += n;
                    spins = 0;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    spins += 1;
                    if spins > 5000 {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
    }

    fn send_raw(&mut self, data: &[u8]) {
        self.write_bytes(data);
    }

    fn send_packet(&mut self, payload: &[u8]) {
        if std::env::var("WEAS_GDB_TRACE").is_ok() {
            let head = String::from_utf8_lossy(&payload[..payload.len().min(48)]);
            eprintln!("GDB-> [{}] len={}", head.replace('\n', "\\n"), payload.len());
        }
        let mut escaped = Vec::with_capacity(payload.len() + 8);
        let mut sum: u8 = 0;
        for &b in payload {
            if matches!(b, b'$' | b'#' | b'}' | b'*') {
                escaped.push(b'}');
                escaped.push(b ^ 0x20);
            } else {
                escaped.push(b);
            }
        }
        for &b in &escaped {
            sum = sum.wrapping_add(b);
        }
        let mut frame = Vec::with_capacity(escaped.len() + 4);
        frame.push(b'$');
        frame.extend_from_slice(&escaped);
        frame.push(b'#');
        let ck = format!("{:02x}", sum);
        frame.extend_from_slice(ck.as_bytes());
        self.write_bytes(&frame);
    }

    fn send_hex(&mut self, prefix: &[u8], bytes: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = Vec::with_capacity(prefix.len() + bytes.len() * 2);
        out.extend_from_slice(prefix);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0xf) as usize]);
        }
        self.send_packet(&out);
    }

    /// Send a stop reply (`T<sig>thread:1;`, optionally flagged as a software
    /// breakpoint hit so GDB knows PC has not advanced past the instruction).
    pub fn send_stop_reply(&mut self, sig: u8, swbreak: bool) {
        let pkt = if swbreak {
            format!("T{:02x}swbreak:;thread:1;", sig)
        } else {
            format!("T{:02x}thread:1;", sig)
        };
        self.send_packet(pkt.as_bytes());
        self.running = false;
    }

    /// Send a stop reply (`T<sig>thread:1;`).
    pub fn send_stop(&mut self, sig: u8) {
        self.send_stop_reply(sig, false);
    }

    fn send_ok(&mut self) {
        self.send_packet(b"OK");
    }

    fn send_empty(&mut self) {
        self.send_packet(b"");
    }

    fn reg_bytes(&self, machine: &mut Machine, reg: usize) -> Vec<u8> {
        let v = if reg < 32 {
            machine.debug_read_gpr(reg)
        } else if reg == 32 {
            machine.debug_pc()
        } else {
            0
        };
        if self.xlen == 64 {
            v.to_le_bytes().to_vec()
        } else {
            (v as u32).to_le_bytes().to_vec()
        }
    }

    fn target_xml(&self) -> String {
        let xlen = self.xlen;
        let arch = if xlen == 64 { "riscv:rv64" } else { "riscv:rv32" };
        let mut s = String::new();
        s.push_str("<?xml version=\"1.0\"?>\n<!DOCTYPE target SYSTEM \"gdb-target.dtd\">\n<target>\n");
        s.push_str(&format!("  <architecture>{}</architecture>\n", arch));
        s.push_str("  <feature name=\"org.gnu.gdb.riscv.cpu\">\n");
        for i in 0..32 {
            s.push_str(&format!(
                "    <reg name=\"x{}\" bitsize=\"{}\" type=\"int\" regnum=\"{}\"/>\n",
                i, xlen, i
            ));
        }
        s.push_str(&format!(
            "    <reg name=\"pc\" bitsize=\"{}\" type=\"code_ptr\" regnum=\"32\"/>\n",
            xlen
        ));
        s.push_str("  </feature>\n</target>\n");
        s
    }

    /// Process all complete packets currently buffered.  Returns the control
    /// action for the debug session loop.
    pub fn process(&mut self, machine: &mut Machine) -> GdbControl {
        let mut ctrl = if self.running {
            GdbControl::Running
        } else {
            GdbControl::Stay
        };
        loop {
            if self.rx.is_empty() {
                break;
            }
            // Interrupt byte (Ctrl-C) has no framing.
            if self.rx[0] == 0x03 {
                self.rx.remove(0);
                if self.running {
                    machine.debug_halt(3);
                    self.send_stop(2);
                    ctrl = GdbControl::Stay;
                } else {
                    self.send_stop(2);
                }
                continue;
            }
            if self.rx[0] == b'+' || self.rx[0] == b'-' {
                self.rx.remove(0);
                continue;
            }
            if self.rx[0] != b'$' {
                self.rx.remove(0);
                continue;
            }
            let Some(hash) = packet_end(&self.rx) else {
                break;
            };
            if self.rx.len() < hash + 3 {
                break;
            }
            let payload = self.rx[1..hash].to_vec();
            let ck_given = std::str::from_utf8(&self.rx[hash + 1..hash + 3])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok());
            let sum = payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            self.rx.drain(..hash + 3);
            if ck_given != Some(sum) {
                self.send_raw(b"-");
                continue;
            }
            if !self.no_ack {
                self.send_raw(b"+");
            }
            let act = self.handle_packet(&payload, machine);
            match act {
                GdbControl::Exit => {
                    self.closed = true;
                    return GdbControl::Exit;
                }
                GdbControl::Running => {
                    self.running = true;
                    ctrl = GdbControl::Running;
                }
                GdbControl::Stay => {
                    if ctrl == GdbControl::Running {
                        // A stop-step inside continue handling already
                        // completed; keep running state consistent.
                        ctrl = GdbControl::Stay;
                    }
                }
            }
        }
        ctrl
    }

    fn handle_packet(&mut self, payload: &[u8], machine: &mut Machine) -> GdbControl {
        // Binary payloads after ':' for X / vFlashWrite are unescaped by the
        // individual handlers; command prefix is ASCII.
        if std::env::var("WEAS_GDB_TRACE").is_ok() {
            eprintln!("GDB<- {}", String::from_utf8_lossy(payload));
        }
        let s = String::from_utf8_lossy(payload);
        let cmd = s.as_ref();
        if cmd.starts_with("qSupported") {
            let feat = format!(
                "PacketSize=4000;swbreak+;hwbreak+;qXfer:features:read+;vContSupported+;QStartNoAckMode+;vFlashErase+;vFlashWrite+;vFlashDone+"
            );
            let _ = self.xlen;
            self.send_packet(feat.as_bytes());
            return GdbControl::Stay;
        }
        if cmd == "QStartNoAckMode" {
            self.send_ok();
            self.no_ack = true;
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix("qXfer:features:read:target.xml:") {
            let mut it = rest.split(',');
            let off = it.next().and_then(|v| usize::from_str_radix(v, 16).ok()).unwrap_or(0);
            let len = it.next().and_then(|v| usize::from_str_radix(v, 16).ok()).unwrap_or(0);
            let xml = self.target_xml();
            let bytes = xml.as_bytes();
            let end = (off + len).min(bytes.len());
            let chunk = if off <= bytes.len() { &bytes[off.min(bytes.len())..end] } else { &[] };
            let more = end < bytes.len();
            let mut out = Vec::with_capacity(chunk.len() + 1);
            // RSP qXfer read: 'm' = more chunks follow, 'l' = last chunk.
            out.push(if more { b'm' } else { b'l' });
            out.extend_from_slice(chunk);
            self.send_packet(&out);
            return GdbControl::Stay;
        }
        if cmd.starts_with("qXfer:memory-map:read:") || cmd.starts_with("qXfer:exec-file:read:") {
            self.send_empty();
            return GdbControl::Stay;
        }
        if cmd == "?" {
            // Report current stop reason.  Halted -> SIGTRAP.
            self.send_packet(b"T05thread:1;");
            return GdbControl::Stay;
        }
        if cmd == "g" {
            let mut bytes = Vec::new();
            for r in 0..33 {
                bytes.extend_from_slice(&self.reg_bytes(machine, r));
            }
            self.send_hex(b"", &bytes);
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('G') {
            let data = hex_decode(rest).unwrap_or_default();
            let step = self.xlen as usize / 8;
            if data.len() >= 33 * step {
                for r in 0..32 {
                    let mut v = 0u64;
                    for k in 0..step {
                        v |= (data[r * step + k] as u64) << (8 * k);
                    }
                    machine.debug_write_gpr(r, v);
                }
                let mut pc = 0u64;
                for k in 0..step {
                    pc |= (data[32 * step + k] as u64) << (8 * k);
                }
                let _ = machine.debug_write_csr(CSR_DPC, pc);
                self.send_ok();
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('p') {
            let reg = usize::from_str_radix(rest.trim(), 16).unwrap_or(0);
            if reg <= 32 {
                let b = self.reg_bytes(machine, reg);
                self.send_hex(b"", &b);
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('P') {
            if let Some((num, val)) = rest.split_once('=') {
                let reg = usize::from_str_radix(num.trim(), 16).unwrap_or(0);
                if let Some(bytes) = hex_decode(val) {
                    let mut v = 0u64;
                    for (k, b) in bytes.iter().take(8).enumerate() {
                        v |= (*b as u64) << (8 * k);
                    }
                    if reg < 32 {
                        machine.debug_write_gpr(reg, v);
                    } else if reg == 32 {
                        let _ = machine.debug_write_csr(CSR_DPC, v);
                    }
                    self.send_ok();
                } else {
                    self.send_packet(b"E01");
                }
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('m') {
            if let Some((a, l)) = rest.split_once(',') {
                let addr = u64::from_str_radix(a.trim(), 16).unwrap_or(0);
                let len = usize::from_str_radix(l.trim(), 16).unwrap_or(0).min(0x4000);
                let bytes = machine.debug_read_mem(addr, len);
                self.send_hex(b"", &bytes);
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('M') {
            if let Some((head, data_hex)) = rest.split_once(':') {
                if let Some((a, l)) = head.split_once(',') {
                    let addr = u64::from_str_radix(a.trim(), 16).unwrap_or(0);
                    let len = usize::from_str_radix(l.trim(), 16).unwrap_or(0);
                    match hex_decode(data_hex) {
                        Some(data) if data.len() >= len => {
                            if machine.debug_write_mem(addr, &data[..len]) {
                                self.send_ok();
                            } else {
                                self.send_packet(b"E14");
                            }
                        }
                        _ => self.send_packet(b"E01"),
                    }
                } else {
                    self.send_packet(b"E01");
                }
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if cmd.starts_with('X') {
            // X addr,len:binary (binary may contain escaped bytes)
            // Work on raw payload because data can be non-UTF8.
            let mut idx = 1usize; // after 'X'
            let colon = match payload[idx..].iter().position(|&b| b == b':') {
                Some(p) => idx + p,
                None => {
                    self.send_packet(b"E01");
                    return GdbControl::Stay;
                }
            };
            let head = String::from_utf8_lossy(&payload[idx..colon]).into_owned();
            idx = colon + 1;
            let bin = unescape_binary(&payload[idx..]);
            if let Some((a, l)) = head.split_once(',') {
                let addr = u64::from_str_radix(a.trim(), 16).unwrap_or(0);
                let len = usize::from_str_radix(l.trim(), 16).unwrap_or(0);
                if bin.len() >= len && machine.debug_write_mem(addr, &bin[..len]) {
                    self.send_ok();
                } else {
                    self.send_packet(b"E14");
                }
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('Z') {
            // Ztype,addr,kind
            let parts: Vec<&str> = rest.split(',').collect();
            let ztype = parts.first().copied().unwrap_or("");
            if ztype == "0" || ztype == "1" {
                if let Some(a) = parts.get(1) {
                    let addr = u64::from_str_radix(a.trim(), 16).unwrap_or(0);
                    self.breakpoints.insert(addr);
                    self.send_ok();
                } else {
                    self.send_packet(b"E01");
                }
            } else {
                // Watchpoints / access breakpoints are not supported.
                self.send_empty();
            }
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix('z') {
            let parts: Vec<&str> = rest.split(',').collect();
            let ztype = parts.first().copied().unwrap_or("");
            if ztype == "0" || ztype == "1" {
                if let Some(a) = parts.get(1) {
                    let addr = u64::from_str_radix(a.trim(), 16).unwrap_or(0);
                    self.breakpoints.remove(&addr);
                    self.send_ok();
                } else {
                    self.send_packet(b"E01");
                }
            } else {
                self.send_empty();
            }
            return GdbControl::Stay;
        }
        if cmd == "vCont?" {
            self.send_packet(b"vCont;c;C;s;S");
            return GdbControl::Stay;
        }
        if let Some(rest) = cmd.strip_prefix("vCont;") {
            let action = rest.split(';').next().unwrap_or("");
            let act = action.split(':').next().unwrap_or("");
            let thread = action.split(':').nth(1);
            return self.handle_continue_step(act, thread, machine);
        }
        if let Some(rest) = cmd.strip_prefix("vFlashErase:") {
            if let Some((a, l)) = rest.split_once(',') {
                let addr = u64::from_str_radix(a.trim(), 16).unwrap_or(0);
                let len = usize::from_str_radix(l.trim(), 16).unwrap_or(0).min(0x100000);
                let fill = vec![0xFFu8; len];
                if machine.debug_write_mem(addr, &fill) {
                    self.send_ok();
                } else {
                    self.send_packet(b"E14");
                }
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if let Some(_rest) = cmd.strip_prefix("vFlashDone") {
            self.send_ok();
            return GdbControl::Stay;
        }
        if cmd.starts_with("vFlashWrite:") {
            // vFlashWrite:addr:XX.. binary payload (after second colon)
            if let Some(colon) = payload[12..].iter().position(|&b| b == b':') {
                let addr_str = String::from_utf8_lossy(&payload[12..12 + colon]).into_owned();
                let addr = u64::from_str_radix(addr_str.trim(), 16).unwrap_or(0);
                let bin = unescape_binary(&payload[12 + colon + 1..]);
                if machine.debug_write_mem(addr, &bin) {
                    self.send_ok();
                } else {
                    self.send_packet(b"E14");
                }
            } else {
                self.send_packet(b"E01");
            }
            return GdbControl::Stay;
        }
        if cmd.starts_with("vKill") {
            self.send_ok();
            return GdbControl::Exit;
        }
        if cmd == "D" {
            self.send_ok();
            return GdbControl::Exit;
        }
        if cmd == "k" {
            return GdbControl::Exit;
        }
        if cmd == "s" || cmd.starts_with("s") || cmd == "S" || cmd.starts_with("S") {
            return self.handle_continue_step("s", None, machine);
        }
        if cmd.starts_with('c') || cmd.starts_with('C') {
            return self.handle_continue_step("c", None, machine);
        }
        if cmd == "qAttached" {
            self.send_packet(b"1");
            return GdbControl::Stay;
        }
        if cmd == "qC" {
            self.send_packet(b"QC1");
            return GdbControl::Stay;
        }
        if cmd.starts_with("qOffsets") {
            if self.xlen == 64 {
                self.send_packet(b"Text=0;Data=0;Bss=0");
            } else {
                self.send_packet(b"Text=0;Data=0;Bss=0");
            }
            return GdbControl::Stay;
        }
        if cmd.starts_with("qSymbol") || cmd.starts_with("H") || cmd.starts_with("T") {
            self.send_ok();
            return GdbControl::Stay;
        }
        if cmd.starts_with("qRcmd,") {
            // Monitor commands from GDB: only halt/reset helpers.
            if let Some(hexpart) = cmd.strip_prefix("qRcmd,") {
                let text = hex_decode(hexpart)
                    .map(|v| String::from_utf8_lossy(&v).into_owned())
                    .unwrap_or_default();
                match text.trim() {
                    "reset" => {
                        machine.debug_reset_hart();
                        machine.debug_halt(3);
                        self.send_ok();
                    }
                    "halt" => {
                        machine.debug_halt(3);
                        self.send_ok();
                    }
                    _ => {
                        let msg = format!("O{}", to_hex(text.as_bytes()));
                        self.send_packet(msg.as_bytes());
                        self.send_empty();
                    }
                }
            }
            return GdbControl::Stay;
        }
        // Unrecognized or unsupported packet: empty reply (ignored by GDB).
        self.send_empty();
        GdbControl::Stay
    }

    fn handle_continue_step(
        &mut self,
        action: &str,
        _thread: Option<&str>,
        machine: &mut Machine,
    ) -> GdbControl {
        match action {
            "c" | "C" => {
                if !machine.debug_halted() {
                    machine.debug_halt(3);
                }
                machine.debug_resume();
                self.running = true;
                GdbControl::Running
            }
            "s" | "S" => {
                if !machine.debug_halted() {
                    machine.debug_halt(3);
                }
                match machine.debug_step_once() {
                    Ok(()) => self.send_stop(5),
                    Err(_) => self.send_stop(5),
                }
                self.running = false;
                GdbControl::Stay
            }
            _ => {
                self.send_empty();
                GdbControl::Stay
            }
        }
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn to_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Index of the terminating `#` of the packet in `rx`, ignoring escaped
/// bytes (`}` + byte) inside binary payloads.
fn packet_end(rx: &[u8]) -> Option<usize> {
    let mut escaped = false;
    for (i, &b) in rx.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if b == b'}' {
            escaped = true;
        } else if b == b'#' {
            return Some(i);
        }
    }
    None
}

/// Remove RSP binary escaping (`}` followed by byte XOR 0x20).
fn unescape_binary(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'}' && i + 1 < data.len() {
            out.push(data[i + 1] ^ 0x20);
            i += 2;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}
