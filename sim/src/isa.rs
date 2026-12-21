// Copyright (C) weas.top team. All rights reserved.
//! Pure-Rust RISC-V instruction engine (RV32IMAC + RV64IMAC/FD + angel legacy).
//!
//! Decoding is done directly from the instruction word (opcode / funct3 /
//! funct7), which is both faster and easier to audit than a table walk.

use crate::machine::{
    Access, Inner, CAUSE_ILLEGAL, M32, M64, XLEN64,
};

/// Architectural integer/FP register file and PC owned by the CPU engine.
pub struct Cpu {
    pub x: [u64; 32],
    /// FP registers, stored as the raw bits of an f64.
    pub f: [u64; 32],
    pub pc: u64,
    pub reservation: Option<u64>,
    pub xlen: u8,
    pub legacy: bool,
}

impl Cpu {
    pub fn new(xlen: u8, legacy: bool) -> Self {
        Cpu { x: [0; 32], f: [0; 32], pc: 0, reservation: None, xlen, legacy }
    }
    pub fn mask(&self) -> u64 {
        if self.xlen == XLEN64 { M64 } else { M32 as u64 }
    }
}

// ---------------------------------------------------------------------------
// Bit helpers
// ---------------------------------------------------------------------------
#[inline]
fn sext(v: u64, bits: u32) -> u64 {
    if bits >= 64 { return v; }
    let sh = 64 - bits;
    ((v << sh) as i64 >> sh) as u64
}
#[inline]
fn signed(v: u64, xlen: u8) -> i64 {
    if xlen == XLEN64 { v as i64 } else { (v as u32 as i32) as i64 }
}
#[inline]
fn slt(a: u64, b: u64, xlen: u8) -> bool { signed(a, xlen) < signed(b, xlen) }
#[inline]
fn ult(a: u64, b: u64, xlen: u8) -> bool {
    if xlen == XLEN64 { a < b } else { (a as u32) < (b as u32) }
}
#[inline]
fn read_x(c: &Cpu, i: u64) -> u64 {
    if i == 0 { 0 } else { c.x[i as usize] & c.mask() }
}
#[inline]
fn write_x(c: &mut Cpu, i: u64, v: u64) {
    if i != 0 { c.x[i as usize] = v & c.mask(); }
}
#[inline]
fn read_f(c: &Cpu, i: u64) -> f64 { f64::from_bits(c.f[i as usize]) }
#[inline]
fn write_f(c: &mut Cpu, i: u64, v: f64) { c.f[i as usize] = v.to_bits(); }
#[inline]
fn f32_round(x: f64) -> f64 { (x as f32) as f64 }

fn add(a: u64, b: u64, xlen: u8) -> u64 {
    a.wrapping_add(b) & (if xlen == XLEN64 { M64 } else { M32 as u64 })
}
fn sub(a: u64, b: u64, xlen: u8) -> u64 {
    a.wrapping_sub(b) & (if xlen == XLEN64 { M64 } else { M32 as u64 })
}
fn mulh(a: u64, b: u64, xlen: u8) -> u64 {
    if xlen == XLEN64 { ((a as i128 * b as i128) >> 64) as u64 }
    else { ((signed(a, 32) * signed(b, 32)) >> 32) as u64 & M32 as u64 }
}
fn mulhu(a: u64, b: u64, xlen: u8) -> u64 {
    if xlen == XLEN64 { ((a as u128 * b as u128) >> 64) as u64 }
    else { ((((a as u32) as u64) * ((b as u32) as u64)) >> 32) as u64 & M32 as u64 }
}
fn mulhsu(a: u64, b: u64, xlen: u8) -> u64 {
    if xlen == XLEN64 { (((a as i128) * (b as i128)) >> 64) as u64 }
    else { ((signed(a, 32) * ((b as u32) as i64)) >> 32) as u64 & M32 as u64 }
}
fn idiv(a: u64, b: u64, xlen: u8) -> u64 {
    let all = if xlen == XLEN64 { M64 } else { M32 as u64 };
    if b == 0 { return all; }
    let sa = signed(a, xlen);
    let sb = signed(b, xlen);
    let min = if xlen == XLEN64 { i64::MIN } else { -0x8000_0000i64 };
    if sa == min && sb == -1 { return min as u64; }
    sa.wrapping_div(sb) as u64 & all
}
fn idivu(a: u64, b: u64, xlen: u8) -> u64 {
    let all = if xlen == XLEN64 { M64 } else { M32 as u64 };
    if b == 0 { return all; }
    if xlen == XLEN64 { a / b } else { ((a as u32) / (b as u32)) as u64 }
}
fn irem(a: u64, b: u64, xlen: u8) -> u64 {
    if b == 0 { return a; }
    let sa = signed(a, xlen);
    let sb = signed(b, xlen);
    let min = if xlen == XLEN64 { i64::MIN } else { -0x8000_0000i64 };
    if sa == min && sb == -1 { return 0; }
    sa.wrapping_rem(sb) as u64 & (if xlen == XLEN64 { M64 } else { M32 as u64 })
}
fn iremu(a: u64, b: u64, xlen: u8) -> u64 {
    if b == 0 { return a; }
    if xlen == XLEN64 { a % b } else { ((a as u32) % (b as u32)) as u64 }
}
fn sra(a: u64, n: u32, xlen: u8) -> u64 {
    if xlen == XLEN64 { ((a as i64) >> (n & 63)) as u64 }
    else { (((a as u32 as i32) >> (n & 31)) as u32) as u64 }
}

fn trap(i: &mut Inner, cause: u64, tval: u64) -> Result<(), ()> {
    i.trap = Some((cause, tval));
    Err(())
}

fn csr_read(c: &Cpu, i: &mut Inner, n: u64) -> Result<u64, ()> {
    i.csr_read(n as u16).map(|v| if c.xlen == XLEN64 { v } else { v & M32 as u64 })
        .map_err(|tval| { i.trap = Some((CAUSE_ILLEGAL as u64, tval)); })
}
fn csr_write(c: &Cpu, i: &mut Inner, n: u64, v: u64) -> Result<(), ()> {
    i.csr_write(n as u16, if c.xlen == XLEN64 { v } else { v & M32 as u64 })
        .map_err(|tval| { i.trap = Some((CAUSE_ILLEGAL as u64, tval)); })
}
fn mem_read(c: &Cpu, i: &mut Inner, width: usize, addr: u64) -> Result<u64, ()> {
    let a = addr & c.mask();
    i.mem_read(width, a, Access::Load).map_err(|cause| { i.trap = Some((cause, a)); })
}
fn mem_write(c: &mut Cpu, i: &mut Inner, width: usize, addr: u64, v: u64) -> Result<(), ()> {
    c.reservation = None;
    let a = addr & c.mask();
    i.mem_write(width, a, v, Access::Store).map_err(|cause| { i.trap = Some((cause, a)); })
}
fn mem_read64(c: &Cpu, i: &mut Inner, addr: u64) -> Result<u64, ()> {
    let a = addr & c.mask();
    let lo = i.mem_read(4, a, Access::Load).map_err(|cause| { i.trap = Some((cause, a)); })?;
    let hi = i.mem_read(4, a.wrapping_add(4), Access::Load).map_err(|cause| { i.trap = Some((cause, a)); })?;
    Ok(((hi & M32 as u64) << 32) | (lo & M32 as u64))
}
fn mem_write64(c: &mut Cpu, i: &mut Inner, addr: u64, v: u64) -> Result<(), ()> {
    c.reservation = None;
    let a = addr & c.mask();
    i.mem_write(4, a, v & M32 as u64, Access::Store).map_err(|cause| { i.trap = Some((cause, a)); })?;
    i.mem_write(4, a.wrapping_add(4), (v >> 32) & M32 as u64, Access::Store)
        .map_err(|cause| { i.trap = Some((cause, a)); })
}

// ---- PC helpers (legacy angel ABI sign-extends every 32-bit PC result) ----
fn link_value(c: &Cpu) -> u64 {
    let m = c.mask();
    if c.legacy { sext(add(c.pc, 4, 32), 32) & m } else { add(c.pc, 4, c.xlen) }
}
fn auipc_value(c: &Cpu, imm: u64) -> u64 {
    let m = c.mask();
    let uimm = imm.wrapping_shl(12) & m;
    if c.legacy { sext(add(c.pc & 0xFFFF_F000, uimm, 32), 32) & m }
    else { add(c.pc, sext(uimm, if c.xlen == XLEN64 { 64 } else { 32 }), c.xlen) }
}
fn jal_target(c: &Cpu, imm: u64) -> u64 {
    let m = c.mask();
    if c.legacy { sext(add(c.pc & M32 as u64, imm, 32), 32) & m } else { add(c.pc, imm, c.xlen) }
}
fn jalr_target(c: &Cpu, rs1: u64, imm: u64) -> u64 {
    let m = c.mask();
    if c.legacy { sext(add(rs1 & M32 as u64, imm, 32), 32) & m }
    else { add(rs1, imm, c.xlen) & !1u64 & m }
}
fn next_pc(c: &Cpu, len: u64) -> u64 {
    let m = c.mask();
    if c.legacy { sext(add(c.pc, len, 32), 32) & m } else { add(c.pc, len, c.xlen) }
}

// ---- FP helpers ------------------------------------------------------------
fn rne(x: f64) -> f64 { x.round_ties_even() }
fn cvt_w(x: f64) -> i64 {
    if x.is_nan() { return 0x7FFF_FFFFi64; }
    if x <= -2147483648.0 { return -0x8000_0000i64; }
    if x >= 2147483647.0 { return 0x7FFF_FFFFi64; }
    rne(x) as i64
}
fn cvt_wu(x: f64) -> u64 {
    if x.is_nan() || x <= 0.0 { return 0; }
    if x >= 4294967295.0 { return M32 as u64; }
    rne(x) as u64
}
fn cvt_l(x: f64) -> i64 {
    if x.is_nan() { return i64::MAX; }
    if x <= -9223372036854775808.0 { return i64::MIN; }
    if x >= 9223372036854775808.0 { return i64::MAX; }
    rne(x) as i64
}
fn cvt_lu(x: f64) -> u64 {
    if x.is_nan() || x <= 0.0 { return 0; }
    if x >= 18446744073709551616.0 { return M64; }
    rne(x) as u64
}
fn fsign(x: f64) -> bool { (x.to_bits() >> 63) != 0 }
fn fclass(x: f64, single: bool) -> u64 {
    let bits = if single { (x as f32).to_bits() as u64 } else { x.to_bits() };
    let neg = if single { (bits >> 31) & 1 != 0 } else { (bits >> 63) & 1 != 0 };
    let (exp, frac, maxe) = if single {
        ((bits >> 23) & 0xFF, (bits & 0x7F_FFFF) != 0, 0xFFu64)
    } else {
        ((bits >> 52) & 0x7FF, (bits & 0xF_FFFF_FFFF_FFFF) != 0, 0x7FFu64)
    };
    if exp == maxe {
        if frac { 512 } else if neg { 1 } else { 128 }
    } else if exp == 0 {
        if frac { if neg { 4 } else { 32 } } else if neg { 8 } else { 16 }
    } else if neg { 2 } else { 64 }
}

// ---- FP conversion (fcvt from integer register) ----------------------------
fn fcvt_int_to_fp(c: &Cpu, f: &Fields, single: bool, signed_src: bool, width32: bool) -> f64 {
    let v = read_x(c, f.rs1);
    let x = if signed_src {
        let sv = if width32 { signed(v, 32) } else { signed(v, 64) };
        sv as f64
    } else {
        if width32 { (v as u32) as f64 } else { v as f64 }
    };
    if single { x as f32 as f64 } else { x }
}

// ---------------------------------------------------------------------------
// Immediate decoding helpers (return values already sign-extended to u64)
// ---------------------------------------------------------------------------
#[inline]
fn imm_i(w: u32) -> u64 { sext((w >> 20) as u64, 12) }
#[inline]
fn imm_s(w: u32) -> u64 {
    let v = (((w >> 25) & 0x7F) as u64) << 5 | ((w >> 7) & 0x1F) as u64;
    sext(v, 12)
}
#[inline]
fn imm_b(w: u32) -> u64 {
    let b12 = ((w >> 31) & 1) as u64;
    let b11 = ((w >> 7) & 1) as u64;
    let b10_5 = ((w >> 25) & 0x3F) as u64;
    let b4_1 = ((w >> 8) & 0xF) as u64;
    sext((b12 << 12) | (b11 << 11) | (b10_5 << 5) | (b4_1 << 1), 13)
}
#[inline]
fn imm_j(w: u32) -> u64 {
    let b20 = ((w >> 31) & 1) as u64;
    let b19_12 = ((w >> 12) & 0xFF) as u64;
    let b11 = ((w >> 20) & 1) as u64;
    let b10_1 = ((w >> 21) & 0x3FF) as u64;
    sext((b20 << 20) | (b19_12 << 12) | (b11 << 11) | (b10_1 << 1), 21)
}

/// Decoded instruction fields (shared by 32-bit and compressed paths).
#[allow(dead_code)]
#[derive(Default, Clone)]
struct Fields {
    imm: u64,
    rd: u64,
    rs1: u64,
    rs2: u64,
    rs3: u64,
    funct3: u32,
    funct7: u32,
    csr: u64,
    uimm: u64,
    rm: u32,
}

fn fetch(c: &Cpu, i: &mut Inner) -> Result<(u32, u32), ()> {
    let a = c.pc & c.mask();
    i.exec_pc = a;
    i.cur_pc = a;
    let lo = match i.mem_read(2, a, Access::Exec) {
        Ok(v) => (v & 0xFFFF) as u32,
        Err(cause) => { i.trap = Some((cause, a)); return Err(()); },
    };
    if lo & 3 != 3 {
        return Ok((lo, 2));
    }
    let hi = match i.mem_read(2, a.wrapping_add(2), Access::Load) {
        Ok(v) => (v & 0xFFFF) as u32,
        Err(cause) => { i.trap = Some((cause, a.wrapping_add(2))); return Err(()); },
    };
    Ok(((hi << 16) | lo, 4))
}

/// Execute one instruction.  Returns Ok even when a trap was raised (the trap
/// is recorded in `inner.trap` and handled by Machine::step).
pub fn step(c: &mut Cpu, i: &mut Inner) -> Result<(), ()> {
    let (w, len) = fetch(c, i)?;
    let mut jumps = false;
    if len == 2 {
        exec_compressed(c, i, w as u16, &mut jumps)?;
    } else {
        exec_32(c, i, w, &mut jumps)?;
    }
    if !jumps {
        c.pc = next_pc(c, len as u64);
    }
    Ok(())
}

fn exec_32(c: &mut Cpu, i: &mut Inner, w: u32, jumps: &mut bool) -> Result<(), ()> {
    let opcode = w & 0x7F;
    let funct3 = ((w >> 12) & 7) as u32;
    let funct7 = ((w >> 25) & 0x7F) as u32;
    let rd = ((w >> 7) & 0x1F) as u64;
    let rs1 = ((w >> 15) & 0x1F) as u64;
    let rs2 = ((w >> 20) & 0x1F) as u64;
    let rm = ((w >> 14) & 3) as u32;
    let csr = (w >> 20) as u64;
    let uimm = ((w >> 15) & 0x1F) as u64;
    let f = Fields {
        imm: 0, rd, rs1, rs2, rs3: 0, funct3, funct7, csr, uimm, rm,
    };
    match opcode {
        0x37 => { // LUI
            let v = imm_u(w) & c.mask();
            write_x(c, rd, if c.xlen == XLEN64 { sext(v, 32) & c.mask() } else { v });
        }
        0x17 => { // AUIPC
            write_x(c, rd, auipc_value(c, ((w >> 12) & 0xF_FFFF) as u64));
        }
        0x6F => { // JAL
            write_x(c, rd, link_value(c));
            c.pc = jal_target(c, imm_j(w)); *jumps = true;
        }
        0x67 => { // JALR
            write_x(c, rd, link_value(c));
            c.pc = jalr_target(c, read_x(c, rs1), imm_i(w)); *jumps = true;
        }
        0x63 => { // BRANCH
            let a = read_x(c, rs1); let b = read_x(c, rs2);
            let cond = match funct3 {
                0 => a == b, 1 => a != b,
                4 => slt(a, b, c.xlen), 5 => !slt(a, b, c.xlen),
                6 => ult(a, b, c.xlen), 7 => !ult(a, b, c.xlen),
                _ => false,
            };
            if cond {
                c.pc = if c.xlen == XLEN64 {
                    if c.legacy { jal_target(c, imm_b(w)) } else { add(c.pc, imm_b(w), 64) }
                } else { add(c.pc, imm_b(w), 32) };
                *jumps = true;
            }
        }
        0x03 => { // LOAD
            let addr = add(read_x(c, rs1), imm_i(w), c.xlen);
            let v = match funct3 {
                0 => sext(mem_read(c, i, 1, addr)?, 8),
                1 => sext(mem_read(c, i, 2, addr)?, 16),
                2 => sext(mem_read(c, i, 4, addr)?, 32),
                3 if c.xlen == XLEN64 => mem_read64(c, i, addr)?,
                4 => mem_read(c, i, 1, addr)?,
                5 => mem_read(c, i, 2, addr)?,
                6 if c.xlen == XLEN64 => mem_read(c, i, 4, addr)?,
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_x(c, rd, v);
        }
        0x23 => { // STORE
            let addr = add(read_x(c, rs1), imm_s(w), c.xlen);
            let v = read_x(c, rs2);
            match funct3 {
                0 => mem_write(c, i, 1, addr, v)?,
                1 => mem_write(c, i, 2, addr, v)?,
                2 => mem_write(c, i, 4, addr, v)?,
                3 if c.xlen == XLEN64 => mem_write64(c, i, addr, v)?,
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            }
        }
        0x13 => { // OP-IMM
            let a = read_x(c, rs1); let imm = imm_i(w);
            let v = match funct3 {
                0 => add(a, imm, c.xlen),
                2 => slt(a, imm, c.xlen) as u64,
                3 => ult(a, imm, c.xlen) as u64,
                4 => a ^ imm,
                6 => a | imm,
                7 => a & imm,
                1 => a.wrapping_shl((imm & shamt_mask(c.xlen)) as u32) & c.mask(),
                5 => {
                    let sh = (imm & shamt_mask(c.xlen)) as u32;
                    // RV64 `srai` has a 6-bit shamt: bit 25 is shamt[5], not
                    // part of funct7.  Only bits 31-26 are the real funct7, so
                    // bit 30 is the reliable discriminator.  Using
                    // `funct7 == 0x20` misdecodes srai with shamt >= 32
                    // (funct7 becomes 0x21)
                    // as srli, which silently drops the sign extension and
                    // corrupts kernel state during vmlinux boot.
                    if (w >> 30) & 1 != 0 { sra(a, sh, c.xlen) } else { a >> sh & c.mask() }
                }
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_x(c, rd, v);
        }
        0x33 => { // OP
            let a = read_x(c, rs1); let b = read_x(c, rs2);
            let v = alu_op(a, b, funct3, funct7, c, i)?;
            write_x(c, rd, v);
        }
        0x1B => { // OP-IMM-32 (RV64)
            if c.xlen != XLEN64 { return trap(i, CAUSE_ILLEGAL as u64, 0); }
            let a = read_x(c, rs1) & M32 as u64;
            let sh = (imm_i(w) & 31) as u32;
            let v = match funct3 {
                0 => sext(add(a, imm_i(w), 32), 32),                 // addiw
                1 if funct7 == 0x00 => sext(a.wrapping_shl(sh), 32), // slliw
                5 if funct7 == 0x00 => sext(a >> sh, 32),            // srliw
                5 if funct7 == 0x20 => sext(sra(a, sh, 32) & M32 as u64, 32), // sraiw
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_x(c, rd, v & c.mask());
        }
        0x3B => { // OP-32 (RV64)
            if c.xlen != XLEN64 { return trap(i, CAUSE_ILLEGAL as u64, 0); }
            let a = read_x(c, rs1); let b = read_x(c, rs2);
            let sa = sext(a & M32 as u64, 32); let sb = sext(b & M32 as u64, 32);
            let v = match (funct3, funct7) {
                (0, 0x00) => sext(add(sa, sb, 64), 32),
                (0, 0x20) => sext(sub(sa, sb, 64), 32),
                (0, 0x01) => sext(sa.wrapping_mul(sb), 32),
                (1, 0x00) => sext(sa.wrapping_shl((sb & 31) as u32), 32),
                (4, 0x01) => sext(idiv(sa, sb, 64), 32),
                (5, 0x00) => sext((sa as u64 >> ((sb & 31) as u32)) as u64, 32),
                (5, 0x20) => sext(sra(sa, (sb & 31) as u32, 64), 32),
                (5, 0x01) => sext(idivu(sa, sb, 64), 32),
                (6, 0x01) => sext(irem(sa, sb, 64), 32),
                (7, 0x01) => sext(iremu(sa, sb, 64), 32),
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_x(c, rd, v & c.mask());
        }
        0x2F => { // ATOMIC
            exec_atomic(c, i, w, funct3, funct7, rd, rs1, rs2, jumps)?;
        }
        0x73 => { // SYSTEM
            if funct3 == 0 {
                match csr_imm(w) {
                    0x000 => return trap(i, if c.legacy { 6 } else { 11 }, 0),
                    0x001 => return trap(i, 3, 0),
                    0x105 => {}, // wfi
                    0x302 | 0x800 => { c.pc = i.do_mret(); *jumps = true; }
                    _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
                }
            } else {
                let old = csr_read(c, i, csr)?;
                let cur_xs1 = read_x(c, rs1);
                let new = match funct3 {
                    1 => cur_xs1,
                    2 => old | cur_xs1,
                    3 => old & !cur_xs1,
                    5 => uimm,
                    6 => old | uimm,
                    7 => old & !uimm,
                    _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
                };
                let write = match funct3 {
                    1 | 5 => if c.xlen == XLEN64 { (if funct3 == 1 { cur_xs1 } else { uimm }) != 0 } else { true },
                    2 | 3 => cur_xs1 != 0,
                    6 | 7 => uimm != 0,
                    _ => false,
                };
                if write { csr_write(c, i, csr, new)?; }
                write_x(c, rd, old);
            }
        }
        0x0F => {}, // fence / fence.i
        0x07 => { // LOAD-FP
            let addr = add(read_x(c, rs1), imm_i(w), c.xlen);
            match funct3 {
                2 => write_f(c, rd, f32::from_bits((mem_read(c, i, 4, addr)? & M32 as u64) as u32) as f64),
                3 if c.xlen == XLEN64 => write_f(c, rd, f64::from_bits(mem_read64(c, i, addr)?)),
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            }
        }
        0x27 => { // STORE-FP
            let addr = add(read_x(c, rs1), imm_s(w), c.xlen);
            match funct3 {
                2 => mem_write(c, i, 4, addr, (read_f(c, rs2) as f32).to_bits() as u64)?,
                3 if c.xlen == XLEN64 => mem_write64(c, i, addr, read_f(c, rs2).to_bits())?,
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            }
        }
        0x43 | 0x47 | 0x4B | 0x4F => { // FMADD/FMSUB/FNMSUB/FNMADD
            if c.xlen != XLEN64 { return trap(i, CAUSE_ILLEGAL as u64, 0); }
            let single = opcode == 0x43;
            let a = read_f(c, rs1); let b = read_f(c, rs2); let cc = read_f(c, ((w >> 27) & 0x1F) as u64);
            let prod = a * b;
            let result = match funct3 {
                0 => prod + cc,       // fmadd
                1 => prod - cc,       // fmsub
                2 => -prod + cc,      // fnmsub
                3 => -prod - cc,      // fnmadd
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            let result = if single { f32_round(result) } else { result };
            write_f(c, rd, result);
        }
        0x53 => { // OP-FP
            if c.xlen != XLEN64 { return trap(i, CAUSE_ILLEGAL as u64, 0); }
            exec_fp(c, i, w, funct7, funct3, rm, rd, rs1, rs2)?;
        }
        _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
    }
    let _ = &f;
    Ok(())
}

#[inline]
fn shamt_mask(xlen: u8) -> u64 { if xlen == XLEN64 { 63 } else { 31 } }
#[inline]
fn imm_u(w: u32) -> u64 { (((w >> 12) & 0xF_FFFF) as u64) << 12 }
#[inline]
fn csr_imm(w: u32) -> u32 { (w >> 20) & 0xFFF }

fn alu_op(a: u64, b: u64, funct3: u32, funct7: u32, c: &Cpu, i: &mut Inner) -> Result<u64, ()> {
    let v = match (funct3, funct7) {
        (0, 0x00) => add(a, b, c.xlen),
        (0, 0x20) => sub(a, b, c.xlen),
        (0, 0x01) => a.wrapping_mul(b) & c.mask(),
        (1, 0x00) => a.wrapping_shl((b & shamt_mask(c.xlen)) as u32) & c.mask(),
        (1, 0x01) => mulh(a, b, c.xlen),
        (2, 0x00) => slt(a, b, c.xlen) as u64,
        (2, 0x01) => mulhsu(a, b, c.xlen),
        (3, 0x00) => ult(a, b, c.xlen) as u64,
        (3, 0x01) => mulhu(a, b, c.xlen),
        (4, 0x00) => a ^ b,
        (4, 0x01) => idiv(a, b, c.xlen),
        (5, 0x00) => a >> (b & shamt_mask(c.xlen)) as u32 & c.mask(),
        (5, 0x20) => sra(a, (b & shamt_mask(c.xlen)) as u32, c.xlen),
        (5, 0x01) => idivu(a, b, c.xlen),
        (6, 0x00) => a | b,
        (6, 0x01) => irem(a, b, c.xlen),
        (7, 0x00) => a & b,
        (7, 0x01) => iremu(a, b, c.xlen),
        _ => { i.trap = Some((CAUSE_ILLEGAL as u64, 0)); return Err(()); },
    };
    Ok(v)
}

fn exec_atomic(
    c: &mut Cpu, i: &mut Inner, w: u32, funct3: u32, funct7: u32,
    rd: u64, rs1: u64, rs2: u64, _jumps: &mut bool,
) -> Result<(), ()> {
    let width = if funct3 == 2 { 4 } else if funct3 == 3 && c.xlen == XLEN64 { 8 } else { return trap(i, CAUSE_ILLEGAL as u64, 0); };
    let addr = read_x(c, rs1);
    let is_lr = funct7 >> 2 == 0x02;
    let is_sc = funct7 >> 2 == 0x03;
    if is_lr { // LR.W/D misaligned => load misaligned (4)
        if width == 4 && addr & 3 != 0 { return trap(i, 4, addr); }
        if width == 8 && addr & 7 != 0 { return trap(i, 4, addr); }
        c.reservation = Some(addr);
        let v = if width == 8 { mem_read64(c, i, addr)? } else { sext(mem_read(c, i, 4, addr)? & M32 as u64, 32) };
        write_x(c, rd, v);
        return Ok(());
    }
    if width == 4 && addr & 3 != 0 { return trap(i, 6, addr); }
    if width == 8 && addr & 7 != 0 { return trap(i, 6, addr); }
    if is_sc {
        if c.reservation != Some(addr) { write_x(c, rd, 1); return Ok(()); }
        let v = read_x(c, rs2);
        if width == 8 { mem_write64(c, i, addr, v)?; } else { mem_write(c, i, 4, addr, v)?; }
        c.reservation = None;
        write_x(c, rd, 0);
        return Ok(());
    }
    let old = if width == 8 { mem_read64(c, i, addr)? } else { mem_read(c, i, 4, addr)? };
    let b = read_x(c, rs2);
    let (aa, bb) = if width == 4 { (sext(old & M32 as u64, 32), sext(b & M32 as u64, 32)) } else { (old, b) };
    let op = funct7 >> 2;
    let new = match op {
        0x00 => add(aa, bb, c.xlen),
        0x01 => bb,
        0x04 => aa ^ bb,
        0x08 => aa | bb,
        0x0C => aa & bb,
        0x10 => if slt(aa, bb, c.xlen) { aa } else { bb },
        0x14 => if slt(aa, bb, c.xlen) { bb } else { aa },
        0x18 => if ult(aa, bb, c.xlen) { aa } else { bb },
        0x1C => if ult(aa, bb, c.xlen) { bb } else { aa },
        _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
    };
    let new = if width == 4 { new & M32 as u64 } else { new };
    if width == 8 { mem_write64(c, i, addr, new)?; } else { mem_write(c, i, 4, addr, new)?; }
    let rdv = if width == 4 { sext(old & M32 as u64, 32) } else { old };
    write_x(c, rd, rdv);
    let _ = w;
    Ok(())
}

fn exec_fp(
    c: &mut Cpu, i: &mut Inner, _w: u32, funct7: u32, funct3: u32, _rm: u32,
    rd: u64, rs1: u64, rs2f: u64,
) -> Result<(), ()> {
    // In RV32/64 F/D encoding, bit0 of funct7 selects single (0) vs double (1).
    let single = funct7 & 1 == 0;
    let f7 = funct7 & !1;
    let a = read_f(c, rs1);
    let b = read_f(c, rs2f);
    let av = if single { f32_round(a) } else { a };
    let bv = if single { f32_round(b) } else { b };
    let round = |x: f64| if single { f32_round(x) } else { x };

    match (f7, funct3) {
        (0x00, _) => { write_f(c, rd, round(av + bv)); return Ok(()); } // FADD
        (0x04, _) => { write_f(c, rd, round(av - bv)); return Ok(()); } // FSUB
        (0x08, _) => { write_f(c, rd, round(av * bv)); return Ok(()); } // FMUL
        (0x0C, _) => { write_f(c, rd, round(av / bv)); return Ok(()); } // FDIV
        (0x2C, 0) => { write_f(c, rd, round(av.sqrt())); return Ok(()); } // FSQRT
        (0x10, f3) => { // FSGNJ / FSGNJN / FSGNJX
            let sb = fsign(bv);
            let val = match f3 {
                0 => f64::from_bits((av.to_bits() & !(1u64 << 63)) | ((sb as u64) << 63)),
                1 => f64::from_bits((av.to_bits() & !(1u64 << 63)) | (((!sb) as u64) << 63)),
                2 => f64::from_bits(av.to_bits() ^ ((sb as u64) << 63)),
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_f(c, rd, round(val)); return Ok(());
        }
        (0x14, f3) => { // FMIN / FMAX
            let val = match f3 {
                0 => if av.is_nan() { bv } else if bv.is_nan() { av } else if av == 0.0 && bv == 0.0 { if fsign(av) { av } else { bv } } else if av < bv { av } else { bv },
                1 => if av.is_nan() { bv } else if bv.is_nan() { av } else if av == 0.0 && bv == 0.0 { if fsign(av) { bv } else { av } } else if av > bv { av } else { bv },
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_f(c, rd, val); return Ok(());
        }
        (0x50, f3) => { // FLE / FLT / FEQ
            let v = match f3 {
                0 => (av <= bv) as u64,
                1 => (av < bv) as u64,
                2 => (av == bv) as u64,
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_x(c, rd, v); return Ok(());
        }
        (0x60, _) => { // FCVT.W/D.S or FCVT.W/D.D, rs2 selects dest type
            let r = match rs2f {
                0 => cvt_w(av) as u64,
                1 => cvt_wu(av),
                2 if c.xlen == XLEN64 => cvt_l(av) as u64,
                3 if c.xlen == XLEN64 => cvt_lu(av),
                _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
            };
            write_x(c, rd, r & c.mask()); return Ok(());
        }
        (0x20, _) => { // FCVT.S.D (funct7=0x20) / FCVT.D.S (funct7=0x21)
            let val = if funct7 == 0x20 { (a as f32) as f64 } else { f32_round(a) };
            write_f(c, rd, val); return Ok(());
        }
        (0x68, _) => { // FCVT.S/D.W etc -> FP dest (funct7 0x68/0x69/0x6A/0x6B masked -> 0x68)
            let signed = funct7 == 0x68 || funct7 == 0x6A;
            let width32 = funct7 == 0x68 || funct7 == 0x69;
            let r = fcvt_int_to_fp(c, &Fields { rs1, ..Default::default() }, single, signed, width32);
            write_f(c, rd, r); return Ok(());
        }
        (0x70, f3) => { // FMV.X.W/D, FCLASS.W/D
            if f3 == 0 {
                let r = if single { sext((read_f(c, rs1) as f32).to_bits() as u64, 32) & c.mask() } else { read_f(c, rs1).to_bits() };
                write_x(c, rd, r);
            } else if f3 == 1 {
                write_x(c, rd, fclass(a, single));
            } else {
                return trap(i, CAUSE_ILLEGAL as u64, 0);
            }
            return Ok(());
        }
        (0x78, 0) => { // FMV.W.X / FMV.D.X
            let r = if single { f32::from_bits((read_x(c, rs1) & M32 as u64) as u32) as f64 } else { f64::from_bits(read_x(c, rs1)) };
            write_f(c, rd, r); return Ok(());
        }
        _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
    }
}


// ---------------------------------------------------------------------------
// Compressed instructions (RV32C only; RV64 table has no C extension)
// ---------------------------------------------------------------------------
fn exec_compressed(c: &mut Cpu, i: &mut Inner, w: u16, jumps: &mut bool) -> Result<(), ()> {
    if c.xlen == XLEN64 { return trap(i, CAUSE_ILLEGAL as u64, 0); }
    let q = (w & 3) as u32;
    let f3 = ((w >> 13) & 7) as u32;
    let rd = ((w >> 7) & 0x1F) as u64;
    let rd_p = (((w >> 2) & 7) as u64) + 8;
    let rs1_p = (((w >> 7) & 7) as u64) + 8;
    let rs2_p = (((w >> 2) & 7) as u64) + 8;
    let m = M32 as u64;

    match (q, f3) {
        // ---- quadrant 0 ----
        (0, 0) => { // c.addi4spn: imm={w[10:7],w[12:11],w[5],w[6]} << 2
            let imm = cseg(w, &[(10, 7), (12, 11), (5, 5), (6, 6)]) << 2;
            write_x(c, rd_p, add(read_x(c, 2), imm, 32));
        }
        (0, 2) => { // c.lw: imm={w[5],w[12:10],w[6]} << 2
            let imm = cseg(w, &[(5, 5), (12, 10), (6, 6)]) << 2;
            let addr = add(read_x(c, rs1_p), imm, 32);
            write_x(c, rd_p, sext(mem_read(c, i, 4, addr)? & m, 32));
        }
        (0, 6) => { // c.sw: imm={w[5],w[12:10],w[6]} << 2
            let imm = cseg(w, &[(5, 5), (12, 10), (6, 6)]) << 2;
            let addr = add(read_x(c, rs1_p), imm, 32);
            mem_write(c, i, 4, addr, read_x(c, rs2_p))?;
        }
        // ---- quadrant 1 ----
        (1, 0) => { // c.addi (rd=0 is c.nop, harmless)
            let imm = sext(cseg(w, &[(12, 12), (6, 2)]), 6);
            if rd != 0 { write_x(c, rd, add(read_x(c, rd), imm, 32)); }
        }
        (1, 1) => { // c.jal
            write_x(c, 1, add(c.pc, 2, 32));
            c.pc = add(c.pc, cj_imm(w), 32); *jumps = true;
        }
        (1, 2) => { // c.li
            let imm = sext(cseg(w, &[(12, 12), (6, 2)]), 6);
            write_x(c, rd, imm & m);
        }
        (1, 3) => { // c.addi16sp (rd==2) / c.lui
            if rd == 2 {
                let mut imm = cseg(w, &[(12, 12), (4, 4), (3, 3), (5, 5), (2, 2), (6, 6)]) << 4;
                if imm & 0x200 != 0 { imm |= 0xFFFF_FC00; }
                write_x(c, 2, add(read_x(c, 2), imm, 32));
            } else {
                let imm = sext(cseg(w, &[(12, 12), (6, 2)]), 6);
                write_x(c, rd, imm.wrapping_shl(12) & m);
            }
        }
        (1, 4) => { // c.srli/srai/andi/sub/xor/or/and (distinguished by w[11:10])
            let op = ((w >> 10) & 3) as u32;
            match op {
                0 => { // c.srli
                    let sh = cseg(w, &[(12, 12), (6, 2)]);
                    write_x(c, rs1_p, read_x(c, rs1_p) >> (sh as u32) & m);
                }
                1 => { // c.srai
                    let sh = cseg(w, &[(12, 12), (6, 2)]);
                    write_x(c, rs1_p, sra(read_x(c, rs1_p), sh as u32, 32));
                }
                2 => { // c.andi
                    let imm = sext(cseg(w, &[(12, 12), (6, 2)]), 6);
                    write_x(c, rs1_p, read_x(c, rs1_p) & imm & m);
                }
                _ => { // c.sub/xor/or/and by w[6:5]
                    let a = read_x(c, rs1_p); let b = read_x(c, rs2_p);
                    let v = match (w >> 5) & 3 {
                        0 => sub(a, b, 32),
                        1 => a ^ b,
                        2 => a | b,
                        _ => a & b,
                    };
                    write_x(c, rs1_p, v);
                }
            }
        }
        (1, 5) => { // c.j
            c.pc = add(c.pc, cj_imm(w), 32); *jumps = true;
        }
        (1, 6) | (1, 7) => { // c.beqz / c.bnez
            let a = read_x(c, rs1_p);
            let taken = if f3 == 6 { a == 0 } else { a != 0 };
            if taken { c.pc = add(c.pc, cb_imm(w), 32); *jumps = true; }
        }
        // ---- quadrant 2 ----
        (2, 0) => { // c.slli
            let sh = cseg(w, &[(12, 12), (6, 2)]);
            write_x(c, rd, read_x(c, rd).wrapping_shl(sh as u32) & m);
        }
        (2, 2) => { // c.lwsp: imm={w[3:2],w[12],w[6:4]} << 2
            let imm = cseg(w, &[(3, 2), (12, 12), (6, 4)]) << 2;
            let addr = add(read_x(c, 2), imm, 32);
            write_x(c, rd, sext(mem_read(c, i, 4, addr)? & m, 32));
        }
        (2, 4) => { // c.jr / c.jalr / c.mv / c.add / c.ebreak
            let rs2 = ((w >> 2) & 0x1F) as u64;
            let bit12 = (w >> 12) & 1;
            if rs2 == 0 {
                if bit12 == 0 { // c.jr (rd=0 is reserved)
                    if rd == 0 {
                        return trap(i, CAUSE_ILLEGAL as u64, 0);
                    }
                    c.pc = read_x(c, rd) & !1u64 & m; *jumps = true;
                } else if rd == 0 { // c.ebreak
                    return trap(i, 3, 0);
                } else { // c.jalr: target must be read before link write (rd may be rs1)
                    let target = read_x(c, rd) & !1u64 & m;
                    write_x(c, 1, add(c.pc, 2, 32));
                    c.pc = target; *jumps = true;
                }
            } else {
                if bit12 == 0 { // c.mv
                    write_x(c, rd, read_x(c, rs2));
                } else { // c.add
                    write_x(c, rd, add(read_x(c, rd), read_x(c, rs2), 32));
                }
            }
        }
        (2, 6) => { // c.swsp: imm={w[8:7],w[12:9]} << 2
            let imm = cseg(w, &[(8, 7), (12, 9)]) << 2;
            let addr = add(read_x(c, 2), imm, 32);
            mem_write(c, i, 4, addr, read_x(c, ((w >> 2) & 0x1F) as u64))?;
        }
        _ => return trap(i, CAUSE_ILLEGAL as u64, 0),
    }
    Ok(())
}

#[inline]
fn cseg(w: u16, segs: &[(u32, u32)]) -> u64 {
    let mut v = 0u64;
    for &(hi, lo) in segs {
        let width = hi - lo + 1;
        v = (v << width) | (((w >> lo) as u64) & ((1u64 << width) - 1));
    }
    v
}

#[inline]
fn cj_imm(w: u16) -> u64 {
    sext(cseg(w, &[(12, 12), (8, 8), (10, 9), (6, 6), (7, 7), (2, 2), (11, 11), (5, 3)]), 11) << 1
}

#[inline]
fn cb_imm(w: u16) -> u64 {
    sext(cseg(w, &[(12, 12), (6, 5), (2, 2), (11, 10), (4, 3)]), 8) << 1
}

