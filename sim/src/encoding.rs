// Copyright (C) weas.top team. All rights reserved.

//! Instruction encoders + a tiny program builder for verification tests.
//!
//! All 32-bit encoders follow the ratified RISC-V layouts. The compressed (RVC)
//! encoders follow the ratified RVC layouts (riscv-opcodes rv_c), verified
//! against the ISA reference (e.g. C.SUB = 0x8C01, C.ANDI = 0x8801).

use crate::machine::Machine;

pub const M32: u32 = 0xFFFF_FFFF;

// ---------------------------------------------------------------- 32-bit RVI
pub fn r_type(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    ((funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode) & M32
}

pub fn i_type(imm: i32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    (((imm as u32) & 0xFFF) << 20 | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode) & M32
}

pub fn s_type(imm: i32, rs2: u32, rs1: u32, funct3: u32) -> u32 {
    let imm = (imm as u32) & 0xFFF;
    ((imm >> 5) << 25 | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | ((imm & 0x1F) << 7) | 0x23)
        & M32
}

pub fn b_type(imm: i32, rs2: u32, rs1: u32, funct3: u32) -> u32 {
    let imm = (imm as u32) & 0x1FFF;
    (((imm >> 12) & 1) << 31
        | ((imm >> 5) & 0x3F) << 25
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | ((imm >> 1) & 0xF) << 8
        | ((imm >> 11) & 1) << 7
        | 0x63)
        & M32
}

pub fn u_type(imm20: u32, rd: u32, opcode: u32) -> u32 {
    ((imm20 & 0xF_FFFF) << 12 | (rd << 7) | opcode) & M32
}

pub fn j_type(imm: i32, rd: u32) -> u32 {
    let imm = (imm as u32) & 0x1F_FFFF;
    (((imm >> 20) & 1) << 31
        | ((imm >> 1) & 0x3FF) << 21
        | ((imm >> 11) & 1) << 20
        | ((imm >> 12) & 0xFF) << 12
        | (rd << 7)
        | 0x6F)
        & M32
}

// ---------------------------------------------------------------- 16-bit RVC
fn c_jump(funct3: u32, k: i32) -> u32 {
    let k = (k as u32) & 0x7FF;
    let mut w = funct3 << 13;
    w |= ((k >> 10) & 1) << 12;
    w |= ((k >> 9) & 1) << 8;
    w |= ((k >> 8) & 1) << 10;
    w |= ((k >> 7) & 1) << 9;
    w |= ((k >> 6) & 1) << 6;
    w |= ((k >> 5) & 1) << 7;
    w |= ((k >> 4) & 1) << 2;
    w |= ((k >> 3) & 1) << 11;
    w |= ((k >> 2) & 1) << 5;
    w |= ((k >> 1) & 1) << 4;
    w |= (k & 1) << 3;
    (w | 1) & 0xFFFF
}

fn c_branch(funct3: u32, rsp: u32, k: i32) -> u32 {
    let k = (k as u32) & 0xFF;
    let mut w = funct3 << 13;
    w |= ((k >> 7) & 1) << 12;
    w |= ((k >> 6) & 1) << 6;
    w |= ((k >> 5) & 1) << 5;
    w |= ((k >> 4) & 1) << 2;
    w |= ((k >> 3) & 1) << 11;
    w |= ((k >> 2) & 1) << 10;
    w |= ((k >> 1) & 1) << 4;
    w |= (k & 1) << 3;
    (w | (rsp << 7) | 1) & 0xFFFF
}

pub fn c_addi4spn(rdp: u32, off: u32) -> u32 {
    (((off >> 6) & 0xF) << 7
        | ((off >> 4) & 3) << 11
        | ((off >> 3) & 1) << 5
        | ((off >> 2) & 1) << 6
        | (rdp << 2))
        & 0xFFFF
}

pub fn c_lw(rdp: u32, rs1p: u32, off: u32) -> u32 {
    ((2 << 13)
        | ((off >> 3) & 7) << 10
        | (rs1p << 7)
        | ((off >> 2) & 1) << 6
        | ((off >> 6) & 1) << 5
        | (rdp << 2))
        & 0xFFFF
}

pub fn c_sw(rs2p: u32, rs1p: u32, off: u32) -> u32 {
    ((6 << 13)
        | ((off >> 3) & 7) << 10
        | (rs1p << 7)
        | ((off >> 2) & 1) << 6
        | ((off >> 6) & 1) << 5
        | (rs2p << 2))
        & 0xFFFF
}

pub fn c_addi(rd: u32, imm6: i32) -> u32 {
    let imm = imm6 as u32 & 0x3F;
    ((((imm >> 5) & 1) << 12) | (rd << 7) | ((imm & 0x1F) << 2) | 1) & 0xFFFF
}

pub fn c_jal(k: i32) -> u32 {
    c_jump(1, k)
}

pub fn c_li(rd: u32, imm6: i32) -> u32 {
    let imm = imm6 as u32 & 0x3F;
    ((2 << 13) | (((imm >> 5) & 1) << 12) | (rd << 7) | ((imm & 0x1F) << 2) | 1) & 0xFFFF
}

pub fn c_lui(rd: u32, imm6: i32) -> u32 {
    let imm = imm6 as u32 & 0x3F;
    ((3 << 13) | (((imm >> 5) & 1) << 12) | (rd << 7) | ((imm & 0x1F) << 2) | 1) & 0xFFFF
}

pub fn c_srli(rdp: u32, shamt: u32) -> u32 {
    ((4 << 13) | (rdp << 7) | ((shamt & 0x1F) << 2) | 1) & 0xFFFF
}

pub fn c_srai(rdp: u32, shamt: u32) -> u32 {
    ((4 << 13) | (1 << 10) | (rdp << 7) | ((shamt & 0x1F) << 2) | 1) & 0xFFFF
}

pub fn c_andi(rdp: u32, imm6: i32) -> u32 {
    let imm = imm6 as u32 & 0x3F;
    ((4 << 13)
        | (1 << 11)
        | (((imm >> 5) & 1) << 12)
        | (rdp << 7)
        | ((imm & 0x1F) << 2)
        | 1)
        & 0xFFFF
}

fn c_alu(funct2: u32, rdp: u32, rs2p: u32) -> u32 {
    ((4 << 13) | (3 << 10) | (rdp << 7) | (funct2 << 5) | (rs2p << 2) | 1) & 0xFFFF
}

pub fn c_sub(rdp: u32, rs2p: u32) -> u32 {
    c_alu(0, rdp, rs2p)
}
pub fn c_xor(rdp: u32, rs2p: u32) -> u32 {
    c_alu(1, rdp, rs2p)
}
pub fn c_or(rdp: u32, rs2p: u32) -> u32 {
    c_alu(2, rdp, rs2p)
}
pub fn c_and(rdp: u32, rs2p: u32) -> u32 {
    c_alu(3, rdp, rs2p)
}

pub fn c_j(k: i32) -> u32 {
    c_jump(5, k)
}
pub fn c_beqz(rsp: u32, k: i32) -> u32 {
    c_branch(6, rsp, k)
}
pub fn c_bnez(rsp: u32, k: i32) -> u32 {
    c_branch(7, rsp, k)
}

pub fn c_slli(rd: u32, shamt: u32) -> u32 {
    ((rd << 7) | ((shamt & 0x1F) << 2) | 2) & 0xFFFF
}

pub fn c_lwsp(rd: u32, off: u32) -> u32 {
    ((2 << 13)
        | (rd << 7)
        | ((off >> 6) & 3) << 2
        | ((off >> 5) & 1) << 12
        | ((off >> 2) & 7) << 4
        | 2)
        & 0xFFFF
}

pub fn c_jr(rs1: u32) -> u32 {
    ((4 << 13) | (rs1 << 7) | 2) & 0xFFFF
}
pub fn c_jalr(rs1: u32) -> u32 {
    ((4 << 13) | (1 << 12) | (rs1 << 7) | 2) & 0xFFFF
}
pub fn c_mv(rd: u32, rs2: u32) -> u32 {
    ((4 << 13) | (rd << 7) | (rs2 << 2) | 2) & 0xFFFF
}
pub fn c_add(rd: u32, rs2: u32) -> u32 {
    ((4 << 13) | (1 << 12) | (rd << 7) | (rs2 << 2) | 2) & 0xFFFF
}
pub fn c_swsp(rs2: u32, off: u32) -> u32 {
    ((6 << 13) | (rs2 << 2) | ((off >> 6) & 3) << 7 | ((off >> 2) & 0xF) << 9 | 2) & 0xFFFF
}

/// Builds a little-endian instruction image at a fixed base address.
pub struct Program {
    pub base: u32,
    pub buf: Vec<u8>,
}

impl Program {
    pub fn new(base: u32) -> Self {
        Program {
            base,
            buf: Vec::new(),
        }
    }

    pub fn w32(&mut self, word: u32) -> &mut Self {
        self.buf.extend_from_slice(&word.to_le_bytes());
        self
    }

    pub fn w16(&mut self, word: u32) -> &mut Self {
        self.buf.extend_from_slice(&(word as u16).to_le_bytes());
        self
    }

    pub fn insn(&mut self, word: u32, size: u32) -> &mut Self {
        if size == 2 {
            self.w16(word)
        } else {
            self.w32(word)
        }
    }

    pub fn here(&self) -> u32 {
        self.base + self.buf.len() as u32
    }

    pub fn load(&self, m: &mut Machine) {
        m.mem_write_bytes(self.base, &self.buf);
        m.set_pc(self.base);
    }

    pub fn size(&self) -> usize {
        self.buf.len()
    }
}
