// Copyright (C) weas.top team. All rights reserved.

//! L1 指令正确性验证：RV32I + M + A + C + Zicsr 语义。
//!
//! 用 Rust 宿主驱动 kernel/rv32imac.lua，逐条真实执行机器码，检查寄存器、
//! 内存、PC 与 CSR。压缩指令一律用标准 RVC 编码（riscv-opcodes rv_c / ISA
//! 手册），因此本套件同时校验内核译码表是否合规。

use weas_sim::encoding::*;
use weas_sim::machine::{Machine, CSR_MCAUSE, CSR_MEPC, CSR_MSCRATCH, CSR_MSTATUS, CSR_MTVEC};

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kernel/rv32imac.lua");

fn m() -> Machine {
    Machine::new(KERNEL).expect("load kernel")
}

fn prog(words: &[(u32, u32)]) -> Program {
    let mut p = Program::new(0);
    for &(w, sz) in words {
        p.insn(w, sz);
    }
    p
}

fn exec(word: u32, regs: &[(usize, u32)]) -> Machine {
    let mut mc = m();
    for &(i, v) in regs {
        mc.set_reg(i, v);
    }
    Program::new(0).w32(word).load(&mut mc);
    mc.run(1).unwrap();
    mc
}

fn s32(v: u32) -> i64 {
    if v & 0x8000_0000 != 0 {
        v as i64 - 0x1_0000_0000
    } else {
        v as i64
    }
}

// ---------------------------------------------------------------- ALU
fn rtype_funct3(name: &str) -> u32 {
    match name {
        "add" | "sub" => 0,
        "sll" => 1,
        "slt" => 2,
        "sltu" => 3,
        "xor" => 4,
        "srl" | "sra" => 5,
        "or" => 6,
        "and" => 7,
        _ => unreachable!(),
    }
}

fn rtype_expected(name: &str, a: u32, b: u32) -> u32 {
    match name {
        "add" => a.wrapping_add(b),
        "sub" => a.wrapping_sub(b),
        "sll" => a << (b & 31),
        "slt" => (s32(a) < s32(b)) as u32,
        "sltu" => (a < b) as u32,
        "xor" => a ^ b,
        "srl" => a >> (b & 31),
        "sra" => (s32(a) >> (b & 31)) as u32,
        "or" => a | b,
        "and" => a & b,
        _ => unreachable!(),
    }
}

#[test]
fn alu_rtype() {
    let cases: Vec<(&str, u32, Vec<(u32, u32)>)> = vec![
        ("add", 0, vec![(1, 2), (0xFFFF_FFFF, 1), (0x7FFF_FFFF, 1)]),
        ("sub", 0x20, vec![(5, 3), (0, 1), (0x8000_0000, 1)]),
        ("sll", 0, vec![(1, 5), (0x8000_0000, 1), (0xFF, 31)]),
        ("slt", 0, vec![(0xFFFF_FFFF, 0), (5, 3), (3, 5)]),
        ("sltu", 0, vec![(0xFFFF_FFFF, 0), (5, 3), (3, 5)]),
        ("xor", 0, vec![(0xF0F0, 0x0FF0), (0, 0xFFFF)]),
        ("srl", 0, vec![(0x8000_0000, 1), (0xFF, 4), (0xFFFF_FFFF, 31)]),
        ("sra", 0x20, vec![(0x8000_0000, 1), (0x7FFF_FFFF, 4), (0xFFFF_FFFF, 31)]),
        ("or", 0, vec![(0xF000, 0x0F00), (0, 0)]),
        ("and", 0, vec![(0xFF00, 0x0FF0), (0xFFFF_FFFF, 0x1234_5678)]),
    ];
    for (name, f7, vals) in cases {
        for (a, b) in vals {
            let mut mc = exec(r_type(f7, 2, 1, rtype_funct3(name), 3, 0x33), &[(1, a), (2, b)]);
            assert_eq!(
                mc.get_reg(3),
                rtype_expected(name, a, b),
                "insn={name} a={a:#x} b={b:#x}"
            );
        }
    }
}

#[test]
fn alu_itype() {
    let cases: [(u32, i32, u32, u32); 7] = [
        (0x0, 0x7FF, 0x1234_5678, 0x1234_5678u32.wrapping_add(0x7FF)),
        (0x0, 0x800, 0x10, 0x10u32.wrapping_sub(0x800)),
        (0x2, 0x0, 5, 0),   // slti 5<0 -> 0
        (0x3, 0x0, 5, 0),   // sltiu 5<0(unsigned) -> 0
        (0x4, 0x0F, 0xFF, 0xF0),
        (0x6, 0x0F, 0x10, 0x1F),
        (0x7, 0x0F, 0xFF, 0x0F),
    ];
    for (funct3, imm, a, want) in cases {
        let mut mc = exec(i_type(imm, 1, funct3, 2, 0x13), &[(1, a)]);
        assert_eq!(mc.get_reg(2), want, "funct3={funct3} imm={imm}");
    }
}

#[test]
fn alu_shifts_imm() {
    for (name, funct3, f7) in [("slli", 1u32, 0u32), ("srli", 5, 0), ("srai", 5, 0x20)] {
        for (a, sh) in [(0x8000_0001u32, 1u32), (0xFF, 4), (0xFFFF_FFFF, 31)] {
            let imm = ((f7 << 5) | sh) as i32;
            let mut mc = exec(i_type(imm, 1, funct3, 2, 0x13), &[(1, a)]);
            let want = match name {
                "slli" => a << sh,
                "srli" => a >> sh,
                _ => (s32(a) >> sh) as u32,
            };
            assert_eq!(mc.get_reg(2), want, "insn={name} a={a:#x}");
        }
    }
}

#[test]
fn lui_auipc() {
    let mut mc = exec(u_type(0x12345, 1, 0x37), &[]);
    assert_eq!(mc.get_reg(1), 0x1234_5000);
    let mut mc = m();
    Program::new(0x100).w32(u_type(0x1, 1, 0x17)).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0x100 + 0x1000);
}

// ---------------------------------------------------------------- memory
#[test]
fn loads_all() {
    let base = 0x200u32;
    let data = [0x80u8, 0x01, 0x00, 0x80, 0xFF, 0x7F, 0x34, 0x12];
    let cases: [(u32, i32, u32); 5] = [
        (0, 0, 0xFFFF_FF80), // lb
        (1, 0, 0x0000_0180), // lh
        (2, 0, 0x8000_0180), // lw
        (4, 4, 0x0000_00FF), // lbu
        (5, 4, 0x0000_7FFF), // lhu
    ];
    for (funct3, off, want) in cases {
        let mut mc = m();
        mc.mem_write_bytes(base, &data);
        mc.set_reg(1, base);
        Program::new(0).w32(i_type(off, 1, funct3, 2, 0x03)).load(&mut mc);
        mc.run(1).unwrap();
        assert_eq!(mc.get_reg(2), want, "funct3={funct3}");
    }
}

#[test]
fn stores() {
    let base = 0x200u32;
    let mut mc = m();
    Program::new(0).w32(s_type(1, 2, 1, 0)).load(&mut mc);
    mc.set_reg(1, base);
    mc.set_reg(2, 0xAB);
    mc.run(1).unwrap();
    assert_eq!(mc.mem_byte(base + 1), 0xAB);

    let mut mc = m();
    Program::new(0).w32(s_type(2, 2, 1, 1)).load(&mut mc);
    mc.set_reg(1, base);
    mc.set_reg(2, 0xBEEF);
    mc.run(1).unwrap();
    assert_eq!(mc.mem_read_bytes(base + 2, 2), vec![0xEFu8, 0xBE]);

    let mut mc = m();
    Program::new(0).w32(s_type(0, 2, 1, 2)).load(&mut mc);
    mc.set_reg(1, base);
    mc.set_reg(2, 0xDEAD_BEEF);
    mc.run(1).unwrap();
    assert_eq!(mc.mem_read_u32(base), 0xDEAD_BEEF);
}

// ---------------------------------------------------------------- control
#[test]
fn branches() {
    // b<cond> x1, x2, +8 : taken -> pc+8 else pc+4
    let cases: [(u32, u32, u32, bool); 7] = [
        (0x0, 5, 5, true),                    // beq
        (0x1, 5, 6, true),                    // bne
        (0x4, 0xFFFF_FFFF, 0, true),          // blt (-1 < 0)
        (0x5, 0, 0xFFFF_FFFF, true),          // bge
        (0x6, 1, 0xFFFF_FFFF, true),          // bltu
        (0x7, 0xFFFF_FFFF, 1, true),          // bgeu
        (0x0, 5, 6, false),                   // beq not taken
    ];
    for (funct3, a, b, taken) in cases {
        let mut mc = exec(b_type(8, 2, 1, funct3), &[(1, a), (2, b)]);
        assert_eq!(mc.pc(), if taken { 8 } else { 4 }, "funct3={funct3}");
    }
}

#[test]
fn jal() {
    let mut mc = exec(j_type(8, 1), &[]);
    assert_eq!(mc.get_reg(1), 4);
    assert_eq!(mc.pc(), 8);
}

#[test]
fn jalr() {
    let mut mc = exec(i_type(0, 2, 0, 1, 0x67), &[(2, 0x40)]);
    assert_eq!(mc.get_reg(1), 4);
    assert_eq!(mc.pc(), 0x40);
    let mut mc = exec(i_type(0, 2, 0, 1, 0x67), &[(2, 0x41)]);
    assert_eq!(mc.pc(), 0x40);
}

// ---------------------------------------------------------------- M
fn mrun(funct3: u32, a: u32, b: u32) -> u32 {
    let mut mc = exec(r_type(0x01, 2, 1, funct3, 3, 0x33), &[(1, a), (2, b)]);
    mc.get_reg(3)
}

fn trunc_div(a: i64, b: i64) -> i64 {
    let q = a.abs() / b.abs();
    if (a < 0) != (b < 0) {
        -q
    } else {
        q
    }
}

fn gold_mulh(a: u32, b: u32) -> u32 {
    ((s32(a) * s32(b)) >> 32) as u32
}
fn gold_mulhsu(a: u32, b: u32) -> u32 {
    ((s32(a) * b as i64) >> 32) as u32
}
fn gold_mulhu(a: u32, b: u32) -> u32 {
    (((a as u64) * (b as u64)) >> 32) as u32
}
fn gold_div(a: u32, b: u32) -> u32 {
    if b == 0 {
        return 0xFFFF_FFFF;
    }
    let (sa, sb) = (s32(a), s32(b));
    if sa == -0x8000_0000 && sb == -1 {
        return 0x8000_0000;
    }
    trunc_div(sa, sb) as u32
}
fn gold_divu(a: u32, b: u32) -> u32 {
    if b == 0 {
        0xFFFF_FFFF
    } else {
        a / b
    }
}
fn gold_rem(a: u32, b: u32) -> u32 {
    if b == 0 {
        return a;
    }
    let (sa, sb) = (s32(a), s32(b));
    if sa == -0x8000_0000 && sb == -1 {
        return 0;
    }
    (sa - trunc_div(sa, sb) * sb) as u32
}
fn gold_remu(a: u32, b: u32) -> u32 {
    if b == 0 {
        a
    } else {
        a % b
    }
}

#[test]
fn mul_div() {
    let vals = [
        (7u32, 3u32),
        (0xFFFF_FFFF, 2),
        (0x8000_0000, 0xFFFF_FFFF),
        (0x1234_5678, 0x9ABC_DEF0),
        (0, 5),
        (5, 0),
    ];
    for (a, b) in vals {
        assert_eq!(mrun(0, a, b), a.wrapping_mul(b), "mul {a:#x} {b:#x}");
        assert_eq!(mrun(1, a, b), gold_mulh(a, b), "mulh");
        assert_eq!(mrun(2, a, b), gold_mulhsu(a, b), "mulhsu");
        assert_eq!(mrun(3, a, b), gold_mulhu(a, b), "mulhu");
        assert_eq!(mrun(4, a, b), gold_div(a, b), "div");
        assert_eq!(mrun(5, a, b), gold_divu(a, b), "divu");
        assert_eq!(mrun(6, a, b), gold_rem(a, b), "rem");
        assert_eq!(mrun(7, a, b), gold_remu(a, b), "remu");
    }
}

#[test]
fn div_edge() {
    assert_eq!(mrun(4, 0x8000_0000, 0xFFFF_FFFF), 0x8000_0000);
    assert_eq!(mrun(6, 0x8000_0000, 0xFFFF_FFFF), 0);
    assert_eq!(mrun(4, 5, 0), 0xFFFF_FFFF);
    assert_eq!(mrun(6, 5, 0), 5);
}

// ---------------------------------------------------------------- A
fn amo(funct5: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    ((funct5 << 27) | (rs2 << 20) | (rs1 << 15) | (0x2 << 12) | (rd << 7) | 0x2F) & 0xFFFF_FFFF
}

#[test]
fn lr_sc() {
    let mut mc = m();
    mc.mem_write_bytes(0x100, &0x1122_3344u32.to_le_bytes());
    mc.set_reg(2, 0x100);
    mc.set_reg(4, 0xDEAD_BEEF);
    Program::new(0)
        .w32(amo(0x02, 1, 2, 0))
        .w32(amo(0x03, 3, 2, 4))
        .load(&mut mc);
    mc.run(2).unwrap();
    assert_eq!(mc.get_reg(1), 0x1122_3344);
    assert_eq!(mc.get_reg(3), 0);
    assert_eq!(mc.mem_read_u32(0x100), 0xDEAD_BEEF);
}

#[test]
fn sc_fail_addr() {
    let mut mc = m();
    mc.mem_write_bytes(0x100, &1u32.to_le_bytes());
    mc.mem_write_bytes(0x200, &2u32.to_le_bytes());
    mc.set_reg(2, 0x100);
    mc.set_reg(3, 0x200);
    mc.set_reg(4, 0x55);
    Program::new(0)
        .w32(amo(0x02, 1, 2, 0))
        .w32(amo(0x03, 5, 3, 4))
        .load(&mut mc);
    mc.run(2).unwrap();
    assert_eq!(mc.get_reg(5), 1);
    assert_eq!(mc.mem_read_u32(0x200), 2);
}

#[test]
fn amo_ops() {
    let cases: [(u32, u32, u32, u32); 9] = [
        (0x00, 0xAA, 0x55, 0xFF), // amoadd
        (0x01, 0xAA, 0x0F, 0x0F), // amoswap
        (0x04, 0xAA, 0x55, 0xFF), // amoxor
        (0x0C, 0xAA, 0x0F, 0x0A), // amoand
        (0x08, 0xAA, 0x0F, 0xAF), // amoor
        (0x10, 0x05, 0x09, 0x05), // amomin
        (0x14, 0x05, 0x09, 0x09), // amomax
        (0x18, 0x05, 0x09, 0x05), // amominu
        (0x1C, 0x05, 0x09, 0x09), // amomaxu
    ];
    for (f5, old, val, want) in cases {
        let mut mc = m();
        mc.mem_write_bytes(0x100, &old.to_le_bytes());
        mc.set_reg(2, 0x100);
        mc.set_reg(4, val);
        Program::new(0).w32(amo(f5, 1, 2, 4)).load(&mut mc);
        mc.run(1).unwrap();
        assert_eq!(mc.get_reg(1), old, "funct5={f5:#x} rd=old");
        assert_eq!(mc.mem_read_u32(0x100), want, "funct5={f5:#x} mem");
    }
}

// ---------------------------------------------------------------- CSR
#[test]
fn csrrw() {
    let mut mc = exec(i_type(0x340, 2, 0x1, 1, 0x73), &[(2, 0x1234)]);
    assert_eq!(mc.get_reg(1), 0);
    assert_eq!(mc.csr(0x340), 0x1234);
}

#[test]
fn csrrs() {
    let mut mc = m();
    mc.set_csr(CSR_MSCRATCH, 0x00F0);
    Program::new(0).w32(i_type(0x340, 2, 0x2, 1, 0x73)).load(&mut mc);
    mc.set_reg(2, 0x1F00);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0x00F0);
    assert_eq!(mc.csr(CSR_MSCRATCH), 0x1FF0);
}

#[test]
fn csrrc() {
    let mut mc = m();
    mc.set_csr(CSR_MSCRATCH, 0xFFFF);
    Program::new(0).w32(i_type(0x340, 2, 0x3, 1, 0x73)).load(&mut mc);
    mc.set_reg(2, 0x00FF);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0xFFFF);
    assert_eq!(mc.csr(CSR_MSCRATCH), 0xFF00);
}

#[test]
fn csrrwi() {
    let mut mc = exec(i_type(0x340, 31, 0x5, 1, 0x73), &[]); // uimm=31
    assert_eq!(mc.get_reg(1), 0);
    assert_eq!(mc.csr(CSR_MSCRATCH), 31);
}

#[test]
fn csrrsi_csrrci() {
    let mut mc = m();
    mc.set_csr(CSR_MSCRATCH, 0x0F);
    Program::new(0).w32(i_type(0x340, 3, 0x6, 1, 0x73)).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MSCRATCH), 0x0F | 3);

    let mut mc = m();
    mc.set_csr(CSR_MSCRATCH, 0xFF);
    Program::new(0).w32(i_type(0x340, 1, 0x7, 1, 0x73)).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MSCRATCH), 0xFE);
}

#[test]
fn csr_unimplemented() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(i_type(0x7FF, 0, 0x2, 1, 0x73)).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 2);
    assert_eq!(mc.pc(), 0x100);
}

// ---------------------------------------------------------------- system
#[test]
fn ecall() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(0x0000_0073).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 11);
    assert_eq!(mc.csr(CSR_MEPC), 0);
    assert_eq!(mc.pc(), 0x100);
}

#[test]
fn ebreak() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(0x0010_0073).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 3);
    assert_eq!(mc.pc(), 0x100);
}

#[test]
fn illegal() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(0xFFFF_FFFF).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 2);
    assert_eq!(mc.pc(), 0x100);
}

#[test]
fn misaligned_fetch() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(0).load(&mut mc);
    mc.set_pc(0x3); // odd PC
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 0);
}

#[test]
fn mret_works() {
    let mut mc = m();
    mc.set_csr(CSR_MSTATUS, 1 << 7); // MPIE=1
    mc.set_csr(CSR_MEPC, 0x200);
    Program::new(0).w32(0x3020_0073).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 0x200);
    let ms = mc.csr(CSR_MSTATUS);
    assert_eq!((ms >> 3) & 1, 1, "MIE<-MPIE");
    assert_eq!((ms >> 7) & 1, 1, "MPIE<-1");
}

#[test]
fn fence_nop() {
    let mut mc = exec(0x0000_000F, &[]);
    assert_eq!(mc.pc(), 4);
}

#[test]
fn wfi_nop() {
    let mut mc = exec(0x1050_0073, &[]);
    assert_eq!(mc.pc(), 4);
}

// ---------------------------------------------------------------- compressed
#[test]
fn t_c_addi4spn() {
    let mut mc = m();
    mc.set_reg(2, 0x1000);
    prog(&[(c_addi4spn(0, 16), 2)]).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(8), 0x1010);
}

#[test]
fn c_lw_sw() {
    // c.sw x8,0(x13) ; c.lw x9,0(x13)  (rd'/rs1'/rs2' => x8/x13/x9)
    let mut mc = m();
    prog(&[(c_sw(0, 5, 0), 2), (c_lw(1, 5, 0), 2)]).load(&mut mc);
    mc.set_reg(8, 0xCAFE_BABE);
    mc.set_reg(13, 0x300);
    mc.run(2).unwrap();
    assert_eq!(mc.get_reg(9), 0xCAFE_BABE);
}

#[test]
fn c_addi_li_lui() {
    let mut mc = m();
    prog(&[(c_addi(1, 5), 2)]).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 5);

    let mut mc = m();
    prog(&[(c_li(1, -3), 2)]).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0xFFFF_FFFD);

    let mut mc = m();
    prog(&[(c_lui(1, 1), 2)]).load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0x1000);
}

#[test]
fn t_c_jal() {
    let mut mc = m();
    prog(&[(c_jal(4), 2)]).load(&mut mc); // +8 bytes
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 2);
    assert_eq!(mc.pc(), 8);
}

#[test]
fn c_srli_srai() {
    let mut mc = m();
    prog(&[(c_srli(0, 1), 2)]).load(&mut mc);
    mc.set_reg(8, 0x8000_0000);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(8), 0x4000_0000);

    let mut mc = m();
    prog(&[(c_srai(0, 1), 2)]).load(&mut mc);
    mc.set_reg(8, 0x8000_0000);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(8), 0xC000_0000);
}

#[test]
fn t_c_andi() {
    let mut mc = m();
    prog(&[(c_andi(0, -1), 2)]).load(&mut mc);
    mc.set_reg(8, 0x1234_5678);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(8), 0x1234_5678);

    let mut mc = m();
    prog(&[(c_andi(0, 0x0F), 2)]).load(&mut mc);
    mc.set_reg(8, 0xFFFF_FFFF);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(8), 0x0F);
}

#[test]
fn c_alu_ops() {
    let cases: [(fn(u32, u32) -> u32, u32, u32, u32); 4] = [
        (c_sub, 0x10, 0x03, 0x0D),
        (c_xor, 0xF0, 0xFF, 0x0F),
        (c_or, 0xF0, 0x0F, 0xFF),
        (c_and, 0xF5, 0x3C, 0x34),
    ];
    for (f, a, b, want) in cases {
        let mut mc = m();
        prog(&[(f(0, 1), 2)]).load(&mut mc); // rd'=x8, rs2'=x9
        mc.set_reg(8, a);
        mc.set_reg(9, b);
        mc.run(1).unwrap();
        assert_eq!(mc.get_reg(8), want);
    }
}

#[test]
fn t_c_j() {
    let mut mc = m();
    prog(&[(c_j(4), 2)]).load(&mut mc); // +8 bytes
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 8);
}

#[test]
fn c_beqz_bnez() {
    let mut mc = m();
    prog(&[(c_beqz(0, 4), 2)]).load(&mut mc);
    mc.set_reg(8, 0);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 8);

    let mut mc = m();
    prog(&[(c_beqz(0, 4), 2)]).load(&mut mc);
    mc.set_reg(8, 5);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 2);

    let mut mc = m();
    prog(&[(c_bnez(0, 4), 2)]).load(&mut mc);
    mc.set_reg(8, 5);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 8);
}

#[test]
fn t_c_slli() {
    let mut mc = m();
    prog(&[(c_slli(1, 4), 2)]).load(&mut mc);
    mc.set_reg(1, 0xF);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0xF0);
}

#[test]
fn c_lwsp_swsp() {
    let mut mc = m();
    prog(&[(c_swsp(5, 8), 2), (c_lwsp(6, 8), 2)]).load(&mut mc);
    mc.set_reg(2, 0x400);
    mc.set_reg(5, 0x1234_5678);
    mc.run(2).unwrap();
    assert_eq!(mc.get_reg(6), 0x1234_5678);
}

#[test]
fn c_jr_jalr() {
    let mut mc = m();
    prog(&[(c_jr(1), 2)]).load(&mut mc);
    mc.set_reg(1, 0x40);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 0x40);

    let mut mc = m();
    prog(&[(c_jalr(1), 2)]).load(&mut mc);
    mc.set_reg(1, 0x40);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 2); // link = pc+2
    assert_eq!(mc.pc(), 0x40);
}

#[test]
fn c_mv_add() {
    let mut mc = m();
    prog(&[(c_mv(1, 2), 2)]).load(&mut mc);
    mc.set_reg(2, 0x55);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 0x55);

    let mut mc = m();
    prog(&[(c_add(1, 2), 2)]).load(&mut mc);
    mc.set_reg(1, 5);
    mc.set_reg(2, 7);
    mc.run(1).unwrap();
    assert_eq!(mc.get_reg(1), 12);
}

// ---------------------------------------------------------------- PC
#[test]
fn sequential_and_mixed() {
    // addi (4B) @0, c.addi (2B) @4, addi (4B) @6 -> pc = 10
    let mut mc = m();
    prog(&[
        (i_type(1, 0, 0, 1, 0x13), 4),
        (c_addi(2, 1), 2),
        (i_type(1, 0, 0, 3, 0x13), 4),
    ])
    .load(&mut mc);
    mc.run(3).unwrap();
    assert_eq!(mc.pc(), 10);
    assert_eq!(mc.get_reg(1), 1);
    assert_eq!(mc.get_reg(2), 1);
    assert_eq!(mc.get_reg(3), 1);
}

#[test]
fn insn_32bit_after_16bit() {
    // IALIGN=16: 32 位指令可紧跟 16 位指令落在 2 字节边界
    // c.li x1,5 (2B) @0 ; addi x2,x1,3 (4B) @2 ; pc -> 6
    let mut mc = m();
    prog(&[(c_li(1, 5), 2), (i_type(3, 1, 0, 2, 0x13), 4)]).load(&mut mc);
    mc.run(2).unwrap();
    assert_eq!(mc.get_reg(1), 5);
    assert_eq!(mc.get_reg(2), 8);
    assert_eq!(mc.pc(), 6);
}

#[test]
fn instruction_count() {
    assert!(m().insn_count >= 90);
}
