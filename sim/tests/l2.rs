// Copyright (C) weas.top team. All rights reserved.

//! L2 深度测试：边界值、异常路径、trap→mret 往返，以及随机差分。
//!
//! 与 l1.rs 的"逐条点名"互补：这里用随机+边界覆盖大量编码组合，期望值由
//! Rust 独立参考模型计算，而不是照抄内核行为。

use weas_sim::encoding::*;
use weas_sim::machine::{
    Machine, CSR_MCAUSE, CSR_MEPC, CSR_MISA, CSR_MSCRATCH, CSR_MSTATUS, CSR_MTVAL, CSR_MTVEC,
};

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kernel/rv32imac.lua");

fn m() -> Machine {
    Machine::new(KERNEL).expect("load kernel")
}

/// 复用单个机器：每条指令覆写地址 0 的机器码并重置 pc。
struct H {
    m: Machine,
}

impl H {
    fn new() -> Self {
        H { m: m() }
    }

    fn run(&mut self, word: u32, regs: &[(usize, u32)]) {
        for &(i, v) in regs {
            self.m.set_reg(i, v);
        }
        self.m.mem_write_bytes(0, &word.to_le_bytes());
        self.m.set_pc(0);
        self.m.run(1).unwrap();
    }
}

fn s32(v: u32) -> i64 {
    if v & 0x8000_0000 != 0 {
        v as i64 - 0x1_0000_0000
    } else {
        v as i64
    }
}

fn sex(v: u32, bits: u32) -> u32 {
    let mask: u32 = if bits == 32 { 0xFFFF_FFFF } else { (1u32 << bits) - 1 };
    let v = v & mask;
    let sign = 1u32 << (bits - 1);
    if v & sign != 0 {
        v | !mask
    } else {
        v
    }
}

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn u32(&mut self) -> u32 {
        (self.next() >> 32) as u32
    }
}

// ------------------------------------------------------------- 立即数边界
#[test]
fn imm_boundaries() {
    let mut h = H::new();
    // addi 最大正立即数
    h.run(i_type(0x7FF, 1, 0, 2, 0x13), &[(1, 0)]);
    assert_eq!(h.m.get_reg(2), 2047);
    // addi 最小负立即数（0x800 视为 -2048）
    h.run(i_type(0x800, 1, 0, 2, 0x13), &[(1, 0)]);
    assert_eq!(h.m.get_reg(2), 0xFFFF_F800);
    // addi -1
    h.run(i_type(-1, 1, 0, 2, 0x13), &[(1, 0x1000)]);
    assert_eq!(h.m.get_reg(2), 0x0FFF);
    // slti / sltiu 边界
    h.run(i_type(0x7FF, 1, 2, 2, 0x13), &[(1, 0)]);
    assert_eq!(h.m.get_reg(2), 1); // 0 < 2047
    h.run(i_type(1, 1, 3, 2, 0x13), &[(1, 0)]);
    assert_eq!(h.m.get_reg(2), 1); // 0 < 1 (unsigned)

    // lui / auipc 最高位
    h.run(u_type(0xFFFFF, 1, 0x37), &[]);
    assert_eq!(h.m.get_reg(1), 0xFFFF_F000);
    h.run(u_type(0xFFFFF, 1, 0x17), &[]); // pc=0
    assert_eq!(h.m.get_reg(1), 0xFFFF_F000);
}

// ------------------------------------------------------------- 移位全量
#[test]
fn shift_exhaustive() {
    let mut h = H::new();
    for (name, funct3, f7) in [("slli", 1u32, 0u32), ("srli", 5, 0), ("srai", 5, 0x20)] {
        for sh in 0..32u32 {
            let a = 0x8000_0001u32;
            let word = i_type(((f7 << 5) | sh) as i32, 1, funct3, 2, 0x13);
            h.run(word, &[(1, a)]);
            let want = match name {
                "slli" => a << sh,
                "srli" => a >> sh,
                _ => (s32(a) >> sh) as u32,
            };
            assert_eq!(h.m.get_reg(2), want, "{name} shamt={sh}");
        }
    }
    // 寄存器移位：低 5 位生效
    for sh in [0u32, 1, 31, 32, 33, 63, 0xFFFF_FFFF] {
        h.run(r_type(0, 2, 1, 1, 3, 0x33), &[(1, 0x8000_0001), (2, sh)]);
        assert_eq!(h.m.get_reg(3), 0x8000_0001u32 << (sh & 31), "sll sh={sh}");
    }
}

// ------------------------------------------------------------- 反向控制流
#[test]
fn branch_backward() {
    let mut mc = m();
    let mut p = Program::new(0);
    p.w32(i_type(1, 0, 0, 1, 0x13)); // 0x00 addi x1,x0,1
    p.w32(b_type(-4, 1, 1, 0)); // 0x04 beq x1,x1,-4 -> 0x00
    p.load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 4);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 0);
}

#[test]
fn jal_backward() {
    let mut mc = m();
    let mut p = Program::new(0);
    p.w32(u_type(0, 1, 0x37)); // 0x00 lui x1,0
    p.w32(j_type(-4, 0)); // 0x04 jal x0,-4 -> 0x00
    p.load(&mut mc);
    mc.run(2).unwrap();
    assert_eq!(mc.pc(), 0);
}

#[test]
fn jalr_negative_offset() {
    // jalr x1, -4(x2), x2=0x10 -> 目标 0x0C
    let mut mc = m();
    Program::new(0)
        .w32(i_type(-4, 2, 0, 1, 0x67))
        .load(&mut mc);
    mc.set_reg(2, 0x10);
    mc.run(1).unwrap();
    assert_eq!(mc.pc(), 0x0C);
    assert_eq!(mc.get_reg(1), 4);
}

#[test]
fn x0_never_written() {
    let mut h = H::new();
    h.run(i_type(5, 1, 0, 0, 0x13), &[(1, 0x1234)]); // addi x0,x1,5
    assert_eq!(h.m.get_reg(0), 0);
    h.run(r_type(0, 2, 1, 0, 0, 0x33), &[(1, 7), (2, 8)]); // add x0,x1,x2
    assert_eq!(h.m.get_reg(0), 0);
}

// ------------------------------------------------------------- 访存越界 trap
#[test]
fn load_oob_traps() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(i_type(0, 1, 2, 2, 0x03)).load(&mut mc); // lw x2,0(x1)
    mc.set_reg(1, 0x10_0000); // == mem size -> out of range
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 5);
    assert_eq!(mc.csr(CSR_MTVAL), 0x10_0000);
    assert_eq!(mc.csr(CSR_MEPC), 0);
    assert_eq!(mc.pc(), 0x100);
}

#[test]
fn store_oob_traps() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0).w32(s_type(0, 2, 1, 2)).load(&mut mc); // sw x2,0(x1)
    mc.set_reg(1, 0x10_0000);
    mc.set_reg(2, 0xAA);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 7);
    assert_eq!(mc.csr(CSR_MTVAL), 0x10_0000);
}

// ------------------------------------------------------------- CSR 异常
#[test]
fn csr_readonly_write_traps() {
    // 写 cycle(0xC00) 与 misa(0x301) 都应触发非法指令
    for csr in [0xC00u32, CSR_MISA as u32] {
        let mut mc = m();
        mc.set_csr(CSR_MTVEC, 0x100);
        Program::new(0)
            .w32(i_type(csr as i32, 2, 1, 1, 0x73))
            .load(&mut mc);
        mc.set_reg(2, 1);
        mc.run(1).unwrap();
        assert_eq!(mc.csr(CSR_MCAUSE), 2, "csr={csr:#x}");
    }
}

#[test]
fn csr_missing_read_traps() {
    let mut mc = m();
    mc.set_csr(CSR_MTVEC, 0x100);
    Program::new(0)
        .w32(i_type(0x7C1, 0, 2, 1, 0x73)) // csrrs x1, 0x7C1, x0
        .load(&mut mc);
    mc.run(1).unwrap();
    assert_eq!(mc.csr(CSR_MCAUSE), 2);
}

#[test]
fn csr_no_write_when_source_zero() {
    // csrrs/csrrsi 的 rs1/uimm == 0 时不应写 CSR
    let mut h = H::new();
    h.m.set_csr(CSR_MSCRATCH, 0x55);
    h.run(i_type(0x340, 0, 2, 1, 0x73), &[]); // csrrs x1, mscratch, x0
    assert_eq!(h.m.csr(CSR_MSCRATCH), 0x55);
    h.run(i_type(0x340, 0, 6, 1, 0x73), &[]); // csrrsi x1, mscratch, 0
    assert_eq!(h.m.csr(CSR_MSCRATCH), 0x55);
}

// ------------------------------------------------------------- trap→mret 往返
#[test]
fn trap_to_mret_resume() {
    let mut mc = m();
    mc.write_mret_stub(0x100);
    let mut p = Program::new(0);
    p.w32(0x0000_0073); // 0x00 ecall
    p.w32(i_type(7, 0, 0, 1, 0x13)); // 0x04 addi x1,x0,7
    p.load(&mut mc);
    mc.set_csr(CSR_MTVEC, 0x100);
    mc.set_csr(CSR_MSTATUS, 1 << 7); // MPIE=1

    mc.step().unwrap(); // ecall -> trap
    assert_eq!(mc.csr(CSR_MCAUSE), 11);
    assert_eq!(mc.pc(), 0x100);
    assert_eq!(mc.csr(CSR_MEPC), 0);

    mc.set_csr(CSR_MEPC, 4); // 模拟 handler 里 mepc += 4
    mc.step().unwrap(); // mret -> 0x04
    assert_eq!(mc.pc(), 4);

    mc.step().unwrap(); // addi
    assert_eq!(mc.get_reg(1), 7);
    assert_eq!(mc.pc(), 8);
}

trait MretStub {
    fn write_mret_stub(&mut self, addr: u32);
}
impl MretStub for Machine {
    fn write_mret_stub(&mut self, addr: u32) {
        self.mem_write_bytes(addr, &0x3020_0073u32.to_le_bytes());
    }
}

// ------------------------------------------------------------- 随机差分
fn alu_expect(name: &str, a: u32, b: u32) -> u32 {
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
fn fuzz_alu() {
    const OPS: [(&str, u32, u32); 10] = [
        ("add", 0, 0),
        ("sub", 0x20, 0),
        ("sll", 0, 1),
        ("slt", 0, 2),
        ("sltu", 0, 3),
        ("xor", 0, 4),
        ("srl", 0, 5),
        ("sra", 0x20, 5),
        ("or", 0, 6),
        ("and", 0, 7),
    ];
    let mut rng = Rng::new(0xC0FF_EE01);
    let mut h = H::new();
    for _ in 0..1500 {
        let (name, f7, f3) = OPS[(rng.u32() % 10) as usize];
        let a = rng.u32();
        let b = rng.u32();
        h.run(r_type(f7, 2, 1, f3, 3, 0x33), &[(1, a), (2, b)]);
        assert_eq!(
            h.m.get_reg(3),
            alu_expect(name, a, b),
            "{name} a={a:#010x} b={b:#010x}"
        );
    }
}

#[test]
fn fuzz_shift_imm() {
    let mut rng = Rng::new(0x5EED_0002);
    let mut h = H::new();
    let kinds = [(1u32, 0u32, "slli"), (5, 0, "srli"), (5, 0x20, "srai")];
    for _ in 0..300 {
        let a = rng.u32();
        let sh = rng.u32() & 31;
        let (f3, f7, name) = kinds[(rng.u32() % 3) as usize];
        let word = i_type(((f7 << 5) | sh) as i32, 1, f3, 2, 0x13);
        h.run(word, &[(1, a)]);
        let want = match name {
            "slli" => a << sh,
            "srli" => a >> sh,
            _ => (s32(a) >> sh) as u32,
        };
        assert_eq!(h.m.get_reg(2), want, "{name} a={a:#010x} sh={sh}");
    }
}

fn branch_taken(f3: u32, a: u32, b: u32) -> bool {
    match f3 {
        0 => a == b,
        1 => a != b,
        4 => s32(a) < s32(b),
        5 => s32(a) >= s32(b),
        6 => a < b,
        7 => a >= b,
        _ => unreachable!(),
    }
}

#[test]
fn fuzz_branch() {
    let mut rng = Rng::new(0xBEEF_0003);
    let mut h = H::new();
    let ft3 = [0u32, 1, 4, 5, 6, 7];
    for _ in 0..400 {
        let f3 = ft3[(rng.u32() % 6) as usize];
        let a = rng.u32();
        let b = rng.u32();
        // 13 位有符号、2 字节对齐偏移 [-4096, 4094]
        let imm = ((rng.u32() % 4096) as i32) * 2 - 4096;
        h.run(b_type(imm, 2, 1, f3), &[(1, a), (2, b)]);
        let want_pc = if branch_taken(f3, a, b) {
            imm as u32
        } else {
            4
        };
        assert_eq!(h.m.pc(), want_pc, "f3={f3} a={a:#x} b={b:#x} imm={imm}");
    }
}

#[test]
fn fuzz_mem_roundtrip() {
    let mut rng = Rng::new(0xABCD_0004);
    let mut mc = m();
    for _ in 0..300 {
        let width: usize = [1usize, 2, 4][(rng.u32() % 3) as usize];
        let align = !((width as u32) - 1);
        let addr = 0x2000 + ((rng.u32() % 0x0E00) & align);
        let mask: u32 = if width == 4 { u32::MAX } else { (1u32 << (8 * width)) - 1 };
        let value = rng.u32() & mask;

        let sf3 = match width {
            1 => 0u32,
            2 => 1,
            _ => 2,
        };
        let lf3 = match width {
            1 => 4u32, // lbu
            2 => 5,    // lhu
            _ => 2,    // lw
        };
        // sw/sh/sb x2,0(x1) ; lw/lhu/lbu x3,0(x1)
        mc.mem_write_bytes(0, &s_type(0, 2, 1, sf3).to_le_bytes());
        mc.mem_write_bytes(4, &i_type(0, 1, lf3, 3, 0x03).to_le_bytes());
        mc.set_reg(1, addr);
        mc.set_reg(2, value);
        mc.set_reg(3, 0xDEAD_BEEF);
        mc.set_pc(0);
        mc.run(2).unwrap();

        assert_eq!(mc.get_reg(3), value, "width={width} addr={addr:#x}");
        for k in 0..width {
            assert_eq!(
                mc.mem_byte(addr + k as u32),
                (value >> (8 * k)) as u8,
                "byte {k} width={width} addr={addr:#x}"
            );
        }
    }
}

#[test]
fn fuzz_mem_signed_load() {
    let mut rng = Rng::new(0x1234_0005);
    let mut mc = m();
    for _ in 0..240 {
        let width: usize = [1usize, 2, 4][(rng.u32() % 3) as usize];
        let align = !((width as u32) - 1);
        let addr = 0x2000 + ((rng.u32() % 0x0E00) & align);
        let raw = rng.u32();
        let bytes: Vec<u8> = (0..width).map(|k| (raw >> (8 * k)) as u8).collect();
        mc.mem_write_bytes(addr, &bytes);

        let f3 = match width {
            1 => 0u32, // lb
            2 => 1,    // lh
            _ => 2,    // lw
        };
        mc.mem_write_bytes(0, &i_type(0, 1, f3, 3, 0x03).to_le_bytes());
        mc.set_pc(0);
        mc.set_reg(1, addr);
        mc.set_reg(3, 0);
        mc.run(1).unwrap();

        let lsb = match width {
            1 => bytes[0] as u32,
            2 => u16::from_le_bytes([bytes[0], bytes[1]]) as u32,
            _ => raw,
        };
        assert_eq!(
            mc.get_reg(3),
            sex(lsb, (width * 8) as u32),
            "width={width} addr={addr:#x}"
        );
    }
}

// ------------------------------------------------------------- 原子指令对齐
// A 扩展要求 lr/sc/amo 的地址必须自然对齐：lr 触发 Load misaligned(4)，
// sc/amo 触发 Store/AMO misaligned(6)。
fn amo_word(funct5: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    (funct5 << 27) | (rs2 << 20) | (rs1 << 15) | (0x2 << 12) | (rd << 7) | 0x2F
}

#[test]
fn misaligned_atomics_trap() {
    let cases: [(u32, u32); 3] = [
        (amo_word(0x00, 1, 2, 4), 6), // amoadd.w x1,x4,(x2)
        (amo_word(0x03, 1, 2, 4), 6), // sc.w     x1,x4,(x2)
        (amo_word(0x02, 1, 2, 0), 4), // lr.w     x1,(x2)
    ];
    for (word, want) in cases {
        let mut mc = m();
        Program::new(0).w32(word).load(&mut mc);
        mc.set_reg(2, 0x2002); // 非 4 字节对齐
        mc.set_reg(4, 1);
        mc.run(1).unwrap();
        assert_eq!(mc.csr(CSR_MCAUSE), want, "word={word:#010x}");
    }
}
