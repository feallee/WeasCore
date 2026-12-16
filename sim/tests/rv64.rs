// Copyright (C) weas.top team. All rights reserved.

//! RV64 基础设施验证：64 位宿主状态、RV64 内核与 ELF64 加载。

use weas_sim::elf::{elf_class, Elf64};
use weas_sim::machine::Machine;

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kernel/rv64imac.lua");

fn machine() -> Machine {
    Machine::with_mem_size(KERNEL, 1 << 20).expect("load rv64 kernel")
}

#[test]
fn rv64_profile_and_addi() {
    let mut m = machine();
    assert_eq!(m.xlen(), 64);
    // addi x2, x0, 96
    m.mem_write_bytes(0, &[0x13, 0x01, 0x00, 0x06]);
    m.step().unwrap();
    assert_eq!(m.get_reg64(2), 96);
    assert_eq!(m.pc64(), 4);
}

#[test]
fn rv64_roundtrip_high_address() {
    let mut m = machine();
    m.set_pc64(0);
    m.set_reg64(1, 0xFFFF_FFFF_8000_0000);
    assert_eq!(m.get_reg64(1), 0xFFFF_FFFF_8000_0000);
    // jalr x0, 0(x1)
    m.mem_write_bytes(0, &[0x67, 0x80, 0x00, 0x00]);
    m.step().unwrap();
    assert_eq!(m.pc64(), 0xFFFF_FFFF_8000_0000);
}

#[test]
fn angel_legacy_csr_and_htif() {
    let mut m = machine();
    assert!(m.is_legacy());
    assert_eq!(m.csr64(0x50A), 0x61); // S | U64 | S64, VM off
    // csrrwi x0, 0x51E, 1 — write one byte to HTIF TOHOST.
    m.mem_write_bytes(0, &[0x73, 0xD0, 0xE0, 0x51]);
    m.step().unwrap();
    assert_eq!(m.csr64(0x51E), 0); // host clears TOHOST after servicing
}

#[test]
fn htif_identity_reports_console() {
    let mut m = machine();
    // csrrw x0, 0x51E, x5 — send HTIF_CMD_IDENTITY for device 1 with the
    // identity buffer at physical 0x800 and capacity 0xFF.
    m.set_reg64(5, (1 << 56) | (0xFF << 48) | (0x800 << 8) | 0xFF);
    m.mem_write_bytes(0, &[0x73, 0x90, 0xE2, 0x51]);
    m.step().unwrap();
    assert_eq!(m.mem_read_bytes(0x800, 4), *b"bcd\0");
    // Host must raise FROMHOST so the guest stops polling.
    assert_eq!(m.csr64(0x51F), (1 << 56) | (0xFF << 48));
}

#[test]
fn htif_identity_clears_absent_device() {
    let mut m = machine();
    m.mem_write_bytes(0x800, &[0xAA, 0xAA, 0xAA, 0xAA]);
    m.set_reg64(5, (7 << 56) | (0xFF << 48) | (0x800 << 8) | 0xFF);
    m.mem_write_bytes(0, &[0x73, 0x90, 0xE2, 0x51]);
    m.step().unwrap();
    assert_eq!(m.mem_read_bytes(0x800, 1), [0u8]);
}

#[test]
fn lr_sc_d_roundtrip() {
    let mut m = machine();
    m.mem_write_bytes64(0x200, &0x0123_4567_89AB_CDEFu64.to_le_bytes());
    m.set_reg64(1, 0x200);
    m.set_reg64(2, 0xFFFF_FFFF_FFFF_0000);
    // lr.d x3, 0(x1) ; sc.d x4, x2, 0(x1)
    m.mem_write_bytes(0, &[0xAF, 0xB1, 0x00, 0x10, 0x2F, 0xB2, 0x20, 0x18]);
    m.step().unwrap();
    assert_eq!(m.get_reg64(3), 0x0123_4567_89AB_CDEF);
    m.step().unwrap();
    assert_eq!(m.get_reg64(4), 0); // success
    assert_eq!(m.mem_read_u64(0x200), 0xFFFF_FFFF_FFFF_0000);
}

#[test]
fn lr_sc_d_invalidated_by_store() {
    let mut m = machine();
    m.mem_write_bytes64(0x200, &0x0123_4567_89AB_CDEFu64.to_le_bytes());
    m.set_reg64(1, 0x200);
    m.set_reg64(2, 0xFFFF_FFFF_FFFF_0000);
    // lr.d x3, 0(x1) ; sd x0, 0(x1) ; sc.d x4, x2, 0(x1)
    m.mem_write_bytes(
        0,
        &[0xAF, 0xB1, 0x00, 0x10, 0x23, 0xB0, 0x00, 0x00, 0x2F, 0xB2, 0x20, 0x18],
    );
    for _ in 0..3 {
        m.step().unwrap();
    }
    assert_eq!(m.get_reg64(4), 1); // reservation lost
    assert_eq!(m.mem_read_u64(0x200), 0);
}

#[test]
fn amoand_d_clears_64bit_bit() {
    let mut m = machine();
    m.mem_write_bytes64(0x100, &u64::MAX.to_le_bytes());
    m.set_reg64(1, 0x100);
    m.set_reg64(2, 0xFFFF_0000);
    // amoand.d x3, x2, 0(x1)
    m.mem_write_bytes(0, &[0xAF, 0xB1, 0x20, 0x60]);
    m.step().unwrap();
    assert_eq!(m.get_reg64(3), u64::MAX);
    assert_eq!(m.mem_read_u64(0x100), 0x0000_0000_FFFF_0000);
}

#[test]
fn amoand_d_keeps_low_word_near_2p53() {
    // Regression: values one past -2^53 used to be handed back as a double by
    // bits64.pack(), rounding onto -2^53 and silently zeroing the low word.
    // This is exactly the bootmem bitmap update that corrupted page flags.
    let mut m = machine();
    m.mem_write_bytes64(0x100, &0xFFE0_0000_0007_FFFFu64.to_le_bytes());
    m.set_reg64(1, 0x100);
    m.set_reg64(2, 0xFFDF_FFFF_FFFF_FFFF); // ~(1 << 53)
    // amoand.d x3, x2, 0(x1)
    m.mem_write_bytes(0, &[0xAF, 0xB1, 0x20, 0x60]);
    m.step().unwrap();
    assert_eq!(m.get_reg64(3), 0xFFE0_0000_0007_FFFF);
    assert_eq!(m.mem_read_u64(0x100), 0xFFC0_0000_0007_FFFF);
}

#[test]
fn fp_fmv_and_fadd_d() {
    let mut m = machine();
    // 1.5
    m.set_reg64(1, 0x3FF8_0000_0000_0000);
    // fmv.d.x f0, x1 ; fadd.d f2, f0, f0 ; fmv.x.d x3, f2
    m.mem_write_bytes(
        0,
        &[0x53, 0x80, 0x00, 0xF2, 0x53, 0x01, 0x00, 0x02, 0xD3, 0x01, 0x01, 0xE2],
    );
    for _ in 0..3 {
        m.step().unwrap();
    }
    assert_eq!(m.get_reg64(3), 0x4008_0000_0000_0000); // 3.0
}

#[test]
fn fp_fcvt_w_d_rounds_to_even() {
    let mut m = machine();
    m.set_reg64(1, 0xC004_0000_0000_0000); // -2.5
    // fmv.d.x f0, x1 ; fcvt.w.d x4, f0
    m.mem_write_bytes(0, &[0x53, 0x80, 0x00, 0xF2, 0x53, 0x02, 0x00, 0xC2]);
    m.step().unwrap();
    m.step().unwrap();
    assert_eq!(m.get_reg64(4), u64::MAX - 1); // -2 (ties to even), sign extended
}

#[test]
fn fp_fld_fsd_roundtrip() {
    let mut m = machine();
    m.mem_write_bytes64(0x200, &0x3FF8_0000_0000_0000u64.to_le_bytes()); // 1.5
    m.set_reg64(1, 0x200);
    m.set_reg64(2, 0x300);
    // fld f0, 0(x1) ; fadd.d f0, f0, f0 ; fsd f0, 0(x2)
    m.mem_write_bytes(
        0,
        &[0x07, 0xB0, 0x00, 0x00, 0x53, 0x00, 0x00, 0x02, 0x27, 0x30, 0x01, 0x00],
    );
    for _ in 0..3 {
        m.step().unwrap();
    }
    assert_eq!(m.mem_read_u64(0x300), 0x4008_0000_0000_0000); // 3.0
}

#[test]
fn elf64_loads_and_runs() {
    let mut b = vec![0u8; 124];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELF64
    b[5] = 1; // little-endian
    b[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    b[24..32].copy_from_slice(&0u64.to_le_bytes()); // entry
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[72..80].copy_from_slice(&120u64.to_le_bytes()); // p_offset
    b[96..104].copy_from_slice(&4u64.to_le_bytes()); // p_filesz
    b[104..112].copy_from_slice(&4u64.to_le_bytes()); // p_memsz
    b[120..124].copy_from_slice(&[0x13, 0x01, 0x00, 0x06]);

    assert_eq!(elf_class(&b).unwrap(), 64);
    let elf = Elf64::parse(&b).expect("parse synthetic ELF64");
    assert_eq!(elf.entry, 0);
    assert_eq!(elf.segments.len(), 1);

    let mut m = machine();
    elf.load(&mut m);
    m.step().unwrap();
    assert_eq!(m.get_reg64(2), 96);
    assert_eq!(m.pc64(), 4);
}
