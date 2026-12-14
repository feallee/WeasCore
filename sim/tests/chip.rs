//! Chip-level integration tests (CH32V307VCT6).
use weas_sim::encoding::{i_type, s_type, u_type, Program};
use weas_sim::Machine;

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kernel/rv32imac.lua");

fn machine() -> Machine {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_chip("ch32v307").unwrap();
    m
}

/// lui x5, 0x40011; addi x5, x5, 0x0800 -> GPIOA(0x40010800)+0x0C OUTDR.
#[test]
fn gpio_outdr_write() {
    let mut m = machine();
    let mut p = Program::new(0x0800_0000);
    p.w32(u_type(0x40011, 5, 0x37)); // lui x5, 0x40011000
    p.w32(i_type(0x80C, 5, 0, 5, 0x13)); // addi x5, x5, -0x7F4 -> 0x4001080C
    p.w32(u_type(0xA5A5A, 6, 0x37)); // lui x6, 0xA5A5A000
    p.w32(i_type(0x5A5, 6, 0, 6, 0x13)); // addi x6, x6, 0x5A5 -> 0xA5A5A5A5
    p.w32(s_type(0, 6, 5, 2)); // sw x6, 0(x5)
    p.load(&mut m);
    for _ in 0..5 {
        m.step().unwrap();
    }
    // GPIOA OUTDR is at 0x4001080C in the chip SRAM-backed MMIO window.
    // Read through the machine's chip-aware API.
    assert_eq!(m.mem_read_u32(0x4001_080C), 0xA5A5_A5A5);
}

/// Write ASCII 'A' to USART1 DATAR at 0x40013804.
#[test]
fn usart1_tx_output() {
    let mut m = machine();
    let mut p = Program::new(0x0800_0000);
    p.w32(u_type(0x40014, 5, 0x37)); // lui x5, 0x40014000
    p.w32(i_type(0x804, 5, 0, 5, 0x13)); // addi x5, x5, -0x7FC -> 0x40013804
    p.w32(i_type(0x41, 0, 0, 6, 0x13)); // addi x6, x0, 0x41 'A'
    p.w32(s_type(0, 6, 5, 2)); // sw x6, 0(x5)
    p.load(&mut m);
    for _ in 0..4 {
        m.step().unwrap();
    }
    assert_eq!(m.chip_tx_bytes(), b"A");
}

/// Unimplemented MMIO reads return 0 instead of faulting (FR-C2).
#[test]
fn unknown_mmio_reads_zero() {
    let mut m = machine();
    assert_eq!(m.mem_read_u32(0x4002_0000), 0); // TIM2, not modelled yet
}

/// RCC clock-ready polling must terminate: HSEON/PLLON imply their RDY bits.
#[test]
fn rcc_ready_polling() {
    let mut m = machine();
    m.mem_write_bytes(0x4002_1000, &0x0001_0000u32.to_le_bytes()); // HSEON
    assert_ne!(m.mem_read_u32(0x4002_1000) & (1 << 17), 0); // HSERDY
    m.mem_write_bytes(0x4002_1000, &0x0101_0000u32.to_le_bytes()); // +PLLON
    assert_ne!(m.mem_read_u32(0x4002_1000) & (1 << 25), 0); // PLLRDY
    m.mem_write_bytes(0x4002_1004, &2u32.to_le_bytes()); // SW=PLL
    assert_eq!(m.mem_read_u32(0x4002_1004) & 0xC, 0x8); // SWS=PLL
}

/// Flash alias at 0x0 and physical Flash at 0x08000000 share storage.
#[test]
fn flash_alias() {
    let mut m = machine();
    m.mem_write_bytes(0x0800_1000, &[0x11, 0x22, 0x33, 0x44]);
    assert_eq!(m.mem_read_bytes(0x0000_1000, 4), vec![0x11, 0x22, 0x33, 0x44]);
}

/// WCH system-info ROM bit14 identifies CH32V307 PLL behaviour.
#[test]
fn system_info_rom() {
    let m = machine();
    assert_ne!(m.mem_read_u32(0x1FFF_F70C) & (1 << 14), 0);
    assert_eq!(m.mem_read_u32(0x1FFF_F000), 0);
}

/// Halfword stores to USART DATAR transmit (WCH HAL uses `sh`).
#[test]
fn usart_halfword_tx() {
    let mut m = machine();
    let mut p = Program::new(0x0800_0000);
    p.w32(u_type(0x40014, 5, 0x37));
    p.w32(i_type(0x804, 5, 0, 5, 0x13));
    p.w32(i_type(0x5A, 0, 0, 6, 0x13));
    p.w32(s_type(0, 6, 5, 1)); // sh a6, 0(a5) -> halfword DATAR write
    p.load(&mut m);
    for _ in 0..4 { m.step().unwrap(); }
    assert_eq!(m.chip_tx_bytes(), b"Z");
}

/// QingKe private CSRs are writable; mepc/mtvec keep C-extension alignment.
#[test]
fn qingke_csr_align() {
    let mut m = machine();
    m.set_csr(0x804, 0x804);
    m.set_csr(0x341, 0x74A); // main is at a 2-byte-aligned (not 4) address
    m.set_csr(0x305, 7);     // QingKe vector mode: base|3
    assert_eq!(m.csr(0x804), 0x804);
    assert_eq!(m.csr(0x341), 0x74A);
    assert_eq!(m.csr(0x305), 7);
}
