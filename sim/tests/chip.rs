// Copyright (C) weas.top team. All rights reserved.

//! Chip-level integration tests (CH32V307VCT6).
use weas_sim::encoding::{i_type, s_type, u_type, Program};
use weas_sim::Machine;

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kernel/rv32imac.lua");
const SCRIPTED_BOARD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/scripted_board.lua"
);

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

// ---------------------------------------------------------------- definitions
/// Chip definitions are loaded from Lua; no address is hardcoded in Rust.
#[test]
fn chip_definition_script() {
    let def = weas_sim::defs::load_chip("ch32v307").unwrap();
    assert_eq!(def.name, "CH32V307VCT6");
    assert_eq!(def.reset_pc, 0x0800_0000);
    assert_eq!(def.regions.len(), 3);
    assert!(def.vendor_csrs.contains(&0x804));
    assert!(def
        .peripherals
        .iter()
        .any(|p| p.kind == "gpio" && p.base == 0x4001_0800));
    // Missing/invalid definitions must be rejected, not silently defaulted.
    assert!(weas_sim::defs::load_chip("no_such_chip").is_err());
}

/// A single board script assembles its chip and runs Lua-defined behaviour.
#[test]
fn scripted_behavior_single_board_entry() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(SCRIPTED_BOARD).unwrap();
    assert_eq!(m.chip_name(), "Scripted");
    assert_eq!(m.board_name(), Some("Scripted Board"));
    // The generic model would read 0; the Lua handler returns 0x5A per byte.
    assert_eq!(m.mem_read_bytes(0x4000_0000, 4), vec![0x5A; 4]);
    m.mem_write_bytes(0x4000_0000, &[0xFF, 0, 0, 0]);
    assert!(m.step().is_ok());
}

/// Board netlist drives LEDs from GPIO levels and buttons back into GPIO.
#[test]
fn board_netlist_propagation() {
    let mut m = machine();
    m.set_board("ch32v307_eval").unwrap();
    assert_eq!(m.board_name(), Some("CH32V307 Eval"));

    // GPIOA.OUTDR bit0 is connected to LED1 through the scripted net.
    m.mem_write_bytes(0x4001_080C, &1u32.to_le_bytes());
    assert_eq!(m.board_leds(), vec![("LED1".to_string(), true)]);
    m.mem_write_bytes(0x4001_080C, &0u32.to_le_bytes());
    assert_eq!(m.board_leds(), vec![("LED1".to_string(), false)]);

    // Releasing an active-low button drives PC13 high.
    m.board_set_button("KEY1", false).unwrap();
    assert_ne!(m.mem_read_u32(0x4001_1008) & (1 << 13), 0);
    assert!(weas_sim::defs::load_board("no_such_board").is_err());
}

const EVT_BOARD: &str = "ch32v307_evt";

/// EVT board definition carries declarative clocks/resets/IRQ routes and the
/// official USART2/3 cross wires; IRQ numbers come from the EVT header.
#[test]
fn evt_board_definition() {
    let board = weas_sim::defs::load_board(EVT_BOARD).unwrap();
    assert_eq!(board.name, "CH32V307EVT");
    assert_eq!(board.clocks.len(), 3);
    assert!(board
        .clocks
        .iter()
        .any(|c| c.name == "HSE" && c.frequency_hz == 8_000_000));
    assert_eq!(board.resets[0].name, "NRST");
    assert!(board.irqs.iter().any(|r| r.name == "KEY1" && r.irq == 22));
    assert!(board.nets.iter().any(|n| n
        .points
        .iter()
        .any(|p| matches!(p, weas_sim::defs::Endpoint::UartRx(2)))));

    let chip = weas_sim::defs::load_chip("ch32v307").unwrap();
    weas_sim::defs::validate_board(&board, &chip).unwrap();
    assert_eq!(
        chip.peripherals
            .iter()
            .find(|p| p.name == "USART1")
            .unwrap()
            .irq,
        53
    );
    assert_eq!(
        chip.peripherals
            .iter()
            .find(|p| p.name == "USART3")
            .unwrap()
            .irq,
        55
    );
}

/// EVT LEDs sit between VCC and the GPIO pin, so a low pin lights the LED.
#[test]
fn evt_led_is_active_low() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();

    m.mem_write_bytes(0x4001_080C, &1u32.to_le_bytes());
    assert_eq!(m.board_leds(), vec![("LED1".to_string(), false), ("LED2".to_string(), false)]);
    m.mem_write_bytes(0x4001_080C, &0u32.to_le_bytes());
    assert_eq!(m.board_leds()[0], ("LED1".to_string(), true));
}

/// KEY1 is jumpered to PA0 and its board IRQ route is EXTI0_IRQn (22).
#[test]
fn evt_button_raises_board_irq() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();
    m.mem_write_u32(0xE000_E100, 1u32 << 22); // PFIC ISER[0]
    m.board_set_button("KEY1", true).unwrap();
    assert_eq!(m.chip_pending_irq(), Some(22));
}

/// Official USART_Interrupt wires: USART2.TX -> USART3.RX and back.
#[test]
fn evt_uart_cross_wire_routes_bytes() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();

    m.mem_write_u32(0x4000_480C, 1u32 << 5); // USART3 RXNEIE
    m.mem_write_u32(0xE000_E104, 1u32 << 23); // PFIC ISER[1], IRQ55
    m.mem_write_bytes(0x4000_4404, &('X' as u16).to_le_bytes()); // USART2 DATAR

    assert_ne!(m.mem_read_u32(0x4000_4800) & 0x20, 0); // USART3 RXNE
    assert_eq!(m.chip_pending_irq(), Some(55));
    assert_eq!(m.mem_read_bytes(0x4000_4804, 1), vec![b'X']);
    assert_eq!(m.mem_read_u32(0x4000_4800) & 0x20, 0);
}
