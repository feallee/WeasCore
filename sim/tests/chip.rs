// Copyright (C) weas.top team. All rights reserved.

//! Chip-level integration tests (CH32V307VCT6).
use weas_sim::encoding::{i_type, s_type, u_type, Program};
use weas_sim::Machine;

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../cores/rv32imac.lua");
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
    let m = machine();
    assert_eq!(m.mem_read_u32(0x4002_0000), 0); // DMA1_ISR reset value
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
    m.set_board("ch32v307_evt").unwrap();
    assert_eq!(m.board_name(), Some("CH32V307EVT"));

    // EVT LED1 is active low: GPIOA.OUTDR bit0 low lights it.
    m.mem_write_bytes(0x4001_080C, &1u32.to_le_bytes());
    assert_eq!(m.board_leds(), vec![("LED1".to_string(), false), ("LED2".to_string(), false)]);
    m.mem_write_bytes(0x4001_080C, &0u32.to_le_bytes());
    assert_eq!(m.board_leds()[0], ("LED1".to_string(), true));

    // KEY1 is jumpered to PA0; releasing the active-low button drives it high.
    m.board_set_button("KEY1", false).unwrap();
    assert_ne!(m.mem_read_u32(0x4001_0808) & 1, 0);
    assert!(weas_sim::defs::load_board("no_such_board").is_err());
}

const EVT_BOARD: &str = "ch32v307_evt";

fn enable_exti0_falling(m: &mut Machine) {
    m.mem_write_u32(0x4001_0008, 0); // AFIO_EXTICR1: EXTI0 -> PA0
    m.mem_write_u32(0x4001_0400, 1); // EXTI_IMR: enable line 0
    m.mem_write_u32(0x4001_0404, 0); // EXTI_RTSR: no rising edge
    m.mem_write_u32(0x4001_0408, 1); // EXTI_FTSR: falling edge
    m.mem_write_u32(0xE000_E020, 1u32 << 22); // PFIC ISER word0
}

/// EVT board is now a thin manifest; the device script owns components, nets
/// and declarative topology for the official examples.
#[test]
fn evt_board_definition() {
    let board = weas_sim::defs::load_board(EVT_BOARD).unwrap();
    assert_eq!(board.name, "CH32V307EVT");
    assert!(board.device_path.as_ref().unwrap().ends_with("devices/ch32v307_evt.lua"));
    assert_eq!(board.components.len(), 5);
    assert!(board.nets.iter().any(|n| n.name == "tim1_pwm"));
    assert_eq!(board.clocks.len(), 3);
    assert!(board
        .clocks
        .iter()
        .any(|c| c.name == "HSE" && c.frequency_hz == 8_000_000));
    assert_eq!(board.resets[0].name, "NRST");
    assert!(board.irqs.iter().any(|r| r.name == "KEY1" && r.irq == 22));
    assert!(board.dma.iter().any(|d| d.name == "mem2mem" && d.channel == 3));
    assert!(board.nets.iter().any(|n| n
        .points
        .iter()
        .any(|p| matches!(p, weas_sim::defs::Endpoint::UartRx(2)))));

    let chip = weas_sim::defs::load_chip("ch32v307").unwrap();
    assert_eq!(chip.kernel.as_deref(), Some("rv32imac"));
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
    assert!(chip.peripherals.iter().any(|p| p.kind == "exti"));
    assert!(chip.peripherals.iter().any(|p| p.kind == "timer"));
    assert!(chip.peripherals.iter().any(|p| p.kind == "dma"));
}

/// GPIO_Toggle / official LED example: EVT LEDs sit between VCC and the GPIO
/// pin, so a low pin lights the LED.
#[test]
fn evt_led_is_active_low() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();

    m.mem_write_bytes(0x4001_080C, &1u32.to_le_bytes());
    assert_eq!(m.board_leds(), vec![("LED1".to_string(), false), ("LED2".to_string(), false)]);
    m.mem_write_bytes(0x4001_080C, &0u32.to_le_bytes());
    assert_eq!(m.board_leds()[0], ("LED1".to_string(), true));
}

/// EXTI0 example: KEY1 is jumpered to PA0. Only the configured falling edge
/// raises IRQ22; a rising edge with RTSR disabled does not.
#[test]
fn evt_button_raises_exti0_falling_irq() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();
    enable_exti0_falling(&mut m);
    assert_eq!(m.mem_read_u32(0x4001_0008), 0);
    assert_eq!(m.mem_read_u32(0x4001_0400), 1);
    assert_eq!(m.mem_read_u32(0x4001_0408), 1);
    assert_eq!(m.mem_read_u32(0xE000_E020), 1u32 << 22);

    m.board_set_button("KEY1", true).unwrap();
    assert_eq!(m.chip_pending_irq(), Some(22));
    assert_ne!(m.mem_read_u32(0x4001_0414) & 1, 0); // EXTI_PR line0

    m.chip_clear_irq(22);
    m.mem_write_u32(0x4001_0414, 1); // clear EXTI_PR
    m.board_set_button("KEY1", false).unwrap();
    assert_eq!(m.chip_pending_irq(), None);
}

/// USART_Interrupt example: USART2.TX -> USART3.RX and back.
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

/// TIM_INT example: TIM1 update event raises IRQ41 when UIE is enabled.
#[test]
fn evt_timer1_update_irq() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();
    m.mem_write_u32(0xE000_E104, 1u32 << 9); // PFIC ISER[1], IRQ41
    m.mem_write_u32(0x4001_2C2C, 4); // TIM1 ARR
    m.mem_write_u32(0x4001_2C0C, 1); // TIM1 DIER.UIE
    m.mem_write_u32(0x4001_2C00, 1); // TIM1 CR1.CEN

    for _ in 0..6 {
        m.chip_tick();
    }
    assert_eq!(m.chip_pending_irq(), Some(41));
    assert_ne!(m.mem_read_u32(0x4001_2C10) & 1, 0); // TIM1_SR.UIF
}

/// DMA_MEM2MEM example: channel 3 copies CPAR -> CMAR and sets TC3.
#[test]
fn evt_dma_mem2mem_copies_bytes() {
    let mut m = Machine::with_mem_size(KERNEL, 1 << 20).unwrap();
    m.set_board(EVT_BOARD).unwrap();
    let src = 0x2000_1000u32;
    let dst = 0x2000_2000u32;
    m.mem_write_bytes(src, b"WEAS");

    let ch3 = 0x4002_0030u32; // DMA1_Channel3
    m.mem_write_u32(ch3 + 0x08, src);
    m.mem_write_u32(ch3 + 0x0C, dst);
    m.mem_write_u32(ch3 + 0x04, 4);
    let ccr = (1 << 14) | (1 << 7) | (1 << 6) | 1; // MEM2MEM | MINC | PINC | EN
    m.mem_write_u32(ch3, ccr);

    for _ in 0..8 {
        m.chip_tick();
    }
    assert_eq!(m.mem_read_bytes(dst, 4), b"WEAS".to_vec());
    assert_ne!(m.mem_read_u32(0x4002_0000) & (1 << 9), 0); // DMA1_ISR.TC3
}
