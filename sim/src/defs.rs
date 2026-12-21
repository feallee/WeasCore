// Copyright (C) weas.top team. All rights reserved.

//! Static hardware definitions (the "assembly equations" in
//! `docs/REQUIREMENTS.md` §2.1/§2.2).
//!
//! Chip and board definitions are compiled into Rust as declarative values.
//! Rust validates them and builds generic behaviour models; adding a new MCU
//! or board means adding a static definition here, not touching the CPU kernel.
//! No Lua script is parsed at runtime.

use std::path::{Path, PathBuf};

/// One physical memory backing store; several regions may alias the same one.
#[derive(Clone, Debug)]
pub struct MemRegion {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub store: usize,
    pub writable: bool,
}

/// Declarative peripheral instance. `kind` selects a Rust behaviour model;
/// every address/IRQ/pin parameter comes from the definition.
#[derive(Clone, Debug)]
pub struct PeriSpec {
    pub name: String,
    pub kind: String,
    pub base: u64,
    pub size: u64,
    pub stride: u64,
    pub ports: Vec<String>,
    pub irq: u32,
    pub irq_count: usize,
    pub console: bool,
    pub words: Vec<(u64, u32)>,
}

#[derive(Clone, Debug)]
pub struct ChipDef {
    pub name: String,
    pub reset_pc: u64,
    /// Core selected by this chip (e.g. `rv64imac` for Linux/HTIF).
    pub kernel: Option<String>,
    /// Flat-RAM size for chip-less profiles; region sizes still own chip RAM.
    pub mem_size: Option<usize>,
    /// Linux boot header: address and bytes-per-unit written after ELF load.
    pub boot_header_addr: Option<u64>,
    pub boot_header_unit: u64,
    pub stores: Vec<String>,
    pub regions: Vec<MemRegion>,
    pub peripherals: Vec<PeriSpec>,
    pub vendor_csrs: Vec<u16>,
    /// Path the definition corresponds to (for diagnostics).
    pub path: PathBuf,
}

#[derive(Clone, Debug)]
pub enum Endpoint {
    /// A chip GPIO pin, e.g. `PA0`.
    Pin { port: String, bit: u32 },
    /// A chip UART transmit line by instance index.
    UartTx(usize),
    /// A chip UART receive line by instance index.
    UartRx(usize),
    /// A board component pin, e.g. `LED1.A`.
    Component { name: String, pin: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentKind {
    Led,
    Button,
    UartTerminal,
    Generic,
}

#[derive(Clone, Debug)]
pub struct ComponentSpec {
    pub name: String,
    pub kind: ComponentKind,
    /// Buttons/LEDs with inverted wiring.
    pub active_low: bool,
    /// UART instance index for `uart_terminal`.
    pub uart: usize,
    /// IRQ raised when a button is pressed (0 = no IRQ).
    pub irq: u32,
}

#[derive(Clone, Debug)]
pub struct NetSpec {
    pub name: String,
    pub points: Vec<Endpoint>,
}

#[derive(Clone, Debug)]
pub struct ClockSpec {
    pub name: String,
    pub source: String,
    pub frequency_hz: u64,
}

#[derive(Clone, Debug)]
pub struct ResetSpec {
    pub name: String,
    pub target: String,
    pub active_low: bool,
}

#[derive(Clone, Debug)]
pub struct IrqRouteSpec {
    pub name: String,
    pub source: String,
    pub irq: u32,
    pub trigger: String,
}

#[derive(Clone, Debug)]
pub struct DmaRouteSpec {
    pub name: String,
    pub request: String,
    pub channel: u32,
    pub target: String,
}

#[derive(Clone, Debug)]
pub struct BoardDef {
    pub name: String,
    pub description: Option<String>,
    pub chip: Option<String>,
    /// Board-owned execution setup, so Linux-style targets need no CLI flags.
    pub kernel: Option<String>,
    pub elf: Option<String>,
    pub mem_size: Option<usize>,
    pub max_steps: Option<u64>,
    pub tohost: Option<u32>,
    pub reset_pc: Option<u64>,
    pub components: Vec<ComponentSpec>,
    pub nets: Vec<NetSpec>,
    pub clocks: Vec<ClockSpec>,
    pub resets: Vec<ResetSpec>,
    pub irqs: Vec<IrqRouteSpec>,
    pub dma: Vec<DmaRouteSpec>,
    /// Optional device script that owns components/nets/behavior/topology.
    pub device_path: Option<PathBuf>,
    pub path: PathBuf,
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Resolve a firmware path declared by a board.
/// Every definition is compiled into Rust; only real firmware binaries are
/// read from disk at runtime.

pub fn resolve_asset(asset: &str, base: &Path) -> Result<PathBuf, String> {
    let direct = Path::new(asset);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    let candidates = [base.join(asset), workspace().join(asset)];
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("board asset not found: {asset}"))
}

/// Normalise a definition name: take the final path component (accepting both
/// `/` and `\\`) and drop an optional legacy `.lua` suffix. This lets callers
/// pass a short name, a path, or an absolute path (e.g. `Machine::set_board`).
fn base_name(script: &str) -> &str {
    let name = script.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(script);
    name.strip_suffix(".lua").unwrap_or(name)
}

/// A peripheral with the same defaults the declarative definitions relied on.
fn peri(name: &str, kind: &str, base: u64, size: u64) -> PeriSpec {
    PeriSpec {
        name: name.to_string(),
        kind: kind.to_string(),
        base,
        size,
        stride: 0x400,
        ports: Vec::new(),
        irq: 0,
        irq_count: 128,
        console: false,
        words: Vec::new(),
    }
}

/// CH32V307VCT6, compiled from the `chips/ch32v307` definition.
fn ch32v307_def() -> ChipDef {
    ChipDef {
        name: "CH32V307VCT6".to_string(),
        reset_pc: 0x0800_0000,
        kernel: Some("rv32imac".to_string()),
        mem_size: None,
        boot_header_addr: None,
        boot_header_unit: 1,
        stores: vec!["flash".to_string(), "sram".to_string()],
        regions: vec![
            MemRegion {
                name: "flash_alias".to_string(),
                base: 0x0000_0000,
                size: 0x4_0000,
                store: 0,
                writable: true,
            },
            MemRegion {
                name: "flash".to_string(),
                base: 0x0800_0000,
                size: 0x4_0000,
                store: 0,
                writable: true,
            },
            MemRegion {
                name: "sram".to_string(),
                base: 0x2000_0000,
                size: 0x1_0000,
                store: 1,
                writable: true,
            },
        ],
        peripherals: vec![
            PeriSpec {
                stride: 0x400,
                ports: vec![
                    "A".to_string(),
                    "B".to_string(),
                    "C".to_string(),
                    "D".to_string(),
                    "E".to_string(),
                ],
                ..peri("GPIO", "gpio", 0x4001_0800, 0x1400)
            },
            PeriSpec {
                irq: 53,
                console: true,
                ..peri("USART1", "uart", 0x4001_3800, 0x20)
            },
            PeriSpec {
                irq: 54,
                ..peri("USART2", "uart", 0x4000_4400, 0x20)
            },
            PeriSpec {
                irq: 55,
                ..peri("USART3", "uart", 0x4000_4800, 0x20)
            },
            PeriSpec {
                irq: 68,
                ..peri("UART4", "uart", 0x4000_4C00, 0x20)
            },
            PeriSpec {
                irq: 69,
                ..peri("UART5", "uart", 0x4000_5000, 0x20)
            },
            PeriSpec {
                irq: 87,
                ..peri("USART6", "uart", 0x4000_5400, 0x20)
            },
            PeriSpec {
                irq: 88,
                ..peri("UART7", "uart", 0x4000_5800, 0x20)
            },
            PeriSpec {
                irq: 89,
                ..peri("UART8", "uart", 0x4000_5C00, 0x20)
            },
            peri("PFIC", "pfic", 0xE000_E000, 0x1000),
            PeriSpec {
                irq: 1,
                ..peri("SysTick", "systick", 0xE000_E010, 0x10)
            },
            PeriSpec {
                irq: 12,
                ..peri("SysCnt", "scnt", 0xE000_F000, 0x18)
            },
            peri("RCC", "rcc", 0x4002_1000, 0x20),
            PeriSpec {
                irq: 22,
                ..peri("EXTI", "exti", 0x4001_0000, 0x800)
            },
            PeriSpec {
                irq: 41,
                ..peri("TIM1", "timer", 0x4001_2C00, 0x400)
            },
            PeriSpec {
                irq: 44,
                ..peri("TIM2", "timer", 0x4000_0000, 0x400)
            },
            PeriSpec {
                irq: 27,
                ..peri("DMA1", "dma", 0x4002_0000, 0x400)
            },
            PeriSpec {
                words: vec![(0x70C, 0x4000)],
                ..peri("SystemROM", "rom", 0x1FFF_F000, 0x1000)
            },
            peri("EXTEN", "null", 0x4002_3800, 0x10),
            peri("APB", "unimplemented", 0x4000_0000, 0x10_0000),
            peri("Private", "unimplemented", 0xE000_0000, 0x10_0000),
        ],
        vendor_csrs: vec![0x7C0, 0x800, 0x804, 0xBC0],
        path: workspace().join("chips/ch32v307"),
    }
}

/// riscv-angel RV64 target, compiled from the `chips/riscv64_angel` definition.
fn riscv64_angel_def() -> ChipDef {
    ChipDef {
        name: "riscv64_angel".to_string(),
        reset_pc: 0x0000_2000,
        kernel: Some("rv64imac".to_string()),
        mem_size: Some(0x00A0_0000),
        boot_header_addr: Some(0x0000_0000),
        boot_header_unit: 0x0010_0000,
        stores: vec!["ram".to_string()],
        regions: vec![MemRegion {
            name: "ram".to_string(),
            base: 0x0000_0000,
            size: 0x00A0_0000,
            store: 0,
            writable: true,
        }],
        peripherals: vec![PeriSpec {
            console: true,
            irq: 6,
            ..peri("HTIF", "htif", 0x4000_0000, 0x1000)
        }],
        vendor_csrs: vec![0x51E, 0x51F],
        path: workspace().join("chips/riscv64_angel"),
    }
}

/// Minimal scripted chip fixture, compiled from the `scripted` definition.
fn scripted_def() -> ChipDef {
    ChipDef {
        name: "Scripted".to_string(),
        reset_pc: 0x0800_0000,
        kernel: None,
        mem_size: None,
        boot_header_addr: None,
        boot_header_unit: 1,
        stores: vec!["flash".to_string()],
        regions: vec![MemRegion {
            name: "flash".to_string(),
            base: 0x0800_0000,
            size: 0x100,
            store: 0,
            writable: true,
        }],
        peripherals: vec![peri("TEST", "unimplemented", 0x4000_0000, 0x100)],
        vendor_csrs: Vec::new(),
        path: workspace().join("sim/tests/fixtures/scripted"),
    }
}

/// CH32V307EVT board, compiled from the `ch32v307_evt` definition composed
/// with the `ch32v307_evt` device netlist.
fn ch32v307_evt_def() -> BoardDef {
    BoardDef {
        name: "CH32V307EVT".to_string(),
        description: None,
        chip: Some("ch32v307".to_string()),
        kernel: None,
        elf: Some("../firmware/USART_Printf.elf".to_string()),
        mem_size: None,
        max_steps: Some(2_000_000),
        tohost: None,
        reset_pc: Some(0x0800_0000),
        components: vec![
            ComponentSpec {
                name: "LED1".to_string(),
                kind: ComponentKind::Led,
                active_low: true,
                uart: 0,
                irq: 0,
            },
            ComponentSpec {
                name: "LED2".to_string(),
                kind: ComponentKind::Led,
                active_low: true,
                uart: 0,
                irq: 0,
            },
            ComponentSpec {
                name: "KEY1".to_string(),
                kind: ComponentKind::Button,
                active_low: true,
                uart: 0,
                irq: 22,
            },
            ComponentSpec {
                name: "TERM".to_string(),
                kind: ComponentKind::UartTerminal,
                active_low: false,
                uart: 0,
                irq: 0,
            },
            ComponentSpec {
                name: "PWM1".to_string(),
                kind: ComponentKind::Generic,
                active_low: false,
                uart: 0,
                irq: 0,
            },
        ],
        nets: vec![
            NetSpec {
                name: "led1_jumper".to_string(),
                points: vec![
                    Endpoint::Pin {
                        port: "A".to_string(),
                        bit: 0,
                    },
                    Endpoint::Component {
                        name: "LED1".to_string(),
                        pin: "A".to_string(),
                    },
                ],
            },
            NetSpec {
                name: "led2_jumper".to_string(),
                points: vec![
                    Endpoint::Pin {
                        port: "A".to_string(),
                        bit: 1,
                    },
                    Endpoint::Component {
                        name: "LED2".to_string(),
                        pin: "A".to_string(),
                    },
                ],
            },
            NetSpec {
                name: "key1_jumper".to_string(),
                points: vec![
                    Endpoint::Pin {
                        port: "A".to_string(),
                        bit: 0,
                    },
                    Endpoint::Component {
                        name: "KEY1".to_string(),
                        pin: "A".to_string(),
                    },
                ],
            },
            NetSpec {
                name: "tim1_pwm".to_string(),
                points: vec![
                    Endpoint::Pin {
                        port: "A".to_string(),
                        bit: 8,
                    },
                    Endpoint::Component {
                        name: "PWM1".to_string(),
                        pin: "CH1".to_string(),
                    },
                ],
            },
            NetSpec {
                name: "term".to_string(),
                points: vec![
                    Endpoint::UartTx(0),
                    Endpoint::Component {
                        name: "TERM".to_string(),
                        pin: "RX".to_string(),
                    },
                ],
            },
            NetSpec {
                name: "usart2_to_usart3".to_string(),
                points: vec![Endpoint::UartTx(1), Endpoint::UartRx(2)],
            },
            NetSpec {
                name: "usart3_to_usart2".to_string(),
                points: vec![Endpoint::UartTx(2), Endpoint::UartRx(1)],
            },
        ],
        clocks: vec![
            ClockSpec {
                name: "HSE".to_string(),
                source: "crystal".to_string(),
                frequency_hz: 8_000_000,
            },
            ClockSpec {
                name: "LSE".to_string(),
                source: "crystal".to_string(),
                frequency_hz: 32_768,
            },
            ClockSpec {
                name: "SYSCLK".to_string(),
                source: "PLL_HSE".to_string(),
                frequency_hz: 120_000_000,
            },
        ],
        resets: vec![ResetSpec {
            name: "NRST".to_string(),
            target: "CH32V307VCT6".to_string(),
            active_low: true,
        }],
        irqs: vec![
            IrqRouteSpec {
                name: "KEY1".to_string(),
                source: "EXTI0".to_string(),
                irq: 22,
                trigger: "falling".to_string(),
            },
            IrqRouteSpec {
                name: "USART1".to_string(),
                source: "USART1".to_string(),
                irq: 53,
                trigger: "level".to_string(),
            },
            IrqRouteSpec {
                name: "USART2".to_string(),
                source: "USART2".to_string(),
                irq: 54,
                trigger: "level".to_string(),
            },
            IrqRouteSpec {
                name: "USART3".to_string(),
                source: "USART3".to_string(),
                irq: 55,
                trigger: "level".to_string(),
            },
            IrqRouteSpec {
                name: "TIM1_UP".to_string(),
                source: "TIM1".to_string(),
                irq: 41,
                trigger: "level".to_string(),
            },
            IrqRouteSpec {
                name: "DMA1_CH1".to_string(),
                source: "DMA1".to_string(),
                irq: 27,
                trigger: "level".to_string(),
            },
            IrqRouteSpec {
                name: "DMA1_CH2".to_string(),
                source: "DMA1".to_string(),
                irq: 28,
                trigger: "level".to_string(),
            },
            IrqRouteSpec {
                name: "DMA1_CH3".to_string(),
                source: "DMA1".to_string(),
                irq: 29,
                trigger: "level".to_string(),
            },
        ],
        dma: vec![
            DmaRouteSpec {
                name: "usart2_tx".to_string(),
                request: "USART2_TX".to_string(),
                channel: 7,
                target: "USART2".to_string(),
            },
            DmaRouteSpec {
                name: "usart2_rx".to_string(),
                request: "USART2_RX".to_string(),
                channel: 6,
                target: "USART2".to_string(),
            },
            DmaRouteSpec {
                name: "usart3_tx".to_string(),
                request: "USART3_TX".to_string(),
                channel: 2,
                target: "USART3".to_string(),
            },
            DmaRouteSpec {
                name: "usart3_rx".to_string(),
                request: "USART3_RX".to_string(),
                channel: 3,
                target: "USART3".to_string(),
            },
            DmaRouteSpec {
                name: "adc1".to_string(),
                request: "ADC1".to_string(),
                channel: 1,
                target: "ADC1".to_string(),
            },
            DmaRouteSpec {
                name: "mem2mem".to_string(),
                request: "MEM2MEM".to_string(),
                channel: 3,
                target: "SRAM".to_string(),
            },
        ],
        device_path: Some(workspace().join("devices/ch32v307_evt")),
        path: workspace().join("boards/ch32v307_evt"),
    }
}

/// riscv-angel vmlinux board, compiled from the `vmlinux` definition.
fn vmlinux_def() -> BoardDef {
    BoardDef {
        name: "riscv-angel vmlinux".to_string(),
        description: None,
        chip: Some("riscv64_angel".to_string()),
        kernel: None,
        elf: Some("../docs/vmlinux".to_string()),
        mem_size: None,
        max_steps: Some(30_000_000),
        tohost: None,
        reset_pc: None,
        components: vec![ComponentSpec {
            name: "TERM".to_string(),
            kind: ComponentKind::UartTerminal,
            active_low: false,
            uart: 0,
            irq: 0,
        }],
        nets: vec![NetSpec {
            name: "console".to_string(),
            points: vec![
                Endpoint::UartTx(0),
                Endpoint::Component {
                    name: "TERM".to_string(),
                    pin: "RX".to_string(),
                },
            ],
        }],
        clocks: Vec::new(),
        resets: Vec::new(),
        irqs: Vec::new(),
        dma: Vec::new(),
        device_path: None,
        path: workspace().join("boards/vmlinux"),
    }
}

/// Minimal scripted board fixture, compiled from the `scripted_board` definition.
fn scripted_board_def() -> BoardDef {
    BoardDef {
        name: "Scripted Board".to_string(),
        description: None,
        chip: Some("scripted".to_string()),
        kernel: None,
        elf: None,
        mem_size: None,
        max_steps: None,
        tohost: None,
        reset_pc: None,
        components: vec![ComponentSpec {
            name: "L".to_string(),
            kind: ComponentKind::Led,
            active_low: false,
            uart: 0,
            irq: 0,
        }],
        nets: Vec::new(),
        clocks: Vec::new(),
        resets: Vec::new(),
        irqs: Vec::new(),
        dma: Vec::new(),
        device_path: None,
        path: workspace().join("sim/tests/fixtures/scripted_board"),
    }
}

/// Load a built-in chip definition by name. Unknown names are rejected.
pub fn load_chip(script: &str) -> Result<ChipDef, String> {
    load_chip_from(script, None)
}

/// Load a built-in chip definition, also accepting a path with `base` as the
/// search directory (kept for callers that resolve chip paths from a board).
pub fn load_chip_from(script: &str, _base: Option<&Path>) -> Result<ChipDef, String> {
    match base_name(script) {
        "ch32v307" => Ok(ch32v307_def()),
        "riscv64_angel" => Ok(riscv64_angel_def()),
        "scripted" => Ok(scripted_def()),
        other => Err(format!("unknown chip definition: {other}")),
    }
}

/// Load a built-in board definition by short name or path. `Machine::set_board`
/// may pass an absolute path, so the final path component is matched.
pub fn load_board(script: &str) -> Result<BoardDef, String> {
    match base_name(script) {
        "ch32v307_evt" => Ok(ch32v307_evt_def()),
        "vmlinux" => Ok(vmlinux_def()),
        "scripted_board" => Ok(scripted_board_def()),
        other => Err(format!("unknown board definition: {other}")),
    }
}

/// Cross-check a loaded board against the chip it attaches to. This catches
/// stale pin names, out-of-range UART instances and bogus IRQ routes before
/// firmware starts instead of silently dropping a net at runtime.
pub fn validate_board(board: &BoardDef, chip: &ChipDef) -> Result<(), String> {
    // HTIF is CSR-based but exposes console instance 0 to the board exactly
    // like a UART, so count both kinds when validating netlist endpoints.
    let console_count = chip
        .peripherals
        .iter()
        .filter(|p| p.kind == "uart" || (p.kind == "htif" && p.console))
        .count();
    let irq_count = chip
        .peripherals
        .iter()
        .find(|p| p.kind == "pfic")
        .map(|p| p.irq_count)
        .unwrap_or(0);
    for net in &board.nets {
        for point in &net.points {
            match point {
                Endpoint::Pin { port, bit } => {
                    let known = chip.peripherals.iter().any(|p| {
                        p.kind == "gpio" && *bit < 32 && p.ports.iter().any(|x| x == port)
                    });
                    if !known {
                        return Err(format!(
                            "net `{}`: chip {} has no GPIO pin {}",
                            net.name, chip.name, port
                        ));
                    }
                }
                Endpoint::UartTx(i) | Endpoint::UartRx(i) if *i >= console_count => {
                    return Err(format!(
                        "net `{}`: console/UART instance {} out of range (chip has {})",
                        net.name, i, console_count
                    ));
                }
                Endpoint::Component { name, .. } => {
                    if !board.components.iter().any(|c| c.name == *name) {
                        return Err(format!("net `{}`: unknown component `{name}`", net.name));
                    }
                }
                _ => {}
            }
        }
    }
    for route in &board.irqs {
        if irq_count > 0 && route.irq as usize >= irq_count {
            return Err(format!(
                "irq route `{}`: IRQ {} out of range (PFIC has {})",
                route.name, route.irq, irq_count
            ));
        }
    }
    Ok(())
}
