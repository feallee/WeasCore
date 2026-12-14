//! Chip-level models for the RISC-V simulator.
//!
//! A core kernel (RV32IMAC) is chip-agnostic. This module supplies the second
//! layer from `docs/REQUIREMENTS.md`: memory regions, on-chip peripherals and
//! the interrupt controller. Everything here is addressed by the guest's
//! physical address and is consulted by `Inner::mem_read_raw` /
//! `mem_write_raw` before the flat RAM array is touched.

/// Delay after a write to an unimplemented peripheral before the warning is
/// repeated, in instructions. Keeps noisy firmware (RCC polling loops etc.)
/// from flooding stderr while still making unknown accesses visible.
const WARN_INTERVAL: u64 = 2_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Port {
    A,
    B,
    C,
    D,
    E,
}

impl Port {
    fn index(self) -> usize {
        match self {
            Port::A => 0,
            Port::B => 1,
            Port::C => 2,
            Port::D => 3,
            Port::E => 4,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Port::A => "A",
            Port::B => "B",
            Port::C => "C",
            Port::D => "D",
            Port::E => "E",
        }
    }
}

const GPIO_PORTS: [Port; 5] = [Port::A, Port::B, Port::C, Port::D, Port::E];
/// GPIOA..GPIOE, each port occupies 0x400 bytes (CH32FV2x_V3xRM §5, p.164).
const GPIO_BASE: u64 = 0x4001_0800;
const GPIO_STRIDE: u64 = 0x400;

/// USART1..UART8. CH32V30x_D8C has 8 U(S)ARTs (datasheet VCT6); the register
/// block layout is the STM32-compatible one used by the WCH firmware.
const UART_BASES: [u64; 8] = [
    0x4001_3800, // USART1 (APB2)
    0x4000_4400, // USART2 (APB1)
    0x4000_4800, // USART3
    0x4000_4C00, // UART4
    0x4000_5000, // UART5
    0x4000_5400, // USART6 (APB2)
    0x4000_5800, // UART7
    0x4000_5C00, // UART8
];

/// SysTick / system timer (QingKe private peripheral bus, manual p.24/p.31).
const SYSTICK_BASE: u64 = 0xE000_E010;
const SCNT_BASE: u64 = 0xE000_F000;
/// PFIC register window (manual ch.9, p.77+).
const PFIC_BASE: u64 = 0xE000_E000;

#[derive(Default)]
struct Gpio {
    /// Port mode configuration (CTLR + CFGLR, two 32-bit words).
    cfg: [u32; 2],
    /// Last value driven to OUTDR.
    out: u32,
    /// Input value (defaults to OUTDR so a simple output-then-read-back works).
    inn: u32,
    /// Lock register.
    lock: u32,
}

#[derive(Default)]
struct Uart {
    /// STATR: TXE(7), TC(6), RXNE(5) are emulated; the rest are stored raw.
    statr: u32,
    brr: u32,
    cr1: u32,
    cr2: u32,
    cr3: u32,
    gpr: u32,
    /// RX bytes staged by the host (`WEAS_CHIP_RX` / console bridge).
    rx: std::collections::VecDeque<u8>,
}

struct Pfic {
    /// Interrupt Set-Enable / Clear-Enable: 32 bits per register.
    iser: [u32; 4],
    icer: [u32; 4],
    /// Interrupt Set-Pending / Clear-Pending.
    ispr: [u32; 4],
    icpr: [u32; 4],
    /// Interrupt Priority Registers (one byte per source).
    ipr: [u8; 128],
    /// Vector table offset (VTFIDR).
    vtfidr: u32,
    /// System control register (SCTLR).
    sctlr: u32,
    /// Config / global status.
    cfgr: u32,
    gisr: u32,
    /// Fast interrupt threshold.
    ithresdr: u32,
}

/// Reset and clock control. CH32 firmware (MounRiver's `system_ch32v30x.c`)
/// polls PLLRDY / SWS right after writing CTLR / CFGR0; if those bits never
/// appear the firmware wedges in its clock setup loop before reaching main().
#[derive(Default)]
struct Rcc {
    ctlr: u32,
    cfgr0: u32,
    intr: u32,
    ahb: u32,
    apb1: u32,
    apb2: u32,
}

#[derive(Default)]
struct SysTick {
    ctrl: u32,
    reload: u32,
    value: u32,
    calib: u32,
}

#[derive(Default)]
struct SysCnt {
    ctrl: u32,
    status: u32,
    low: u32,
    high: u32,
    cmp_low: u32,
    cmp_high: u32,
}

/// Highest-level chip state: a memory map plus a set of peripherals.
pub struct Chip {
    /// Flash image (loaded from ELF/bin at reset vector) and SRAM, kept as
    /// separate arrays so the guest's sparse 32-bit address space need not be
    /// allocated in full.
    flash: Vec<u8>,
    sram: Vec<u8>,
    gpio: [Gpio; 5],
    uart: [Uart; 8],
    pfic: Pfic,
    rcc: Rcc,
    systick: SysTick,
    scnt: SysCnt,
    /// Last instruction count at which an unknown MMIO address was reported.
    last_warn: [u64; 4],
    /// Pending interrupt numbers (QingKe `IRQn` numbering).
    pending: std::collections::BTreeSet<u32>,
    /// Console output callback (USART TX). Kept as a simple counter + buffer
    /// so the simulator can print exactly what firmware sends.
    tx_log: Vec<u8>,
}

impl Pfic {
    fn new() -> Self {
        Self {
            iser: [0; 4], icer: [0; 4], ispr: [0; 4], icpr: [0; 4],
            ipr: [0; 128], vtfidr: 0, sctlr: 0, cfgr: 0, gisr: 0, ithresdr: 0,
        }
    }
}

impl Chip {
    pub fn new() -> Self {
        Self {
            flash: vec![0; 256 * 1024],
            sram: vec![0; 64 * 1024],
            gpio: Default::default(),
            uart: Default::default(),
            pfic: Pfic::new(),
            rcc: Rcc::default(),
            systick: SysTick::default(),
            scnt: SysCnt::default(),
            last_warn: [0; 4],
            pending: std::collections::BTreeSet::new(),
            tx_log: Vec::new(),
        }
    }

    /// Reset vector for CH32V307VCT6: Flash alias at 0x00000000, physical
    /// Flash at 0x08000000. The firmware's ELF entry decides which one is
    /// used; both map to the same backing store.
    pub fn reset_pc(&self) -> u64 {
        0x0800_0000
    }

    pub fn flash_mut(&mut self) -> &mut [u8] {
        &mut self.flash
    }

    pub fn sram_mut(&mut self) -> &mut [u8] {
        &mut self.sram
    }

    /// Map a guest physical address to (slice, offset) for normal memory.
    /// Returns `None` for MMIO ranges (handled by `mmio_*`) and unmapped space.
    fn region(&self, addr: u64) -> Option<(&[u8], usize)> {
        match addr {
            0x0000_0000..=0x0003_FFFF => Some((&self.flash, addr as usize)),
            0x0800_0000..=0x0803_FFFF => Some((&self.flash, (addr - 0x0800_0000) as usize)),
            0x2000_0000..=0x2000_FFFF => Some((&self.sram, (addr - 0x2000_0000) as usize)),
            _ => None,
        }
    }

    fn region_mut(&mut self, addr: u64) -> Option<(&mut [u8], usize)> {
        match addr {
            0x0000_0000..=0x0003_FFFF => Some((&mut self.flash, addr as usize)),
            0x0800_0000..=0x0803_FFFF => Some((&mut self.flash, (addr - 0x0800_0000) as usize)),
            0x2000_0000..=0x2000_FFFF => Some((&mut self.sram, (addr - 0x2000_0000) as usize)),
            _ => None,
        }
    }

    /// Single entry point for guest reads: Flash/SRAM regions plus MMIO.
    /// `None` means the address is not mapped at all.
    pub fn read(&mut self, width: usize, addr: u64) -> Option<Result<u64, u64>> {
        if let Some((region, off)) = self.region(addr) {
            if off + width > region.len() {
                return Some(Err(addr));
            }
            let mut v = 0u64;
            for k in 0..width {
                v |= (region[off + k] as u64) << (8 * k);
            }
            return Some(Ok(v));
        }
        // WCH system-info ROM. CH32V307 firmware reads bit14 at 0x1FFFF70C
        // to distinguish V307 PLL multipliers; absent memory faults here.
        if (0x1FFFF000..=0x1FFFFFFF).contains(&addr) {
            let word = addr & !3;
            let v = if word == 0x1FFFF70C { 0x0000_4000u32 } else { 0 };
            let shift = ((addr - word) * 8) as u32;
            let mask = match width { 1 => 0xFF, 2 => 0xFFFF, _ => 0xFFFF_FFFF };
            return Some(Ok(((v >> shift) & mask) as u64));
        }
        self.mmio_read(addr, width, 0)
    }

    /// Single entry point for guest writes.
    pub fn write(&mut self, width: usize, addr: u64, value: u64) -> Option<Result<(), u64>> {
        if let Some((region, off)) = self.region_mut(addr) {
            if off + width > region.len() {
                return Some(Err(addr));
            }
            for k in 0..width {
                region[off + k] = (value >> (8 * k)) as u8;
            }
            return Some(Ok(()));
        }
        if (0x1FFFF000..=0x1FFFFFFF).contains(&addr) {
            return Some(Ok(())); // ROM: ignore writes
        }
        self.mmio_write(addr, width, value, 0)
    }

    /// Read a memory-mapped register. `None` means "not a device address",
    /// `Some(Err(cause))` means the access itself is invalid.
    pub fn mmio_read(&mut self, addr: u64, width: usize, instret: u64) -> Option<Result<u64, u64>> {
        if let Some(v) = self.read_gpio(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_uart(addr, width, instret) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_pfic(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_systick(addr, width) {
            return Some(Ok(v));
        }
        if let Some(v) = self.read_rcc(addr, width) {
            return Some(Ok(v));
        }
        if (0x4002_3800..=0x4002_380F).contains(&addr) {
            return Some(Ok(0)); // EXTEN: no PLL HSI prescaler
        }
        if is_mmio(addr) {
            self.warn(addr, instret, false);
            // Graceful degradation (FR-C2): a read of an unimplemented
            // peripheral returns 0 instead of silently succeeding with stale
            // RAM contents, but is reported with the guest address.
            return Some(Ok(0));
        }
        None
    }

    pub fn mmio_write(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> Option<Result<(), u64>> {
        if self.write_gpio(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_uart(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_pfic(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_systick(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if self.write_rcc(addr, width, value, instret) {
            return Some(Ok(()));
        }
        if (0x4002_3800..=0x4002_380F).contains(&addr) {
            return Some(Ok(())); // EXTEN: ignore writes
        }
        if is_mmio(addr) {
            self.warn(addr, instret, true);
            return Some(Ok(()));
        }
        None
    }

    fn warn(&mut self, addr: u64, instret: u64, write: bool) {
        let slot = ((addr >> 16) & 3) as usize;
        if instret.saturating_sub(self.last_warn[slot]) >= WARN_INTERVAL {
            self.last_warn[slot] = instret;
            eprintln!(
                "chip: {} unimplemented MMIO at 0x{:08X} (instret={})",
                if write { "write" } else { "read" }, addr, instret
            );
        }
    }

    // ------------------------------------------------------------------ GPIO
    fn gpio_at(&self, addr: u64) -> Option<(Port, usize)> {
        if !(GPIO_BASE..GPIO_BASE + GPIO_STRIDE * 5).contains(&addr) {
            return None;
        }
        let off = addr - GPIO_BASE;
        Some((GPIO_PORTS[(off / GPIO_STRIDE) as usize], (off % GPIO_STRIDE) as usize))
    }

    fn read_gpio(&mut self, addr: u64, width: usize) -> Option<u64> {
        let (port, off) = self.gpio_at(addr)?;
        // Sub-word reads of a 32-bit register return the appropriate byte.
        let reg = off & !3;
        let shift = ((off & 3) * 8) as u32;
        let g = &self.gpio[port.index()];
        let word = match reg {
            0x00 => g.cfg[0] as u64, // CTLR
            0x04 => g.cfg[1] as u64, // CFGLR
            0x08 => g.inn as u64,    // INDR
            0x0C => g.out as u64,    // OUTDR
            0x18 => g.lock as u64,   // LCKR
            _ => 0,
        };
        let mask = match width {
            1 => 0xFF,
            2 => 0xFFFF,
            _ => 0xFFFF_FFFF,
        };
        Some(((word >> shift) & mask) as u64)
    }

    fn write_gpio(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let Some((port, off)) = self.gpio_at(addr) else { return false };
        if width != 4 {
            self.warn(addr, instret, true);
            return true;
        }
        let v = value as u32;
        let unknown = !matches!(off, 0x00 | 0x04 | 0x0C | 0x10 | 0x14 | 0x18);
        let g = &mut self.gpio[port.index()];
        match off {
            0x00 => g.cfg[0] = v,
            0x04 => g.cfg[1] = v,
            0x0C => {
                g.out = v;
                g.inn = v;
            }
            0x10 => {
                // BSHR: low 16 bits set, high 16 bits reset (standard WCH/ST
                // bit-band alias semantics used by the SDK's GPIO_SetBits).
                let set = v & 0xFFFF;
                let reset = (v >> 16) & 0xFFFF;
                g.out = (g.out | set) & !reset;
                g.inn = g.out;
            }
            0x14 => {
                let reset = v & 0xFFFF;
                g.out &= !reset;
                g.inn = g.out;
            }
            0x18 => g.lock = v,
            _ => {}
        }
        // Keep a board-level trace of pin toggles for `--dump` / tests.
        if off == 0x0C || off == 0x10 || off == 0x14 {
            eprintln!("chip: GPIO{} = 0x{:04X}", port.name(), g.out & 0xFFFF);
        }
        if unknown {
            self.warn(addr, instret, true);
        }
        true
    }

    // ------------------------------------------------------------------ UART
    fn uart_at(&self, addr: u64) -> Option<(usize, usize)> {
        for (i, base) in UART_BASES.iter().enumerate() {
            if (*base..*base + 0x20).contains(&addr) {
                return Some((i, (addr - *base) as usize));
            }
        }
        None
    }

    fn read_uart(&mut self, addr: u64, _width: usize, _instret: u64) -> Option<u64> {
        let (i, off) = self.uart_at(addr)?;
        let u = &mut self.uart[i];
        Some(match off {
            0x00 => (u.statr | 0x80 | 0x40) as u64, // TXE + TC always ready
            0x04 => u.rx.pop_front().unwrap_or(0) as u64,
            0x08 => u.brr as u64,
            0x0C => u.cr1 as u64,
            0x10 => u.cr2 as u64,
            0x14 => u.cr3 as u64,
            0x18 => u.gpr as u64,
            _ => 0,
        })
    }

    fn write_uart(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let Some((i, off)) = self.uart_at(addr) else { return false };
        // WCH HAL uses `sh` for DATAR/CR1/CR2/CR3; a byte or halfword store
        // still triggers a transmit when it targets DATAR.
        let reg = off & !3;
        let byte = (off & 3) as u32;
        let v = value as u32;
        if off == 0x04 {
            let b = (v >> (byte * 8)) as u8;
            let u = &mut self.uart[i];
            u.statr &= !(1 << 6);
            u.statr |= 1 << 6;
            if i == 0 {
                self.tx_log.push(b);
                print!("{}", b as char);
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            if u.cr1 & (1 << 7) != 0 {
                self.pending.insert(37 + i as u32);
            }
            let _ = width;
            return true;
        }
        let set = |dst: &mut u32| {
            if width >= 4 {
                *dst = v;
            } else {
                let mask = if width == 2 { 0xFFFF } else { 0xFF };
                *dst = (*dst & !(mask << (byte * 8))) | ((v & mask) << (byte * 8));
            }
        };
        let u = &mut self.uart[i];
        match reg {
            0x08 => set(&mut u.brr),
            0x0C => set(&mut u.cr1),
            0x10 => set(&mut u.cr2),
            0x14 => set(&mut u.cr3),
            0x18 => set(&mut u.gpr),
            _ => self.warn(addr, instret, true),
        }
        true
    }

    // ------------------------------------------------------------------ PFIC
    fn read_pfic(&mut self, addr: u64, width: usize) -> Option<u64> {
        let p = &self.pfic;
        let v: u32 = match addr {
            0xE000_E000..=0xE000_E00C => p.icer[((addr - 0xE000_E000) / 4) as usize],
            0xE000_E020..=0xE000_E02C => p.iser[((addr - 0xE000_E020) / 4) as usize],
            0xE000_E040 => p.ithresdr,
            0xE000_E048 => p.cfgr,
            0xE000_E04C => p.gisr,
            0xE000_E050 => p.vtfidr,
            0xE000_E100..=0xE000_E10C => p.iser[((addr - 0xE000_E100) / 4) as usize],
            0xE000_E180..=0xE000_E18C => p.icer[((addr - 0xE000_E180) / 4) as usize],
            0xE000_E200..=0xE000_E20C => p.ispr[((addr - 0xE000_E200) / 4) as usize],
            0xE000_E280..=0xE000_E28C => p.icpr[((addr - 0xE000_E280) / 4) as usize],
            0xE000_E300..=0xE000_E30C => {
                let i = (addr - 0xE000_E300) as usize;
                u32::from_le_bytes([p.ipr[i * 4], p.ipr[i * 4 + 1], p.ipr[i * 4 + 2], p.ipr[i * 4 + 3]])
            }
            0xE000_E400..=0xE000_E4FC => {
                let i = ((addr - 0xE000_E400) / 4) as usize;
                u32::from(p.ipr[i])
            }
            0xE000_ED10 => p.sctlr,
            _ => return None,
        };
        Some(match width {
            1 => (v & 0xFF) as u64,
            2 => (v & 0xFFFF) as u64,
            _ => v as u64,
        })
    }

    fn write_pfic(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        if !(PFIC_BASE..PFIC_BASE + 0x1000).contains(&addr) {
            return false;
        }
        let v = value as u32;
        let p = &mut self.pfic;
        match addr {
            0xE000_E100..=0xE000_E10C => {
                let n = ((addr - 0xE000_E100) / 4) as usize;
                p.iser[n] |= v;
            }
            0xE000_E180..=0xE000_E18C => {
                let n = ((addr - 0xE000_E180) / 4) as usize;
                p.icer[n] |= v;
                p.iser[n] &= !v;
            }
            0xE000_E200..=0xE000_E20C => {
                let n = ((addr - 0xE000_E200) / 4) as usize;
                p.ispr[n] |= v;
                self.queue_ispr(n, v);
            }
            0xE000_E280..=0xE000_E28C => {
                let n = ((addr - 0xE000_E280) / 4) as usize;
                p.icpr[n] |= v;
                p.ispr[n] &= !v;
                for bit in 0..32 {
                    if v & (1 << bit) != 0 {
                        self.pending.remove(&((n as u32) * 32 + bit));
                    }
                }
            }
            0xE000_E300..=0xE000_E30C => {
                let i = (addr - 0xE000_E300) as usize;
                let b = v.to_le_bytes();
                for k in 0..4 {
                    p.ipr[i * 4 + k] = b[k];
                }
            }
            0xE000_E400..=0xE000_E4FC => {
                let i = ((addr - 0xE000_E400) / 4) as usize;
                p.ipr[i] = v as u8;
            }
            0xE000_E040 => p.ithresdr = v,
            0xE000_E048 => p.cfgr = v,
            0xE000_E04C => p.gisr = v,
            0xE000_E050 => p.vtfidr = v,
            0xE000_ED10 => p.sctlr = v,
            _ => self.warn(addr, instret, true),
        }
        let _ = width;
        true
    }

    fn queue_ispr(&mut self, n: usize, v: u32) {
        for bit in 0..32 {
            if v & (1 << bit) != 0 {
                self.pending.insert((n as u32) * 32 + bit);
            }
        }
    }

    // -------------------------------------------------------- SysTick / timer
    fn read_systick(&mut self, addr: u64, _width: usize) -> Option<u64> {
        if (SYSTICK_BASE..SYSTICK_BASE + 0x10).contains(&addr) {
            let s = &self.systick;
            return Some(match addr - SYSTICK_BASE {
                0x00 => s.ctrl as u64,
                0x04 => s.reload as u64,
                0x08 => s.value as u64,
                0x0C => s.calib as u64,
                _ => 0,
            });
        }
        if (SCNT_BASE..SCNT_BASE + 0x18).contains(&addr) {
            let c = &self.scnt;
            return Some(match addr - SCNT_BASE {
                0x00 => c.ctrl as u64,
                0x04 => c.status as u64,
                0x08 => c.low as u64,
                0x0C => c.high as u64,
                0x10 => c.cmp_low as u64,
                0x14 => c.cmp_high as u64,
                _ => 0,
            });
        }
        None
    }

    fn write_systick(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let v = value as u32;
        if (SYSTICK_BASE..SYSTICK_BASE + 0x10).contains(&addr) {
            match addr - SYSTICK_BASE {
                0x00 => {
                    self.systick.ctrl = v;
                    if v & 1 != 0 {
                        self.systick.value = self.systick.reload;
                    }
                }
                0x04 => self.systick.reload = v & 0x00FF_FFFF,
                0x08 => self.systick.value = v & 0x00FF_FFFF,
                0x0C => self.systick.calib = v,
                _ => self.warn(addr, instret, true),
            }
            let _ = width;
            return true;
        }
        if (SCNT_BASE..SCNT_BASE + 0x18).contains(&addr) {
            match addr - SCNT_BASE {
                0x00 => self.scnt.ctrl = v,
                0x04 => self.scnt.status = v & 1, // firmware writes SR=0 to ack
                0x08 => self.scnt.low = v,
                0x0C => self.scnt.high = v,
                0x10 => self.scnt.cmp_low = v,
                0x14 => self.scnt.cmp_high = v,
                _ => self.warn(addr, instret, true),
            }
            let _ = width;
            return true;
        }
        false
    }

    // ------------------------------------------------------------------ RCC
    fn read_rcc(&mut self, addr: u64, width: usize) -> Option<u64> {
        let r = &self.rcc;
        let (base, byte) = match addr {
            0x4002_1000..=0x4002_1003 => (0x4002_1000, (addr - 0x4002_1000) as u32),
            0x4002_1004..=0x4002_1007 => (0x4002_1004, (addr - 0x4002_1004) as u32),
            0x4002_1008..=0x4002_100B => (0x4002_1008, (addr - 0x4002_1008) as u32),
            0x4002_1014..=0x4002_1017 => (0x4002_1014, (addr - 0x4002_1014) as u32),
            0x4002_1018..=0x4002_101B => (0x4002_1018, (addr - 0x4002_1018) as u32),
            0x4002_101C..=0x4002_101F => (0x4002_101C, (addr - 0x4002_101C) as u32),
            _ => return None,
        };
        let v = match base {
            0x4002_1000 => {
                // HSI/HSI always ready; report HSE/PLL ready whenever the
                // firmware has enabled them, so its polling loop terminates.
                let mut v = r.ctlr | 0x02; // HSIRDY
                if v & (1 << 16) != 0 { v |= 1 << 17; } // HSEON -> HSERDY
                if v & (1 << 24) != 0 { v |= 1 << 25; } // PLLON -> PLLRDY
                v
            }
            0x4002_1004 => {
                // SWS mirrors SW so `while ((CFGR0 & SWS) != PLL)` exits.
                let sw = r.cfgr0 & 3;
                (r.cfgr0 & !0xC) | ((sw as u32) << 2)
            }
            0x4002_1008 => r.intr,
            0x4002_1014 => r.ahb,
            0x4002_1018 => r.apb2,
            0x4002_101C => r.apb1,
            _ => unreachable!(),
        };
        let mask = match width {
            1 => 0xFF,
            2 => 0xFFFF,
            _ => 0xFFFF_FFFF,
        };
        Some(((v >> (byte * 8)) & mask) as u64)
    }

    fn write_rcc(&mut self, addr: u64, width: usize, value: u64, instret: u64) -> bool {
        let base = match addr {
            0x4002_1000..=0x4002_1003 => 0x4002_1000,
            0x4002_1004..=0x4002_1007 => 0x4002_1004,
            0x4002_1008..=0x4002_100B => 0x4002_1008,
            0x4002_1014..=0x4002_1017 => 0x4002_1014,
            0x4002_1018..=0x4002_101B => 0x4002_1018,
            0x4002_101C..=0x4002_101F => 0x4002_101C,
            _ => return false,
        };
        let byte = (addr - base) as u32;
        let v = value as u32;
        let set = |reg: &mut u32| {
            if width >= 4 {
                *reg = v;
            } else {
                let shift = byte * 8;
                let mask = if width == 2 { 0xFFFF } else { 0xFF };
                *reg = (*reg & !(mask << shift)) | ((v & mask) << shift);
            }
        };
        match base {
            0x4002_1000 => set(&mut self.rcc.ctlr),
            0x4002_1004 => set(&mut self.rcc.cfgr0),
            0x4002_1008 => self.rcc.intr &= !v,
            0x4002_1014 => set(&mut self.rcc.ahb),
            0x4002_1018 => set(&mut self.rcc.apb2),
            0x4002_101C => set(&mut self.rcc.apb1),
            _ => {}
        }
        let _ = instret;
        true
    }

    // --------------------------------------------------------------- ticking
    /// Advance counter-based peripherals one instruction. Returns the IRQn
    /// that became pending, if any (lowest number first).
    pub fn tick(&mut self) -> Option<u32> {
        let ctrl = self.systick.ctrl;
        if ctrl & 1 != 0 && self.systick.reload != 0 {
            if self.systick.value == 0 {
                self.systick.value = self.systick.reload;
                self.systick.ctrl |= 1 << 16; // COUNTFLAG
                if ctrl & (1 << 1) != 0 {
                    self.pending.insert(1); // SysTick IRQn for QingKe = 1
                    return Some(1);
                }
            } else {
                self.systick.value -= 1;
            }
        }
        // System counter (SCNT) compares full 64-bit value against CMP.
        if self.scnt.ctrl & 1 != 0 {
            self.scnt.low = self.scnt.low.wrapping_add(1);
            if self.scnt.low == 0 {
                self.scnt.high = self.scnt.high.wrapping_add(1);
            }
            let now = ((self.scnt.high as u64) << 32) | self.scnt.low as u64;
            let cmp = ((self.scnt.cmp_high as u64) << 32) | self.scnt.cmp_low as u64;
            if cmp != 0 && now >= cmp {
                // Status is level-triggered: Delay_Ms busy-waits on SR bit0.
                self.scnt.status |= 1;
                // The IRQ itself is edge-triggered at the compare moment, so
                // it fires once even though CNT keeps counting past CMP.
                if now == cmp && self.scnt.ctrl & 2 != 0 {
                    self.pending.insert(12); // SysTick_IRQn = 12 (ch32v30x.h)
                    return Some(12);
                }
            }
        }
        None
    }

    /// Lowest pending enabled interrupt, or `None`.
    pub fn pending_irq(&self) -> Option<u32> {
        for &irq in &self.pending {
            let word = (irq / 32) as usize;
            if word < 4 && self.pfic.iser[word] & (1 << (irq % 32)) != 0 {
                return Some(irq);
            }
        }
        None
    }

    pub fn clear_pending(&mut self, irq: u32) {
        self.pending.remove(&irq);
    }

    /// Transmitted bytes from USART1, for diagnostics/tests.
    pub fn tx_bytes(&self) -> &[u8] {
        &self.tx_log
    }
}

fn is_mmio(addr: u64) -> bool {
    matches!(addr, 0x4000_0000..=0x400F_FFFF | 0xE000_0000..=0xE00F_FFFF)
}
