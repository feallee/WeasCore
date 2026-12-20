-- Copyright (C) weas.top team. All rights reserved.

-- CH32V307VCT6 芯片定义。
--
-- 编辑指南（改这里就够了）：
--   1. BASE/SIZE/IRQ：地址、窗口大小、IRQ 号只在这里写一次；下面的外设表从常量生成。
--   2. CAL：需要按数据手册/头文件校正的行为位定义，集中放在这里，behavior 不写魔数。
--   3. 新增片上外设：用 peri()/uart()/timer() 追加一行；`kind` 必须是 Rust 已实现的模型。
--   4. `unimplemented` 兜底窗口必须留在最后，否则会遮蔽具体外设。
--   5. 设备脚本 devices/*.lua 只描述板上元件和连线；改 IRQ 时需同步那里的 irq 字段。
--
-- 返回表里 Rust 只读 name/kernel/reset_pc/memory/regions/peripherals/vendor_csrs/behavior；
-- map/calibration/sources 是给人和其他工具看的元数据，加载器会忽略。

local BASE = {
  FLASH_ALIAS = 0x00000000,
  FLASH       = 0x08000000,
  SRAM        = 0x20000000,

  GPIO        = 0x40010800,
  USART1      = 0x40013800,
  USART2      = 0x40004400,
  USART3      = 0x40004800,
  UART4       = 0x40004C00,
  UART5       = 0x40005000,
  USART6      = 0x40005400,
  UART7       = 0x40005800,
  UART8       = 0x40005C00,

  PFIC        = 0xE000E000,
  SYSTICK     = 0xE000E010,
  SYSCNT      = 0xE000F000,
  RCC         = 0x40021000,
  AFIO        = 0x40010000,
  TIM1        = 0x40012C00,
  TIM2        = 0x40000000,
  DMA1        = 0x40020000,
  SYSTEM_ROM  = 0x1FFFF000,
  EXTEN       = 0x40023800,
  APB_FALLBACK = 0x40000000,
  PRIVATE_FALLBACK = 0xE0000000,
}

local SIZE = {
  FLASH       = 0x40000,
  SRAM        = 0x10000,
  GPIO        = 0x1400,
  UART        = 0x20,
  PFIC        = 0x1000,
  SYSTICK     = 0x10,
  SYSCNT      = 0x18,
  RCC         = 0x20,
  EXTI_WINDOW = 0x800,
  TIMER       = 0x400,
  DMA         = 0x400,
  SYSTEM_ROM  = 0x1000,
  EXTEN       = 0x10,
  APB_FALLBACK = 0x100000,
  PRIVATE_FALLBACK = 0x100000,
}

-- 与 D:/Projects/CH32V307EVT/EXAM/SRC/Peripheral/inc/ch32v30x.h 对齐。
local IRQ = {
  SYSTICK   = 1,
  SYSCNT    = 12,
  EXTI0     = 22,
  DMA1_CH1  = 27,
  TIM1_UP   = 41,
  TIM2      = 44,
  USART1    = 53,
  USART2    = 54,
  USART3    = 55,
  UART4     = 68,
  UART5     = 69,
  USART6    = 87,
  UART7     = 88,
  UART8     = 89,
}

-- 按数据手册校正这些位；RCC behavior 只引用这里，不再直接写位值。
local CAL = {
  rcc = {
    ctlr        = 0x00,
    cfgr0       = 0x04,
    intr        = 0x08,

    hsi_ready   = 0x00000002,
    hse_enable  = 0x00010000,
    hse_ready   = 0x00020000,
    pll_enable  = 0x01000000,
    pll_ready   = 0x02000000,

    sw_mask     = 0x00000003,
    sw_shift    = 2,
  },
  rom = {
    id_word_offset = 0x70C, -- SystemROM base + 0x70C => 0x1FFFF70C
    id_word_value  = 0x4000, -- bit14: CH32V307 PLL behaviour
  },
}

local function peri(name, kind, base, size, opts)
  local p = { name = name, kind = kind, base = base, size = size }
  if opts then
    for k, v in pairs(opts) do p[k] = v end
  end
  return p
end

local function uart(name, base, irq, console)
  return peri(name, "uart", base, SIZE.UART, { irq = irq, console = console == true })
end

local function timer(name, base, irq)
  return peri(name, "timer", base, SIZE.TIMER, { irq = irq })
end

local function region(name, base, size, store, writable)
  return { name = name, base = base, size = size, store = store, writable = writable ~= false }
end

local rom_words = {}
rom_words[CAL.rom.id_word_offset] = CAL.rom.id_word_value

local M = {
  name = "CH32V307VCT6",
  kernel = "rv32imac",

  -- ELF 入口通常覆盖 reset_pc；这里给出无 ELF 时的复位入口。
  reset_pc = BASE.FLASH,

  memory = { "flash", "sram" },

  regions = {
    -- 0x0 别名在真实硅片上只读，但 ELF 加载器通过它写 Flash，仿真中保持可写。
    region("flash_alias", BASE.FLASH_ALIAS, SIZE.FLASH, "flash", true),
    region("flash",       BASE.FLASH,       SIZE.FLASH, "flash", true),
    region("sram",        BASE.SRAM,        SIZE.SRAM,  "sram",  true),
  },

  peripherals = {
    peri("GPIO", "gpio", BASE.GPIO, SIZE.GPIO, {
      stride = 0x400,
      ports = { "A", "B", "C", "D", "E" },
    }),

    uart("USART1", BASE.USART1, IRQ.USART1, true),
    uart("USART2", BASE.USART2, IRQ.USART2, false),
    uart("USART3", BASE.USART3, IRQ.USART3, false),
    uart("UART4",  BASE.UART4,  IRQ.UART4,  false),
    uart("UART5",  BASE.UART5,  IRQ.UART5,  false),
    uart("USART6", BASE.USART6, IRQ.USART6, false),
    uart("UART7",  BASE.UART7,  IRQ.UART7,  false),
    uart("UART8",  BASE.UART8,  IRQ.UART8,  false),

    peri("PFIC",    "pfic",    BASE.PFIC,    SIZE.PFIC,    { irq_count = 128 }),
    peri("SysTick", "systick", BASE.SYSTICK, SIZE.SYSTICK, { irq = IRQ.SYSTICK }),
    peri("SysCnt",  "scnt",    BASE.SYSCNT,  SIZE.SYSCNT,  { irq = IRQ.SYSCNT }),
    peri("RCC",     "rcc",     BASE.RCC,     SIZE.RCC),

    -- AFIO_EXTICR* 在 0x40010008..，EXTI 寄存器在 0x40010400..；一个窗口覆盖两者。
    peri("EXTI", "exti", BASE.AFIO, SIZE.EXTI_WINDOW, { irq = IRQ.EXTI0 }),

    timer("TIM1", BASE.TIM1, IRQ.TIM1_UP),
    timer("TIM2", BASE.TIM2, IRQ.TIM2),

    -- DMA1_Channel1..7 的 IRQ 从 DMA1_CH1 连续编号；device 脚本引用同一编号。
    peri("DMA1", "dma", BASE.DMA1, SIZE.DMA, { irq = IRQ.DMA1_CH1 }),

    peri("SystemROM", "rom", BASE.SYSTEM_ROM, SIZE.SYSTEM_ROM, { words = rom_words }),
    peri("EXTEN", "null", BASE.EXTEN, SIZE.EXTEN),

    -- 兜底窗口必须最后声明：具体外设优先，未建模地址返回 0 并告警。
    peri("APB", "unimplemented", BASE.APB_FALLBACK, SIZE.APB_FALLBACK),
    peri("Private", "unimplemented", BASE.PRIVATE_FALLBACK, SIZE.PRIVATE_FALLBACK),
  },

  -- WCH startup 文件都会写这些厂商私有 CSR。
  vendor_csrs = { 0x7C0, 0x800, 0x804, 0xBC0 },

  behavior = {},
}

local function word_at(off)
  return off - (off % 4)
end

local function width_mask(width)
  if width == 1 then return 0xFF end
  if width == 2 then return 0xFFFF end
  return 0xFFFFFFFF
end

local function read_shifted(word, off, width)
  local byte = off % 4
  return bit.band(bit.rshift(word, byte * 8), width_mask(width))
end

local function write_masked(old, off, width, value)
  local byte = off % 4
  local mask = bit.lshift(width_mask(width), byte * 8)
  return bit.bor(
    bit.band(old, bit.bnot(mask)),
    bit.band(bit.lshift(value, byte * 8), mask))
end

-- 只有通用 Rust 模型无法覆盖的差异才写 Lua behavior；位定义来自 CAL。
M.behavior.RCC = {
  read = function(dev, off, width)
    local reg = word_at(off)
    local word = dev.regs[reg] or 0
    local c = CAL.rcc

    if reg == c.ctlr then
      word = bit.bor(word, c.hsi_ready)
      if bit.band(word, c.hse_enable) ~= 0 then word = bit.bor(word, c.hse_ready) end
      if bit.band(word, c.pll_enable) ~= 0 then word = bit.bor(word, c.pll_ready) end
    elseif reg == c.cfgr0 then
      -- SWS[1:0] 跟随 SW[1:0]；启动代码读这里判断时钟切换完成。
      local sw = bit.band(word, c.sw_mask)
      word = bit.bor(bit.band(word, bit.bnot(c.sw_mask)), bit.lshift(sw, c.sw_shift))
    end
    return read_shifted(word, off, width)
  end,

  write = function(dev, off, width, value)
    local reg = word_at(off)
    if reg == CAL.rcc.intr then
      -- INTR 是写 1 清标志；按实际访问宽度只清被写到的位。
      local clear = write_masked(0, off, width, value)
      dev.regs[reg] = bit.band(dev.regs[reg] or 0, bit.bnot(clear))
    else
      dev.regs[reg] = write_masked(dev.regs[reg] or 0, off, width, value)
    end
    return true
  end,
}

-- 元数据：加载器忽略，供人工校正和后续工具读取。
M.map = { base = BASE, size = SIZE, irq = IRQ }
M.calibration = CAL
M.sources = {
  "D:/Projects/CH32V307EVT/EXAM/SRC/Peripheral/inc/ch32v30x.h",
  "CH32V307 datasheet / reference manual",
  "D:/Projects/CH32V307EVT/PUB/SCHPCB/CH32V307VCT6-R1",
}

return M
