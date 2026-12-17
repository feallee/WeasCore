-- Copyright (C) weas.top team. All rights reserved.

-- CH32V307VCT6 chip definition.
-- Edit this script to adapt the simulator to another MCU: the Rust kernel is
-- unchanged. Addresses, sizes, IRQs, pins and peripheral behaviour all live
-- here; peripherals without a `behavior` entry use generic Rust models.

return {
  name = "CH32V307VCT6",

  -- Reset PC comes from the Flash alias; the ELF entry normally overrides it.
  reset_pc = 0x08000000,

  -- Physical backing stores. Multiple regions may alias the same store.
  memory = { "flash", "sram" },

  regions = {
    -- The ELF loader writes through the 0x0 alias, so it must be writable in
    -- the simulation even though real silicon exposes it read-only.
    { name = "flash_alias", base = 0x00000000, size = 0x40000, store = "flash", writable = true },
    { name = "flash",       base = 0x08000000, size = 0x40000, store = "flash", writable = true  },
    { name = "sram",        base = 0x20000000, size = 0x10000, store = "sram",  writable = true  },
  },

  -- kind selects a Rust behaviour model; all parameters are scripted here.
  peripherals = {
    { name = "GPIO", kind = "gpio", base = 0x40010800, size = 0x1400,
      stride = 0x400, ports = { "A", "B", "C", "D", "E" } },

    -- IRQ numbers follow EXAM/SRC/Peripheral/inc/ch32v30x.h (CH32V30x_D8C).
    { name = "USART1", kind = "uart", base = 0x40013800, size = 0x20, irq = 53, console = true },
    { name = "USART2", kind = "uart", base = 0x40004400, size = 0x20, irq = 54 },
    { name = "USART3", kind = "uart", base = 0x40004800, size = 0x20, irq = 55 },
    { name = "UART4",  kind = "uart", base = 0x40004C00, size = 0x20, irq = 68 },
    { name = "UART5",  kind = "uart", base = 0x40005000, size = 0x20, irq = 69 },
    { name = "USART6", kind = "uart", base = 0x40005400, size = 0x20, irq = 87 },
    { name = "UART7",  kind = "uart", base = 0x40005800, size = 0x20, irq = 88 },
    { name = "UART8",  kind = "uart", base = 0x40005C00, size = 0x20, irq = 89 },

    { name = "PFIC", kind = "pfic", base = 0xE000E000, size = 0x1000, irq_count = 128 },
    { name = "SysTick", kind = "systick", base = 0xE000E010, size = 0x10, irq = 1 },
    { name = "SysCnt",  kind = "scnt",    base = 0xE000F000, size = 0x18, irq = 12 },
    { name = "RCC", kind = "rcc", base = 0x40021000, size = 0x20 },

    -- Factory ROM: bit14 at 0x1FFFF70C identifies CH32V307 PLL behaviour.
    { name = "SystemROM", kind = "rom", base = 0x1FFFF000, size = 0x1000,
      words = { [0x70C] = 0x4000 } },

    -- EXTEN: no PLL HSI prescaler on this model; reads return 0, writes ignored.
    { name = "EXTEN", kind = "null", base = 0x40023800, size = 0x10 },

    -- Graceful degradation: unimplemented windows still warn and read as 0.
    { name = "APB", kind = "unimplemented", base = 0x40000000, size = 0x100000 },
    { name = "Private", kind = "unimplemented", base = 0xE0000000, size = 0x100000 },
  },

  -- Vendor-private CSRs written by every WCH startup file.
  vendor_csrs = { 0x7C0, 0x800, 0x804, 0xBC0 },

  -- Peripheral behaviour implemented in Lua. `dev.regs[off]` is persistent
  -- per peripheral; `dev:irq/emit/console/log` reach the simulator host.
  -- Peripherals not listed here use the built-in generic models (PFIC,
  -- SysTick, SysCnt, GPIO, USART, ROM, null, unimplemented).
  behavior = {
    RCC = {
      read = function(dev, off, width)
        local reg = off - (off % 4)
        local byte = off % 4
        local word = dev.regs[reg] or 0
        if reg == 0x00 then
          word = bit.bor(word, 0x02) -- HSIRDY
          if bit.band(word, 0x10000) ~= 0 then word = bit.bor(word, 0x20000) end
          if bit.band(word, 0x1000000) ~= 0 then word = bit.bor(word, 0x2000000) end
        elseif reg == 0x04 then
          local sw = bit.band(word, 0x3)
          word = bit.bor(bit.band(word, 0xFFFFFFFC), bit.lshift(sw, 2))
        end
        local mask = width == 1 and 0xFF or (width == 2 and 0xFFFF or 0xFFFFFFFF)
        return bit.band(bit.rshift(word, byte * 8), mask)
      end,
      write = function(dev, off, width, value)
        local reg = off - (off % 4)
        local byte = off % 4
        if reg == 0x08 then
          dev.regs[reg] = bit.band(dev.regs[reg] or 0, bit.bnot(value))
        elseif width == 4 then
          dev.regs[reg] = value
        else
          local mask = width == 2 and 0xFFFF or 0xFF
          local shift = byte * 8
          local old = dev.regs[reg] or 0
          dev.regs[reg] = bit.bor(
            bit.band(old, bit.bnot(bit.lshift(mask, shift))),
            bit.band(bit.lshift(value, shift), bit.lshift(mask, shift)))
        end
        return true
      end,
    },
  },
}
