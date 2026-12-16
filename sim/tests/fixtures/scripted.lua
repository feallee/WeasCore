-- Copyright (C) weas.top team. All rights reserved.

-- Minimal chip whose peripheral read/write behaviour is implemented in Lua.
return {
  name = "Scripted",
  reset_pc = 0x08000000,
  memory = { "flash" },
  regions = {
    { name = "flash", base = 0x08000000, size = 0x100, store = "flash" },
  },
  peripherals = {
    { name = "TEST", kind = "unimplemented", base = 0x40000000, size = 0x100 },
  },
  vendor_csrs = {},
  behavior = {
    TEST = {
      read = function(dev, off, width)
        return 0x5A
      end,
      write = function(dev, off, width, value)
        dev.regs[off] = value
        if value == 0xFF then dev:irq(7) end
        return true
      end,
    },
  },
}
