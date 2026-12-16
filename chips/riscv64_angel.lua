-- Copyright (C) weas.top team. All rights reserved.

-- Virtual chip for the riscv-angel RV64 Linux target.
-- The board script names this chip; the chip script selects the Lua core and
-- owns the physical memory map, so vmlinux uses the same assembly equation as
-- the CH32V307 board: board -> chip -> (kernel + memory + peripherals).

return {
  name = "riscv64_angel",

  -- RV64 Linux uses the legacy CSR/HTIF ABI implemented by this core script.
  kernel = "rv64imac",
  reset_pc = 0x00002000,

  -- Flat physical RAM; riscv-angel expects 10 MiB and reads its size at paddr 0.
  memory = { "ram" },
  mem_size = 0x00A00000,
  boot_header_addr = 0x00000000,
  boot_header_unit = 0x00100000, -- write RAM size in MiB at paddr 0
  regions = {
    { name = "ram", base = 0x00000000, size = 0x00A00000, store = "ram", writable = true },
  },

  -- HTIF is CSR-based rather than MMIO. The placeholder MMIO window is only a
  -- declarative anchor; Linux talks to it through TOHOST/FROMHOST (0x51E/0x51F),
  -- handled by the generic `angel` ABI selected above. `console = true` routes
  -- its output through the board's UART-0 component behavior.
  peripherals = {
    { name = "HTIF", kind = "htif", base = 0x40000000, size = 0x1000,
      console = true, irq = 6 },
  },

  vendor_csrs = { 0x51E, 0x51F },

  behavior = {},
}
