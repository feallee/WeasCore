-- Copyright (C) weas.top team. All rights reserved.

-- Single-entry board script for the riscv-angel RV64 Linux vmlinux image.
-- The board owns the ELF image and run budget; the chip script owns the core,
-- physical RAM map and HTIF peripheral.
-- This is the canonical copy resolved by `weas-sim --board vmlinux`.

return {
  name = "riscv-angel vmlinux",
  chip = "riscv64_angel",

  elf = "../docs/vmlinux",
  max_steps = 30000000,

  components = {
    { name = "TERM", kind = "uart_terminal", uart = 0 },
  },

  nets = {
    { name = "console", points = {
        { uart_tx = 0 },
        { component = "TERM", pin_at = "RX" },
    } },
  },

  behavior = {
    TERM = {
      on_uart_tx = function(comp, byte)
        comp:write(byte)
        return true
      end,
    },
  },
}
