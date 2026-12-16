-- Copyright (C) weas.top team. All rights reserved.

-- Single-entry board script for the riscv-angel Linux vmlinux image.
-- It follows the same assembly equation as every other target:
--   board -> chip -> (kernel + memory + peripherals)
-- and additionally owns the firmware image and the run budget. CLI flags
-- still override the script when explicitly supplied.

return {
  name = "riscv-angel vmlinux",
  chip = "riscv64_angel",

  elf = "../docs/vmlinux",
  max_steps = 30000000, -- enough to reach the BusyBox shell prompt

  components = {
    { name = "TERM", kind = "uart_terminal", uart = 0 },
  },
  nets = {
    { name = "console", points = {
        { uart_tx = 0 },
        { component = "TERM", pin_at = "RX" },
    } },
  },

  -- The Linux console is a board component: HTIF writes byte 0 into this net
  -- and the Lua handler decides how to present it.
  behavior = {
    TERM = {
      on_uart_tx = function(comp, byte)
        comp:write(byte)
        return true
      end,
    },
  },
}
