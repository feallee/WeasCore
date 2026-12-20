-- Copyright (C) weas.top team. All rights reserved.

-- CH32V307EVT (VCT6-R1) board manifest.
--
-- The device layer lives in devices/ch32v307_evt.lua (components + nets +
-- topology). The chip layer lives in chips/ch32v307.lua (core + memory +
-- peripherals). This board only composes them and selects the boot image.

return {
  name = "CH32V307EVT",
  chip = "ch32v307",
  device = "ch32v307_evt",

  boot = {
    elf = "../firmware/USART_Printf.elf",
    reset_pc = 0x08000000,
  },

  -- Default run budget for the shipped USART_Printf firmware. CLI flags still
  -- override this for other EVT examples.
  max_steps = 2000000,
}
