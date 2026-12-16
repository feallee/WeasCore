-- Copyright (C) weas.top team. All rights reserved.

-- Example board for a CH32V307 eval board, and the simulator's single entry
-- point: it names its chip, declares the firmware image, components + named
-- connections, and implements component behaviour in Lua. Edit this one file
-- (or write a new one) to attach different firmware/LEDs/buttons/terminals to
-- a different chip.

return {
  name = "CH32V307 Eval",
  chip = "ch32v307",
  elf = "../firmware/USART_Printf.elf",

  components = {
    { name = "LED1", kind = "led", active_low = false },
    { name = "KEY1", kind = "button", active_low = true, irq = 0 },
    { name = "TERM", kind = "uart_terminal", uart = 0 },
  },

  nets = {
    { name = "led1", points = {
        { pin = "PA0" },
        { component = "LED1", pin_at = "A" },
    } },
    { name = "key1", points = {
        { pin = "PC13" },
        { component = "KEY1", pin_at = "A" },
    } },
    { name = "term", points = {
        { uart_tx = 0 },
        { component = "TERM", pin_at = "RX" },
    } },
  },

  -- Component behaviour lives here too: each handler receives its component
  -- table (`comp:set/get/write/log`) and returns true when it handled the event.
  -- Delete a handler and the built-in generic model takes over.
  behavior = {
    LED1 = {
      on_gpio = function(comp, level)
        comp:set(level)
        return true
      end,
    },
    KEY1 = {
      on_button = function(comp, pressed)
        comp:set(pressed)
        return not pressed, 0  -- active-low level, no IRQ
      end,
    },
    TERM = {
      on_uart_tx = function(comp, byte)
        comp:write(byte)
        return true
      end,
    },
  },
}
