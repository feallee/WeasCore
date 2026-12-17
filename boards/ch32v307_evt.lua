-- Copyright (C) weas.top team. All rights reserved.

-- CH32V307EVT (VCT6-R1) board definition.
--
-- Blueprint: D:/Projects/CH32V307EVT/PUB/SCHPCB/CH32V307VCT6-R1/
--            D:/Projects/CH32V307EVT/EXAM/{GPIO,EXTI,USART,SYSTICK}
--
-- On the real PCB LED1/LED2/KEY are named nets on the 27x2 headers, not
-- hard-wired to PA0/PA1. The nets below model the jumpers needed by the
-- official examples:
--   GPIO_Toggle   : PA0 -> LED1 (active low)
--   EXTI0         : KEY -> PA0  (active low, falling edge, IRQ 22)
--   USART_Printf  : USART1 TX -> TERM
--   USART_Int/Pol : PA2 <-> PB11, PA3 <-> PB10 (USART2/3 cross wires)
--
-- Net points are declarative only. Behaviour lives in chip/component scripts.

return {
  name = "CH32V307EVT",
  chip = "ch32v307",
  elf = "../firmware/USART_Printf.elf",

  boot = {
    elf = "../firmware/USART_Printf.elf",
    reset_pc = 0x08000000,
  },

  clocks = {
    { name = "HSE", source = "crystal", frequency_hz = 8000000 },
    { name = "LSE", source = "crystal", frequency_hz = 32768 },
    { name = "SYSCLK", source = "PLL_HSE", frequency_hz = 120000000 },
  },

  resets = {
    { name = "NRST", target = "CH32V307VCT6", active_low = true },
  },

  irqs = {
    { name = "KEY1", source = "EXTI0", irq = 22, trigger = "falling" },
    { name = "USART1", source = "USART1", irq = 53, trigger = "level" },
    { name = "USART2", source = "USART2", irq = 54, trigger = "level" },
    { name = "USART3", source = "USART3", irq = 55, trigger = "level" },
  },

  -- The default EVT configuration needs no DMA channels. This table is kept
  -- declarative so a future board can add USART/SPI DMA routes without code.
  dma = {},

  components = {
    -- PCB: VCC -> resistor -> LED -> LED1/LED2 net, so low level lights it.
    { name = "LED1", kind = "led", active_low = true },
    { name = "LED2", kind = "led", active_low = true },

    -- KEY pad1 is the KEY net, pad2 is VCC. For the EXTI0 example the jumper
    -- is closed to PA0 and the firmware enables the internal pull-up, so the
    -- falling edge is produced by pressing the key.
    { name = "KEY1", kind = "button", active_low = true, irq = 22 },

    -- USART1 TX=PA9, RX=PA10; WCH debug.c defaults to USART1 @ 115200-8N1.
    { name = "TERM", kind = "uart_terminal", uart = 0 },
  },

  nets = {
    { name = "led1_jumper", points = {
        { pin = "PA0" },
        { component = "LED1", pin_at = "A" },
    } },
    { name = "led2_jumper", points = {
        { pin = "PA1" },
        { component = "LED2", pin_at = "A" },
    } },
    { name = "key1_jumper", points = {
        { pin = "PA0" },
        { component = "KEY1", pin_at = "A" },
    } },
    { name = "term", points = {
        { uart_tx = 0 },
        { component = "TERM", pin_at = "RX" },
    } },

    -- USART_Interrupt / USART_Polling hardware wiring from the official
    -- examples: USART2.TX(PA2) <-> USART3.RX(PB11), USART3.TX(PB10) <->
    -- USART2.RX(PA3). UART instance indices follow the chip script order.
    { name = "usart2_to_usart3", points = {
        { uart_tx = 1 },
        { uart_rx = 2 },
    } },
    { name = "usart3_to_usart2", points = {
        { uart_tx = 2 },
        { uart_rx = 1 },
    } },
  },

  -- LED1/LED2 intentionally use the generic active-low LED model.
  behavior = {
    KEY1 = {
      on_button = function(comp, pressed)
        comp:set(pressed)
        return not pressed, 22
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
