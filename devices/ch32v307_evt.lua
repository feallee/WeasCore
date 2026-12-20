-- Copyright (C) weas.top team. All rights reserved.
-- CH32V307EVT (VCT6-R1) device definition.
--
-- Blueprint: D:/Projects/CH32V307EVT/PUB/SCHPCB/CH32V307VCT6-R1/
--            D:/Projects/CH32V307EVT/EXAM/{GPIO,EXTI,USART,TIM,DMA}
--
-- This script is the device layer: external components, netlist and board
-- topology. It contains no kernel or ELF boot choice; those belong to the
-- core/chip/board layers. The nets below model the jumpers needed by the
-- official examples:
--   GPIO_Toggle   : PA0 -> LED1 (active low)
--   EXTI0         : KEY -> PA0  (active low, falling edge, IRQ 22)
--   USART_Printf  : USART1 TX -> TERM
--   USART_Int/Pol : PA2 <-> PB11, PA3 <-> PB10 (USART2/3 cross wires)
--   TIM/PWM       : PA8 TIM1_CH1 available for PWM_Output
--   DMA examples  : DMA1 channels 1/2/3/6/7 declared for USART/ADC/M2M
return {
    clocks = {{
        name = "HSE",
        source = "crystal",
        frequency_hz = 8000000
    }, {
        name = "LSE",
        source = "crystal",
        frequency_hz = 32768
    }, {
        name = "SYSCLK",
        source = "PLL_HSE",
        frequency_hz = 120000000
    }},

    resets = {{
        name = "NRST",
        target = "CH32V307VCT6",
        active_low = true
    }},

    irqs = {{
        name = "KEY1",
        source = "EXTI0",
        irq = 22,
        trigger = "falling"
    }, {
        name = "USART1",
        source = "USART1",
        irq = 53,
        trigger = "level"
    }, {
        name = "USART2",
        source = "USART2",
        irq = 54,
        trigger = "level"
    }, {
        name = "USART3",
        source = "USART3",
        irq = 55,
        trigger = "level"
    }, {
        name = "TIM1_UP",
        source = "TIM1",
        irq = 41,
        trigger = "level"
    }, {
        name = "DMA1_CH1",
        source = "DMA1",
        irq = 27,
        trigger = "level"
    }, {
        name = "DMA1_CH2",
        source = "DMA1",
        irq = 28,
        trigger = "level"
    }, {
        name = "DMA1_CH3",
        source = "DMA1",
        irq = 29,
        trigger = "level"
    }},

    -- Channels used by the official USART_DMA / ADC_DMA / DMA_MEM2MEM examples.
    dma = {{
        name = "usart2_tx",
        request = "USART2_TX",
        channel = 7,
        target = "USART2"
    }, {
        name = "usart2_rx",
        request = "USART2_RX",
        channel = 6,
        target = "USART2"
    }, {
        name = "usart3_tx",
        request = "USART3_TX",
        channel = 2,
        target = "USART3"
    }, {
        name = "usart3_rx",
        request = "USART3_RX",
        channel = 3,
        target = "USART3"
    }, {
        name = "adc1",
        request = "ADC1",
        channel = 1,
        target = "ADC1"
    }, {
        name = "mem2mem",
        request = "MEM2MEM",
        channel = 3,
        target = "SRAM"
    }},

    components = { -- PCB: VCC -> resistor -> LED -> LED1/LED2 net, so low level lights it.
    {
        name = "LED1",
        kind = "led",
        active_low = true
    }, {
        name = "LED2",
        kind = "led",
        active_low = true
    }, -- KEY pad1 is the KEY net, pad2 is VCC. With the internal pull-up enabled
    -- by EXTI0, pressing the key produces a falling edge on PA0.
    {
        name = "KEY1",
        kind = "button",
        active_low = true,
        irq = 22
    }, -- USART1 TX=PA9, RX=PA10; WCH debug.c defaults to USART1 @ 115200-8N1.
    {
        name = "TERM",
        kind = "uart_terminal",
        uart = 0
    }, -- TIM1_CH1 is on PA8 for the official PWM_Output example.
    {
        name = "PWM1",
        kind = "generic"
    }},

    nets = {{
        name = "led1_jumper",
        points = {{
            pin = "PA0"
        }, {
            component = "LED1",
            pin_at = "A"
        }}
    }, {
        name = "led2_jumper",
        points = {{
            pin = "PA1"
        }, {
            component = "LED2",
            pin_at = "A"
        }}
    }, {
        name = "key1_jumper",
        points = {{
            pin = "PA0"
        }, {
            component = "KEY1",
            pin_at = "A"
        }}
    }, {
        name = "tim1_pwm",
        points = {{
            pin = "PA8"
        }, {
            component = "PWM1",
            pin_at = "CH1"
        }}
    }, {
        name = "term",
        points = {{
            uart_tx = 0
        }, {
            component = "TERM",
            pin_at = "RX"
        }}
    }, -- USART_Interrupt / USART_Polling / USART_DMA hardware wiring:
    -- USART2.TX(PA2) <-> USART3.RX(PB11), USART3.TX(PB10) <-> USART2.RX(PA3).
    {
        name = "usart2_to_usart3",
        points = {{
            uart_tx = 1
        }, {
            uart_rx = 2
        }}
    }, {
        name = "usart3_to_usart2",
        points = {{
            uart_tx = 2
        }, {
            uart_rx = 1
        }}
    }},

    -- LED1/LED2 intentionally use the generic active-low LED model.
    behavior = {
        KEY1 = {
            on_button = function(comp, pressed)
                comp:set(pressed)
                return not pressed, 22
            end
        },
        TERM = {
            on_uart_tx = function(comp, byte)
                comp:write(byte)
                return true
            end
        }
    }
}
