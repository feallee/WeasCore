-- Copyright (C) weas.top team. All rights reserved.

-- Board with no generic components; its chip carries the behaviour script.
return {
  name = "Scripted Board",
  chip = "scripted",
  components = {
    { name = "L", kind = "led", active_low = false },
  },
  nets = {},
  behavior = {
    L = {
      on_gpio = function(comp, level)
        comp:set(level)
        return true
      end,
    },
  },
}
