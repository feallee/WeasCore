// Copyright (C) weas.top team. All rights reserved.

//! Board-level assembly: components + named nets + logic-level propagation.
//!
//! The netlist is defined as compiled-in Rust values in `defs.rs`. This module
//! only propagates levels between chip pins/UARTs and board components.

use std::io::Write;

use crate::defs::{BoardDef, ComponentKind, Endpoint};

pub struct Board {
    name: String,
    def: BoardDef,
    /// Per-component state: LED on/off, button pressed/released.
    state: Vec<bool>,
}

impl Board {
    pub fn from_def(def: BoardDef) -> Self {
        let state = vec![false; def.components.len()];
        Self {
            name: def.name.clone(),
            def,
            state,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn comp_index(&self, name: &str) -> Option<usize> {
        self.def
            .components
            .iter()
            .position(|c| c.name == name)
    }

    /// Components connected to a chip GPIO pin by a named net.
    pub fn components_on_pin(&self, port: &str, bit: u32) -> Vec<String> {
        let mut out = Vec::new();
        for net in &self.def.nets {
            if !net.points.iter().any(|p| {
                matches!(p, Endpoint::Pin { port: pp, bit: bb } if pp == port && *bb == bit)
            }) {
                continue;
            }
            for p in &net.points {
                if let Endpoint::Component { name, .. } = p {
                    if !out.contains(name) {
                        out.push(name.clone());
                    }
                }
            }
        }
        out
    }

    /// Components connected to a chip UART transmit line.
    pub fn components_on_uart(&self, uart: usize) -> Vec<String> {
        let mut out = Vec::new();
        for net in &self.def.nets {
            if !net.points.iter().any(|p| matches!(p, Endpoint::UartTx(u) if *u == uart)) {
                continue;
            }
            for p in &net.points {
                if let Endpoint::Component { name, .. } = p {
                    if !out.contains(name) {
                        out.push(name.clone());
                    }
                }
            }
        }
        out
    }

    /// Other chip pins joined to this pin by a jumper-style net.
    pub fn pins_on_pin(&self, port: &str, bit: u32) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        for net in &self.def.nets {
            if !net.points.iter().any(|p| {
                matches!(p, Endpoint::Pin { port: pp, bit: bb } if pp == port && *bb == bit)
            }) {
                continue;
            }
            for p in &net.points {
                if let Endpoint::Pin { port: pp, bit: bb } = p {
                    if pp == port && *bb == bit { continue; }
                    let peer = (pp.clone(), *bb);
                    if !out.contains(&peer) { out.push(peer); }
                }
            }
        }
        out
    }

    /// UART receive instances wired to a transmit instance by a net.
    pub fn uart_rx_targets(&self, tx: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for net in &self.def.nets {
            if !net.points.iter().any(|p| matches!(p, Endpoint::UartTx(u) if *u == tx)) {
                continue;
            }
            for p in &net.points {
                if let Endpoint::UartRx(rx) = p {
                    if !out.contains(rx) { out.push(*rx); }
                }
            }
        }
        out
    }

    /// IRQ declared by a board route, falling back to the component's own IRQ.
    pub fn irq_for_source(&self, source: &str) -> Option<u32> {
        self.def
            .irqs
            .iter()
            .find(|r| r.source == source || r.name == source)
            .map(|r| r.irq)
    }

    /// Drive one LED component by name using the generic model.
    pub fn set_led(&mut self, name: &str, level: bool) {
        if let Some(i) = self.comp_index(name) {
            if self.def.components[i].kind == ComponentKind::Led {
                let inverted = self.def.components[i].active_low;
                self.state[i] = if inverted { !level } else { level };
            }
        }
    }

    /// Record a component state decided by a script handler.
    pub     fn   set_component_state(&mut self, name: &str, on: bool) {
        if let Some(i) = self.comp_index(name) {
              self.state[i] = on;
        }
    }

    /// Send a byte to one terminal component by name using the generic model.
    pub fn uart_tx_component(&mut self, name: &str, uart: usize, byte: u8) -> bool {
        let Some(i) = self.comp_index(name) else { return false };
        let c = &self.def.components[i];
        if c.kind != ComponentKind::UartTerminal || c.uart != uart {
            return false;
        }
        print!("{}", byte as char);
        let _ = std::io::stdout().flush();
        self.state[i] = true;
        true
    }

    /// LED state by component name (true = lit).
    pub fn led(&self, name: &str) -> Option<bool> {
        let i = self.comp_index(name)?;
        if self.def.components[i].kind != ComponentKind::Led {
            return None;
        }
        Some(self.state[i])
    }

    pub fn leds(&self) -> Vec<(String, bool)> {
        self.def
            .components
            .iter()
            .zip(self.state.iter())
            .filter(|(c, _)| c.kind == ComponentKind::Led)
            .map(|(c, on)| (c.name.clone(), *on))
            .collect()
    }

    /// Propagate a chip GPIO pin level to every LED connected by a net.
    pub fn on_gpio_write(&mut self, port: &str, bit: u32, level: bool) {
        for net in &self.def.nets {
            if !net.points.iter().any(|p| matches!(p, Endpoint::Pin { port: pp, bit: bb } if pp == port && *bb == bit)) {
                continue;
            }
            for point in &net.points {
                if let Endpoint::Component { name, .. } = point {
                    if let Some(i) = self.comp_index(name) {
                        if self.def.components[i].kind == ComponentKind::Led {
                            let inverted = self.def.components[i].active_low;
                            self.state[i] = if inverted { !level } else { level };
                        }
                    }
                }
            }
        }
    }

    /// Route a UART transmit byte to a board terminal; returns true if a
    /// terminal consumed it (the chip must not print it directly then).
    pub fn on_uart_tx(&mut self, uart: usize, byte: u8) -> bool {
        let mut consumed = false;
        for net in &self.def.nets {
            if !net
                .points
                .iter()
                .any(|p| matches!(p, Endpoint::UartTx(u) if *u == uart))
            {
                continue;
            }
            for point in &net.points {
                if let Endpoint::Component { name, .. } = point {
                    let Some(i) = self.comp_index(name) else { continue };
                    if self.def.components[i].kind == ComponentKind::UartTerminal
                        && self.def.components[i].uart == uart
                    {
                        print!("{}", byte as char);
                        let _ = std::io::stdout().flush();
                        self.state[i] = true;
                        consumed = true;
                    }
                }
            }
        }
        consumed
    }

    /// Press/release a board button. Returns the chip pin driven and its IRQ
    /// so the chip can update its input register and interrupt controller.
    pub fn set_button(&mut self, name: &str, pressed: bool) -> Option<(String, u32, u32, bool)> {
        let i = self.comp_index(name)?;
        if self.def.components[i].kind != ComponentKind::Button {
            return None;
        }
        self.state[i] = pressed;
        let irq = self.def.components[i].irq;
        let inverted = self.def.components[i].active_low;
        let level = if inverted { !pressed } else { pressed };
        for net in &self.def.nets {
            let driven = net.points.iter().any(|p| {
                matches!(p, Endpoint::Component { name: n, .. } if n == name)
            });
            if !driven {
                continue;
            }
            for point in &net.points {
                if let Endpoint::Pin { port, bit } = point {
                    return Some((port.clone(), *bit, irq, level));
                }
            }
        }
        Some((String::new(), 0, irq, level))
    }
}
