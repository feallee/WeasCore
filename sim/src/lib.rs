// Copyright (C) weas.top team. All rights reserved.

//! WeasCore RISC-V simulator host, implemented entirely in Rust.
//!
//! The instruction engine (`isa`) implements RV32IMAC and RV64IMAC/FD directly;
//! there is no Lua dependency and no kernel script to load.
pub mod board;
pub mod chip;
pub mod debug;
pub mod defs;
pub mod elf;
pub mod encoding;
pub mod gdb;
pub mod isa;
pub mod script;
pub mod machine;

pub use encoding::Program;
pub use machine::Machine;
