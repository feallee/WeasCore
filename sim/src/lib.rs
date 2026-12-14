//! WeasCore RISC-V simulator host (Rust + mlua).
//!
//! The instruction engine is a Lua kernel (`kernel/rv32imac.lua` or
//! `kernel/rv64imac.lua`); this crate is the host that injects architectural
//! state and drives `step()`.
pub mod chip;
pub mod encoding;
pub mod elf;
pub mod machine;

pub use encoding::Program;
pub use machine::Machine;
