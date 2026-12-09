//! WeasCore RISC-V simulator host (Rust + mlua).
//!
//! The instruction engine is `kernel/rv32imac.lua`; this crate is the host that
//! injects architectural state and drives `step()`.
pub mod encoding;
pub mod elf;
pub mod machine;

pub use encoding::Program;
pub use machine::Machine;
