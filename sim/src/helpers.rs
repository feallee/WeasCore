// Copyright (C) weas.top team. All rights reserved.

//! Shared instruction-behaviour helpers, provided by `cores/core.lua`.
//!
//! The kernel scripts own the instruction table, the `exec` behaviour functions
//! and the fetch/decode/step engine, but they no longer define the arithmetic /
//! bit-twiddling helpers those behaviours call.  Those helpers live in one
//! shared Lua module, `cores/core.lua`, committed alongside the kernels so
//! it is visible and editable.
//!
//! The module is embedded at compile time with `include_str!` and registered as
//! `package.loaded.core`, so an ISA script obtains it with
//! `require("core")`.  Its `isa(t)` entry point replaces the old bare
//! `profile{...}` call: it asks the host to apply xlen/ABI, then installs the
//! `core` helper object built for that ISA.  Registering via `package.loaded`
//! (rather than reading from disk) keeps the CLI self-contained and independent
//! of the working directory.
//!
//! The helpers are written in Lua (not Rust closures) to keep the exact number
//! / cdata semantics the kernels rely on and to avoid a Lua<->Rust boundary
//! crossing on every helper call in the hot loop.

use mlua::{Lua, Result as LuaResult, Table};

/// Shared ISA core module; registered so `require("core")` resolves to it.
const CORE: &str = include_str!("../../cores/core.lua");

/// Evaluate `core.lua` once and register it as `package.loaded.core` so
/// ISA scripts can `require("core").isa{...}` without any filesystem access.
pub fn register(lua: &Lua) -> LuaResult<()> {
    let module: Table = lua.load(CORE).eval()?;
    let package: Table = lua.globals().get("package")?;
    let loaded: Table = package.get("loaded")?;
    loaded.set("core", module)?;
    Ok(())
}
