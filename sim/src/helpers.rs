// Copyright (C) weas.top team. All rights reserved.

//! Shared instruction-behaviour helpers, provided by `kernel/common.lua`.
//!
//! The kernel scripts own the instruction table, the `exec` behaviour functions
//! and the fetch/decode/step engine, but they no longer define the arithmetic /
//! bit-twiddling helpers those behaviours call.  Those helpers live in one
//! shared Lua module, `kernel/common.lua`, committed alongside the kernels so
//! it is visible and editable.
//!
//! The module is embedded at compile time with `include_str!` and registered as
//! `package.loaded.common`, so an ISA script obtains it with
//! `require("common")`.  Its `isa(t)` entry point replaces the old bare
//! `profile{...}` call: it asks the host to apply xlen/ABI, then installs the
//! `env` helper object built for that ISA.  Registering via `package.loaded`
//! (rather than reading from disk) keeps the CLI self-contained and independent
//! of the working directory.
//!
//! The helpers are written in Lua (not Rust closures) to keep the exact number
//! / cdata semantics the kernels rely on and to avoid a Lua<->Rust boundary
//! crossing on every helper call in the hot loop.

use mlua::{Lua, Result as LuaResult, Table};

/// Shared ISA/common module; registered so `require("common")` resolves to it.
const COMMON: &str = include_str!("../../kernel/common.lua");

/// Evaluate `common.lua` once and register it as `package.loaded.common` so
/// ISA scripts can `require("common").isa{...}` without any filesystem access.
pub fn register(lua: &Lua) -> LuaResult<()> {
    let module: Table = lua.load(COMMON).eval()?;
    let package: Table = lua.globals().get("package")?;
    let loaded: Table = package.get("loaded")?;
    loaded.set("common", module)?;
    Ok(())
}
