// Copyright (C) weas.top team. All rights reserved.

//! Script-driven hardware definitions (the "assembly equations" in
//! `docs/REQUIREMENTS.md` §2.1/§2.2).
//!
//! Chip and board definitions are Lua scripts returning a declarative table.
//! Rust only validates them and builds generic behaviour models; adding a new
//! MCU or board means adding/editing a script, not touching the CPU kernel.

use std::path::{Path, PathBuf};

use mlua::{Lua, Table, Value};

/// One physical memory backing store; several regions may alias the same one.
#[derive(Clone, Debug)]
pub struct MemRegion {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub store: usize,
    pub writable: bool,
}

/// Declarative peripheral instance. `kind` selects a Rust behaviour model;
/// every address/IRQ/pin parameter comes from the script.
#[derive(Clone, Debug)]
pub struct PeriSpec {
    pub name: String,
    pub kind: String,
    pub base: u64,
    pub size: u64,
    pub stride: u64,
    pub ports: Vec<String>,
    pub irq: u32,
    pub irq_count: usize,
    pub console: bool,
    pub words: Vec<(u64, u32)>,
}

#[derive(Clone, Debug)]
pub struct ChipDef {
    pub name: String,
    pub reset_pc: u64,
    /// Lua core selected by this chip (e.g. `rv64imac` for Linux/HTIF).
    pub kernel: Option<String>,
    /// Flat-RAM size for chip-less profiles; region sizes still own chip RAM.
    pub mem_size: Option<usize>,
    /// Linux boot header: address and bytes-per-unit written after ELF load.
    pub boot_header_addr: Option<u64>,
    pub boot_header_unit: u64,
    pub stores: Vec<String>,
    pub regions: Vec<MemRegion>,
    pub peripherals: Vec<PeriSpec>,
    pub vendor_csrs: Vec<u16>,
    /// Path the definition was loaded from (for diagnostics).
    pub path: PathBuf,
}

#[derive(Clone, Debug)]
pub enum Endpoint {
    /// A chip GPIO pin, e.g. `PA0`.
    Pin { port: String, bit: u32 },
    /// A chip UART transmit line by instance index.
    UartTx(usize),
    /// A chip UART receive line by instance index.
    UartRx(usize),
    /// A board component pin, e.g. `LED1.A`.
    Component { name: String, pin: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentKind {
    Led,
    Button,
    UartTerminal,
    Generic,
}

#[derive(Clone, Debug)]
pub struct ComponentSpec {
    pub name: String,
    pub kind: ComponentKind,
    /// Buttons/LEDs with inverted wiring.
    pub active_low: bool,
    /// UART instance index for `uart_terminal`.
    pub uart: usize,
    /// IRQ raised when a button is pressed (0 = no IRQ).
    pub irq: u32,
}

#[derive(Clone, Debug)]
pub struct NetSpec {
    pub name: String,
    pub points: Vec<Endpoint>,
}

#[derive(Clone, Debug)]
pub struct ClockSpec {
    pub name: String,
    pub source: String,
    pub frequency_hz: u64,
}

#[derive(Clone, Debug)]
pub struct ResetSpec {
    pub name: String,
    pub target: String,
    pub active_low: bool,
}

#[derive(Clone, Debug)]
pub struct IrqRouteSpec {
    pub name: String,
    pub source: String,
    pub irq: u32,
    pub trigger: String,
}

#[derive(Clone, Debug)]
pub struct DmaRouteSpec {
    pub name: String,
    pub request: String,
    pub channel: u32,
    pub target: String,
}

#[derive(Clone, Debug)]
pub struct BoardDef {
    pub name: String,
    pub description: Option<String>,
    pub chip: Option<String>,
    /// Board-owned execution setup, so Linux-style targets need no CLI flags.
    pub kernel: Option<String>,
    pub elf: Option<String>,
    pub mem_size: Option<usize>,
    pub max_steps: Option<u64>,
    pub tohost: Option<u32>,
    pub reset_pc: Option<u64>,
    pub components: Vec<ComponentSpec>,
    pub nets: Vec<NetSpec>,
    pub clocks: Vec<ClockSpec>,
    pub resets: Vec<ResetSpec>,
    pub irqs: Vec<IrqRouteSpec>,
    pub dma: Vec<DmaRouteSpec>,
    /// Optional device script that owns components/nets/behavior/topology.
    pub device_path: Option<PathBuf>,
    pub path: PathBuf,
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Resolve `chips/<name>.lua`, an absolute path, or a path relative to cwd.
pub fn resolve(script: &str, subdir: &str) -> Result<PathBuf, String> {
    resolve_from(script, subdir, None)
}

/// Like `resolve`, but also searches `base` first so a board script can refer
/// to a chip script sitting next to it.
pub fn resolve_from(script: &str, subdir: &str, base: Option<&Path>) -> Result<PathBuf, String> {
    let direct = Path::new(script);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    let mut candidates = Vec::new();
    if let Some(base) = base {
        candidates.push(base.join(format!("{script}.lua")));
        candidates.push(base.join(script));
    }
    let ws = workspace();
    candidates.extend([
        ws.join(subdir).join(format!("{script}.lua")),
        ws.join(subdir).join(script),
        ws.join(script),
        PathBuf::from(format!("{subdir}/{script}.lua")),
        PathBuf::from(script),
    ]);
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{subdir} definition not found: {script}"))
}

fn get_i64(t: &Table, key: &str) -> Result<i64, String> {
    t.get::<Value>(key)
        .map_err(|e| e.to_string())?
        .as_i64()
        .ok_or_else(|| format!("expected integer field `{key}`"))
}

fn get_str(t: &Table, key: &str) -> Result<String, String> {
    let v: Value = t.get(key).map_err(|e| e.to_string())?;
    v.as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| format!("expected string field `{key}`"))
}

fn get_opt_i64(t: &Table, key: &str, default: i64) -> i64 {
    t.get::<Value>(key)
        .ok()
        .and_then(|v| v.as_i64())
        .unwrap_or(default)
}

fn get_opt_bool(t: &Table, key: &str, default: bool) -> bool {
    t.get::<Value>(key)
        .ok()
        .and_then(|v| v.as_boolean())
        .unwrap_or(default)
}

fn get_opt_str(t: &Table, key: &str) -> Option<String> {
    t.get::<Value>(key)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
}

fn array_of_tables(t: &Table, key: &str) -> Result<Vec<Table>, String> {
    let arr = t
        .get::<Table>(key)
        .map_err(|_| format!("missing table array `{key}`"))?;
    let mut out = Vec::new();
    for item in arr.sequence_values::<Table>() {
        out.push(item.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn opt_array_of_tables(t: &Table, key: &str) -> Result<Vec<Table>, String> {
    let Ok(arr) = t.get::<Table>(key) else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for item in arr.sequence_values::<Table>() {
        out.push(item.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn array_of_i64(t: &Table, key: &str) -> Vec<i64> {
    let Ok(arr) = t.get::<Table>(key) else { return Vec::new() };
    arr.sequence_values::<i64>().filter_map(Result::ok).collect()
}

fn array_of_str(t: &Table, key: &str) -> Vec<String> {
    let Ok(arr) = t.get::<Table>(key) else { return Vec::new() };
    arr.sequence_values::<String>()
        .filter_map(Result::ok)
        .collect()
}

/// Evaluate a definition script into a table in an existing Lua VM.
/// Used by the behaviour host so chip and board callbacks share one VM.
pub fn load_table(lua: &Lua, path: &Path) -> Result<Table, String> {
    let src = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    lua.load(&src)
        .set_name(path.to_string_lossy().as_ref())
        .eval::<Table>()
        .map_err(|e| format!("{}:{}", path.display(), e))
}

fn with_table<T>(path: &Path, f: impl FnOnce(&Table) -> Result<T, String>) -> Result<T, String> {
    let lua = Lua::new();
    let t = load_table(&lua, path)?;
    f(&t)
}

fn parse_pin(s: &str) -> Result<(String, u32), String> {
    // Accept both `A0` and the board-schematic style `PA0`.
    let s = s.trim();
    let (port, bits) = if s.len() >= 2 && s.as_bytes()[1].is_ascii_alphabetic() {
        (&s[1..2], &s[2..])
    } else {
        (&s[0..1], &s[1..])
    };
    if !port.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!("invalid GPIO pin `{s}`"));
    }
    let bit: u32 = bits.parse().map_err(|_| format!("invalid GPIO pin `{s}`"))?;
    if bit > 31 {
        return Err(format!("GPIO pin bit out of range: `{s}`"));
    }
    Ok((port.to_ascii_uppercase(), bit))
}

/// Resolve a firmware/kernel path declared by a board script.
pub fn resolve_asset(asset: &str, base: &Path) -> Result<PathBuf, String> {
    let direct = Path::new(asset);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    let candidates = [base.join(asset), workspace().join(asset)];
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("board asset not found: {asset}"))
}

/// Load and validate a chip definition script.
pub fn load_chip(script: &str) -> Result<ChipDef, String> {
    load_chip_from(script, None)
}

/// Load a chip definition, searching `base` (e.g. the board's directory) too.
pub fn load_chip_from(script: &str, base: Option<&Path>) -> Result<ChipDef, String> {
    let path = resolve_from(script, "chips", base)?;
    with_table(&path, |t| {
    let name = get_str(&t, "name")?;
    let reset_pc = get_i64(&t, "reset_pc")? as u64;
    let kernel = get_opt_str(&t, "kernel");
    let mem_size = get_opt_i64(&t, "mem_size", 0);
    let mem_size = if mem_size == 0 {
        None
    } else if mem_size < 0 {
        return Err(format!("{}: `mem_size` must be positive", path.display()));
    } else {
        Some(mem_size as usize)
    };
    let boot_header_addr = get_opt_i64(&t, "boot_header_addr", -1);
    let boot_header_addr = if boot_header_addr < 0 {
        None
    } else {
        Some(boot_header_addr as u64)
    };
    let boot_header_unit = get_opt_i64(&t, "boot_header_unit", 1);
    if boot_header_unit <= 0 {
        return Err(format!("{}: `boot_header_unit` must be positive", path.display()));
    }

    let store_names = array_of_str(&t, "memory");
    if store_names.is_empty() {
        return Err(format!("{}: `memory` must list at least one backing store", path.display()));
    }

    let mut regions = Vec::new();
    for (i, r) in array_of_tables(&t, "regions")?.into_iter().enumerate() {
        let store_name = get_str(&r, "store")?;
        let store = store_names
            .iter()
            .position(|s| *s == store_name)
            .ok_or_else(|| format!("region {i}: unknown store `{store_name}`"))?;
        regions.push(MemRegion {
            name: get_str(&r, "name")?,
            base: get_i64(&r, "base")? as u64,
            size: get_i64(&r, "size")? as u64,
            store,
            writable: get_opt_bool(&r, "writable", true),
        });
    }
    if regions.is_empty() {
        return Err(format!("{}: `regions` must not be empty", path.display()));
    }
    for r in &regions {
        if r.size == 0 || r.base.checked_add(r.size).is_none() {
            return Err(format!("region `{}`: invalid size", r.name));
        }
    }
    if !regions
        .iter()
        .any(|x| reset_pc >= x.base && reset_pc < x.base + x.size)
    {
        return Err(format!(
            "{}: reset_pc 0x{reset_pc:08X} is outside all memory regions",
            path.display()
        ));
    }

    let mut peripherals = Vec::new();
    for (i, p) in array_of_tables(&t, "peripherals")?.into_iter().enumerate() {
        let kind = get_str(&p, "kind")?;
        if !matches!(
            kind.as_str(),
            "gpio" | "uart" | "pfic" | "systick" | "scnt" | "rcc" | "rom" | "null"
            | "htif" | "unimplemented" | "exti" | "timer" | "dma"
        ) {
            return Err(format!("peripheral {i}: unknown kind `{kind}`"));
        }
        let base = get_i64(&p, "base")? as u64;
        let size = get_opt_i64(&p, "size", 0x1000) as u64;
        if size == 0 || base.checked_add(size).is_none() {
            return Err(format!("peripheral {}: invalid base/size", get_opt_str(&p, "name").unwrap_or(i.to_string())));
        }
        let mut words = Vec::new();
        if let Ok(w) = p.get::<Table>("words") {
            for pair in w.pairs::<i64, i64>() {
                let (off, val) = pair.map_err(|e| e.to_string())?;
                if off < 0 || off as u64 >= size {
                    return Err(format!("peripheral {i}: ROM word offset out of range"));
                }
                words.push((off as u64, val as u32));
            }
        }
        peripherals.push(PeriSpec {
            name: get_opt_str(&p, "name").unwrap_or_else(|| kind.clone()),
            kind,
            base,
            size,
            stride: get_opt_i64(&p, "stride", 0x400) as u64,
            ports: array_of_str(&p, "ports"),
            irq: get_opt_i64(&p, "irq", 0) as u32,
            irq_count: get_opt_i64(&p, "irq_count", 128) as usize,
            console: get_opt_bool(&p, "console", false),
            words,
        });
    }
    let vendor_csrs = array_of_i64(&t, "vendor_csrs")
        .into_iter()
        .map(|v| {
            if !(0..=0xFFF).contains(&v) {
                Err(format!("vendor CSR out of range: 0x{v:X}"))
            } else {
                Ok(v as u16)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ChipDef {
        name,
        reset_pc,
        kernel,
        mem_size,
        boot_header_addr,
        boot_header_unit: boot_header_unit as u64,
        stores: store_names,
        regions,
        peripherals,
        vendor_csrs,
        path: path.clone(),
    })
})
}

fn parse_endpoint(v: &Value) -> Result<Endpoint, String> {
    let t = v.as_table().ok_or_else(|| "net point must be a table".to_string())?;
    if let Some(pin) = get_opt_str(t, "pin") {
        let (port, bit) = parse_pin(&pin)?;
        return Ok(Endpoint::Pin { port, bit });
    }
    if let Some(tx) = t.get::<Value>("uart_tx").ok().and_then(|v| v.as_i64()) {
        if tx < 0 { return Err("uart_tx index must not be negative".to_string()); }
        return Ok(Endpoint::UartTx(tx as usize));
    }
    if let Some(rx) = t.get::<Value>("uart_rx").ok().and_then(|v| v.as_i64()) {
        if rx < 0 { return Err("uart_rx index must not be negative".to_string()); }
        return Ok(Endpoint::UartRx(rx as usize));
    }
    if let Some(name) = get_opt_str(t, "component") {
        return Ok(Endpoint::Component {
            name,
            pin: get_opt_str(t, "pin_at").unwrap_or_default(),
        });
    }
    Err("net point needs `pin`, `uart_tx`, `uart_rx`, or `component`".to_string())
}

/// Parse an already-evaluated board table. A device script may have been
/// merged into it by `load_board`, so this function stays unaware of paths.
fn parse_board_table(
    t: &Table,
    path: &Path,
    device_path: Option<PathBuf>,
) -> Result<BoardDef, String> {
    let name = get_str(&t, "name")?;
    let description = get_opt_str(&t, "description");
    let chip = get_opt_str(&t, "chip");
    let kernel = get_opt_str(&t, "kernel");
    let mut elf = get_opt_str(&t, "elf");
    let mut reset_pc = None;
    if let Ok(boot) = t.get::<Table>("boot") {
        if let Some(path) = get_opt_str(&boot, "elf") { elf = Some(path); }
        let pc = get_opt_i64(&boot, "reset_pc", -1);
        if pc >= 0 { reset_pc = Some(pc as u64); }
    }
    let mem_size = get_opt_i64(&t, "mem_size", 0);
    let mem_size = if mem_size == 0 {
        None
    } else if mem_size < 0 {
        return Err(format!("{}: `mem_size` must be positive", path.display()));
    } else {
        Some(mem_size as usize)
    };
    let max_steps = get_opt_i64(&t, "max_steps", 0);
    let max_steps = if max_steps == 0 {
        None
    } else if max_steps < 0 {
        return Err(format!("{}: `max_steps` must be positive", path.display()));
    } else {
        Some(max_steps as u64)
    };
    let tohost = get_opt_i64(&t, "tohost", 0);
    let tohost = if tohost == 0 {
        None
    } else if !(0..=u32::MAX as i64).contains(&tohost) {
        return Err(format!("{}: `tohost` out of range", path.display()));
    } else {
        Some(tohost as u32)
    };

    let mut components = Vec::new();
    for (i, c) in array_of_tables(&t, "components")?.into_iter().enumerate() {
        let kind = match get_str(&c, "kind")?.as_str() {
            "led" => ComponentKind::Led,
            "button" => ComponentKind::Button,
            "uart_terminal" => ComponentKind::UartTerminal,
            "generic" => ComponentKind::Generic,
            other => return Err(format!("component {i}: unknown kind `{other}`")),
        };
        components.push(ComponentSpec {
            name: get_str(&c, "name")?,
            kind,
            active_low: get_opt_bool(&c, "active_low", false),
            uart: get_opt_i64(&c, "uart", 0) as usize,
            irq: get_opt_i64(&c, "irq", 0) as u32,
        });
    }
    for (i, c) in components.iter().enumerate() {
        if components[..i].iter().any(|x| x.name == c.name) {
            return Err(format!("duplicate component name `{}`", c.name));
        }
    }

    let mut nets = Vec::new();
    for (i, n) in array_of_tables(&t, "nets")?.into_iter().enumerate() {
        let pts = n
            .get::<Table>("points")
            .map_err(|_| format!("net {i}: missing `points`"))?;
        let mut points = Vec::new();
        for p in pts.sequence_values::<Value>() {
            points.push(parse_endpoint(&p.map_err(|e| e.to_string())?)?);
        }
        if points.len() < 2 {
            return Err(format!("net {i}: needs at least two points"));
        }
        for e in &points {
            if let Endpoint::Component { name, .. } = e {
                if !components.iter().any(|c| c.name == *name) {
                    return Err(format!("net {i}: unknown component `{name}`"));
                }
            }
        }
        nets.push(NetSpec {
            name: get_opt_str(&n, "name").unwrap_or_else(|| format!("net{i}")),
            points,
        });
    }

    let mut clocks = Vec::new();
    for (i, c) in opt_array_of_tables(&t, "clocks")?.into_iter().enumerate() {
        let hz = get_opt_i64(&c, "frequency_hz", 0);
        if hz <= 0 {
            return Err(format!("clock {i}: `frequency_hz` must be positive"));
        }
        clocks.push(ClockSpec {
            name: get_str(&c, "name")?,
            source: get_opt_str(&c, "source").unwrap_or_else(|| "unspecified".to_string()),
            frequency_hz: hz as u64,
        });
    }

    let mut resets = Vec::new();
    for (_, r) in opt_array_of_tables(&t, "resets")?.into_iter().enumerate() {
        resets.push(ResetSpec {
            name: get_str(&r, "name")?,
            target: get_str(&r, "target")?,
            active_low: get_opt_bool(&r, "active_low", true),
        });
    }

    let mut irqs = Vec::new();
    for (i, r) in opt_array_of_tables(&t, "irqs")?.into_iter().enumerate() {
        let irq = get_opt_i64(&r, "irq", -1);
        if !(0..=u32::MAX as i64).contains(&irq) {
            return Err(format!("irq route {i}: `irq` out of range"));
        }
        irqs.push(IrqRouteSpec {
            name: get_str(&r, "name")?,
            source: get_str(&r, "source")?,
            irq: irq as u32,
            trigger: get_opt_str(&r, "trigger").unwrap_or_else(|| "level".to_string()),
        });
    }

    let mut dma = Vec::new();
    for (i, d) in opt_array_of_tables(&t, "dma")?.into_iter().enumerate() {
        let channel = get_opt_i64(&d, "channel", -1);
        if !(0..=u32::MAX as i64).contains(&channel) {
            return Err(format!("dma route {i}: `channel` out of range"));
        }
        dma.push(DmaRouteSpec {
            name: get_str(&d, "name")?,
            request: get_str(&d, "request")?,
            channel: channel as u32,
            target: get_str(&d, "target")?,
        });
    }

    Ok(BoardDef {
        name,
        description,
        chip,
        kernel,
        elf,
        mem_size,
        max_steps,
        tohost,
        reset_pc,
        components,
        nets,
        clocks,
        resets,
        irqs,
        dma,
        device_path,
        path: path.to_path_buf(),
    })
}

/// Load and validate a board script. If it declares `device = "..."`, the
/// device script is merged into the board table under `devices/`, so the
/// board stays a thin manifest (chip + boot) and the device owns components,
/// nets and topology.
pub fn load_board(script: &str) -> Result<BoardDef, String> {
    let path = resolve(script, "boards")?;
    let lua = Lua::new();
    let board = load_table(&lua, &path)?;
    // Do not pass the board directory as `base`: a board and its device often
    // share a name, and the board-local file would shadow devices/<name>.lua.
    let device_path = get_opt_str(&board, "device")
        .map(|spec| resolve_from(&spec, "devices", None))
        .transpose()?;
    if let Some(device_path) = &device_path {
        let device = load_table(&lua, device_path)?;
        for pair in device.clone().pairs::<Value, Value>() {
            let (key, value) = pair.map_err(|e| e.to_string())?;
            if let Value::String(k) = &key {
                if matches!(
                    k.to_str().ok().as_deref(),
                    Some("name" | "chip" | "kernel" | "elf" | "mem_size" | "max_steps" | "tohost" | "boot")
                ) {
                    continue;
                }
            }
            board.set(key, value).map_err(|e| e.to_string())?;
        }
    }
    parse_board_table(&board, &path, device_path)
}

/// Cross-check a loaded board against the chip it attaches to. This catches
/// stale pin names, out-of-range UART instances and bogus IRQ routes before
/// firmware starts instead of silently dropping a net at runtime.
pub fn validate_board(board: &BoardDef, chip: &ChipDef) -> Result<(), String> {
    // HTIF is CSR-based but exposes console instance 0 to the board exactly
    // like a UART, so count both kinds when validating netlist endpoints.
    let console_count = chip
        .peripherals
        .iter()
        .filter(|p| p.kind == "uart" || (p.kind == "htif" && p.console))
        .count();
    let irq_count = chip
        .peripherals
        .iter()
        .find(|p| p.kind == "pfic")
        .map(|p| p.irq_count)
        .unwrap_or(0);
    for net in &board.nets {
        for point in &net.points {
            match point {
                Endpoint::Pin { port, bit } => {
                    let known = chip.peripherals.iter().any(|p| {
                        p.kind == "gpio" && *bit < 32 && p.ports.iter().any(|x| x == port)
                    });
                    if !known {
                        return Err(format!(
                            "net `{}`: chip {} has no GPIO pin {}",
                            net.name, chip.name, port
                        ));
                    }
                }
                Endpoint::UartTx(i) | Endpoint::UartRx(i) if *i >= console_count => {
                    return Err(format!(
                        "net `{}`: console/UART instance {} out of range (chip has {})",
                        net.name, i, console_count
                    ));
                }
                Endpoint::Component { name, .. } => {
                    if !board.components.iter().any(|c| c.name == *name) {
                        return Err(format!("net `{}`: unknown component `{name}`", net.name));
                    }
                }
                _ => {}
            }
        }
    }
    for route in &board.irqs {
        if irq_count > 0 && route.irq as usize >= irq_count {
            return Err(format!(
                "irq route `{}`: IRQ {} out of range (PFIC has {})",
                route.name, route.irq, irq_count
            ));
        }
    }
    Ok(())
}
