// Copyright (C) weas.top team. All rights reserved.

//! Command-line simulator host.
//!
//! Examples
//!   weas-sim --board ch32v307_evt               # board owns chip/firmware/console
//!   weas-sim --board vmlinux                    # core/ELF/memory come from the board
//!   weas-sim --board <board_name> [--elf PATH]
//!   weas-sim --elf test.elf --max-steps 200000
//!   weas-sim --kernel rv64imac --elf vmlinux --mem-size 0x400000
//!   weas-sim --bin prog.bin --bin-addr 0 --max-steps 10000 --dump
//!   weas-sim --elf test.elf --tohost 0x80001000
//!
//! Everything is compiled into Rust: the ISA engines, chip/board definitions and
//! peripheral behaviour. No script file is read at runtime. `--board` and
//! `--kernel` take plain names (e.g. `vmlinux`, `rv64imac`).
//!
//! `--tohost` 指向一个 32 位字：写 1 表示 PASS，写其他非 0 值表示 FAIL。
//! 退出码 0/1 供脚本判定。ELF class 自动选择 RV32/RV64 内核（可用 `--kernel` 覆盖）。
//!
//! 调试开关（环境变量，默认全关）：
//!   WEAS_TRACE_PC=0x80009F70,...     命中这些 PC 时打印寄存器快照
//!   WEAS_TRACE_WRITE=0x2A6000,0x2A60A0  打印落在该物理地址区间的写（含 pc/ra）
//!   WEAS_TRACE_RANGE=100,200          逐条打印该 instret 区间的指令与寄存器
//!   WEAS_TRACE_TRAP=user|own|all      打印被触发的陷阱
//!   WEAS_TRACE_HTIF=1                 打印 HTIF 包（设备/命令/载荷）与 FROMHOST 读取
//!   WEAS_TRACE_PTE=1                  打印内核态页表权限失败（含重新遍历结果）
//!
//! `--bench N` 只测宿主回调开销，不模拟程序。`--max-steps` 未指定且 stdin
//! 是终端时没有步数上限（Ctrl-C 退出）；脚本/管道运行仍默认 100 万步。

use std::io::IsTerminal;
use std::process::ExitCode;

use weas_sim::elf::{elf_class, Elf32, Elf64};
use weas_sim::machine::Machine;

fn parse_u32(s: &str) -> u32 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

fn parse_u64(s: &str) -> u64 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        s.parse::<u64>().unwrap_or(0)
    }
}

/// Any of the debug switches requires the slow single-step path so that the
/// host can inspect every instruction.
fn tracing() -> bool {
    // WEAS_TRACE_HTIF is not listed: it only logs CSR traffic, which happens
    // inside host callbacks and therefore works on the batched path too.
    [
        "WEAS_TRACE_PC",
        "WEAS_TRACE_WRITE",
        "WEAS_TRACE_RANGE",
        "WEAS_TRACE_TRAP",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok())
}

/// Resolve a board-declared path relative to the board script first.
fn resolve_board_path(asset: &str, base: &std::path::Path) -> Result<String, String> {
    weas_sim::defs::resolve_asset(asset, base)
        .map(|p| p.to_string_lossy().into_owned())
}

/// Normalise an ISA profile to a plain name such as `rv32imac` / `rv64imac`.
/// The engines are compiled into Rust, so no script file is looked up; the
/// name is only inspected for the `rv64` substring to select the ABI.
/// Legacy `.lua` suffixes and `cores/` prefixes are stripped for compatibility.
fn resolve_kernel_spec(spec: &str) -> String {
    let name = spec.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(spec);
    let name = name.strip_suffix(".lua").unwrap_or(name);
    name.to_string()
}

struct Args {
    chip: Option<String>,
    board: Option<String>,
    kernel: Option<String>,
    elf: Option<String>,
    bin: Option<String>,
    bin_addr: u32,
    tohost: Option<u32>,
    /// `None` means "not given": an interactive console run then gets no step
    /// budget at all, while batch runs keep the old 1M default.
    max_steps: Option<u64>,
    mem_size: Option<usize>,
    dump: bool,
    dump_mem: Option<(u32, u32)>,
    bench: Option<usize>,
    /// GDB RSP server port (127.0.0.1).
    gdb_port: Option<u16>,
    /// OpenOCD remote_bitbang bridge port (127.0.0.1).
    rbb_port: Option<u16>,
    /// Wire-level protocol codec for `--rbb-port`: jtag (default) or swd.
    debug_wire: String,
}

fn parse_args() -> Args {
    let mut a = Args {
        chip: None,
        board: None,
        kernel: None,
        elf: None,
        bin: None,
        bin_addr: 0,
        tohost: None,
        max_steps: None,
        mem_size: None,
        dump: false,
        dump_mem: None,
        bench: None,
        gdb_port: None,
        rbb_port: None,
        debug_wire: "jtag".to_string(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--chip" => a.chip = it.next(),
            "--board" => a.board = it.next(),
            "--kernel" => a.kernel = it.next(),
            "--elf" => a.elf = it.next(),
            "--bin" => a.bin = it.next(),
            "--bin-addr" => a.bin_addr = parse_u32(&it.next().unwrap_or_default()),
            "--tohost" => a.tohost = Some(parse_u32(&it.next().unwrap_or_default())),
            "--mem-size" => a.mem_size = Some(parse_u64(&it.next().unwrap_or_default()) as usize),
            "--max-steps" => {
                a.max_steps = Some(it.next().and_then(|s| s.parse().ok()).unwrap_or(1_000_000))
            }
            "--dump" => a.dump = true,
            "--bench" => {
                a.bench = Some(it.next().and_then(|s| s.parse().ok()).unwrap_or(1_000_000))
            }
            "--dump-mem" => {
                let addr = parse_u32(&it.next().unwrap_or_default());
                let len = parse_u32(&it.next().unwrap_or_default());
                a.dump_mem = Some((addr, len));
            }
            "--gdb" => {
                a.gdb_port = it.next().and_then(|s| s.parse().ok());
                if a.gdb_port.is_none() {
                    eprintln!("--gdb needs a TCP port (e.g. --gdb 3333)");
                    std::process::exit(2);
                }
            }
            "--rbb-port" => {
                a.rbb_port = it.next().and_then(|s| s.parse().ok());
                if a.rbb_port.is_none() {
                    eprintln!("--rbb-port needs a TCP port (e.g. --rbb-port 9824)");
                    std::process::exit(2);
                }
            }
            "--debug-wire" => {
                a.debug_wire = it.next().unwrap_or_default();
            }
            "-h" | "--help" => {
                println!(
                    "weas-sim --board <board_name> [--kernel NAME]\n         [--elf PATH | --bin PATH [--bin-addr ADDR]] [--mem-size BYTES] [--tohost ADDR]\n         [--max-steps N] [--dump] [--dump-mem ADDR LEN]\n         [--gdb PORT] [--rbb-port PORT] [--debug-wire jtag|swd]\n\n--board is the single entry point: board -> chip -> (ISA + memory +\nperipherals) -> components + nets. Everything is compiled into Rust; no\nscript file is read at runtime. `--board` takes a plain name such as\n`vmlinux` or `ch32v307_evt`; `--kernel` takes `rv32imac` or `rv64imac`.\nCLI flags override board-declared values.\n\nDebug servers (both listen on 127.0.0.1, start halted at the reset PC):\n  --gdb PORT           GDB RSP server (gdb: target remote 127.0.0.1:PORT)\n  --rbb-port PORT      remote_bitbang bridge for OpenOCD (JTAG DTM 0.13 by\n                       default; the wire codec is pluggable via --debug-wire)\n  --debug-wire NAME    wire codec for --rbb-port: jtag (default) or swd"
                );
                std::process::exit(0);
            }
            other => {
                if let Some(v) = other.strip_prefix("--gdb=") {
                    a.gdb_port = v.parse().ok();
                    if a.gdb_port.is_none() {
                        eprintln!("--gdb needs a TCP port");
                        std::process::exit(2);
                    }
                } else if let Some(v) = other.strip_prefix("--rbb-port=") {
                    a.rbb_port = v.parse().ok();
                    if a.rbb_port.is_none() {
                        eprintln!("--rbb-port needs a TCP port");
                        std::process::exit(2);
                    }
                } else if let Some(v) = other.strip_prefix("--debug-wire=") {
                    a.debug_wire = v.to_string();
                } else {
                    eprintln!("unknown arg: {other}");
                    std::process::exit(2);
                }
            }
        }
    }
    a
}

fn write_nonblocking(stream: &mut std::net::TcpStream, data: &[u8]) {
    use std::io::Write;
    let mut off = 0usize;
    let mut spins = 0;
    while off < data.len() {
        match stream.write(&data[off..]) {
            Ok(n) => {
                off += n;
                spins = 0;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                spins += 1;
                if spins > 2000 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_micros(50));
            }
            Err(_) => break,
        }
    }
}

/// Interactive debug session: expose the GDB RSP server and/or the
/// remote_bitbang bridge (OpenOCD) and multiplex them with target execution.
fn run_debug_session(
    machine: &mut Machine,
    gdb_port: Option<u16>,
    rbb_port: Option<u16>,
    wire: &str,
) -> ExitCode {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    use weas_sim::debug::{codec_by_name, DebugModule, WIRE_CODEC_NAMES};
    use weas_sim::gdb::{GdbControl, GdbServer};

    let idcode = DebugModule::new().idcode();
    let mut codec = match codec_by_name(wire, idcode) {
        Some(c) => c,
        None => {
            eprintln!(
                "unknown --debug-wire '{wire}' (supported: {})",
                WIRE_CODEC_NAMES.join(", ")
            );
            return ExitCode::from(2);
        }
    };
    let mut dm = DebugModule::new();

    let bind = |port: u16, what: &str| -> Result<TcpListener, ExitCode> {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => {
                let _ = l.set_nonblocking(true);
                println!("debug: {what} listening on 127.0.0.1:{port}");
                Ok(l)
            }
            Err(e) => {
                eprintln!("debug: cannot bind {what} port {port}: {e}");
                Err(ExitCode::from(2))
            }
        }
    };
    let gdb_listener = match gdb_port {
        Some(p) => match bind(p, "GDB RSP") {
            Ok(l) => Some(l),
            Err(c) => return c,
        },
        None => None,
    };
    let rbb_listener = match rbb_port {
        Some(p) => match bind(p, &format!("remote_bitbang [{}]", codec.name())) {
            Ok(l) => Some(l),
            Err(c) => return c,
        },
        None => None,
    };

    let mut gdb: Option<GdbServer> = None;
    let mut rbb: Option<TcpStream> = None;
    let mut rbb_buf = [0u8; 1024];
    let mut ever_connected = false;
    let mut skip_bp_pc: Option<u64> = None;

    // A debug session starts halted at the reset PC so a debugger can inspect
    // state before the first `continue`/`resume`.
    machine.debug_halt(3);

    loop {
        let mut activity = false;

        if let Some(l) = &gdb_listener {
            if gdb.is_none() {
                if let Ok((s, _)) = l.accept() {
                    println!("debug: GDB client connected");
                    gdb = Some(GdbServer::new(s, machine.xlen()));
                    ever_connected = true;
                    activity = true;
                }
            }
        }
        if let Some(l) = &rbb_listener {
            if rbb.is_none() {
                if let Ok((s, _)) = l.accept() {
                    println!("debug: remote_bitbang client connected");
                    let _ = s.set_nonblocking(true);
                    let _ = s.set_nodelay(true);
                    rbb = Some(s);
                    codec.reset();
                    ever_connected = true;
                    activity = true;
                }
            }
        }

        // Service remote_bitbang bytes: decode on the wire codec, which drives
        // the shared DebugModule over DMI.
        if let Some(s) = rbb.as_mut() {
            match s.read(&mut rbb_buf) {
                Ok(0) => {
                    println!("debug: remote_bitbang client disconnected");
                    rbb = None;
                    activity = true;
                }
                Ok(n) => {
                    activity = true;
                    let bytes = rbb_buf[..n].to_vec();
                    let mut close = false;
                    for b in bytes {
                        if b == b'Q' {
                            close = true;
                            break;
                        }
                        let resp = codec.feed(b, &mut dm, machine);
                        if !resp.is_empty() {
                            write_nonblocking(s, &resp);
                        }
                    }
                    if close {
                        rbb = None;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    rbb = None;
                    activity = true;
                }
            }
        }

        // Service the GDB RSP connection.
        if let Some(g) = gdb.as_mut() {
            g.poll_read();
            if g.closed {
                gdb = None;
                activity = true;
            }
        }
        if let Some(g) = gdb.as_mut() {
            let was_running = g.running;
            if g.has_pending() {
                activity = true;
            }
            let ctrl = g.process(machine);
            if ctrl == GdbControl::Running && !was_running {
                // First instruction after `continue` must not re-stop on a
                // breakpoint sitting at the resume PC (GDB handles stepped
                // resumption itself; a first-instruction skip is harmless).
                skip_bp_pc = Some(machine.pc64());
            }
            if g.closed {
                gdb = None;
                activity = true;
            }
            if ctrl == GdbControl::Exit {
                return ExitCode::SUCCESS;
            }
        }

        if machine.debug_halted() {
            // External halt while GDB was waiting on `continue`: report it.
            if let Some(g) = gdb.as_mut() {
                if g.running {
                    let pc = machine.debug_pc();
                    let bp = g.breakpoints.contains(&pc);
                    g.send_stop_reply(if bp { 5 } else { 2 }, bp);
                }
            }
        } else {
            // Target is running: advance in small chunks so debug requests
            // (remote_bitbang haltreq / GDB Ctrl-C / breakpoints) stay
            // responsive.
            let mut ran = 0usize;
            while ran < 512 {
                if machine.debug_halted() {
                    break;
                }
                if let Some(g) = gdb.as_ref() {
                    if g.running {
                        let pc = machine.pc64();
                        if skip_bp_pc == Some(pc) {
                            skip_bp_pc = None;
                        } else if g.breakpoints.contains(&pc) {
                            machine.debug_halt(1);
                            break;
                        }
                    }
                }
                if let Err(e) = machine.step() {
                    eprintln!("execution error in debug session: {e}");
                    return ExitCode::from(1);
                }
                ran += 1;
                if machine.halted() {
                    break;
                }
            }
            if ran > 0 {
                activity = true;
            }
            if machine.debug_halted() {
                if let Some(g) = gdb.as_mut() {
                    if g.running {
                        let pc = machine.debug_pc();
                        let bp = g.breakpoints.contains(&pc);
                        g.send_stop_reply(if bp { 5 } else { 2 }, bp);
                    }
                }
            } else if machine.halted() {
                if let Some(g) = gdb.as_mut() {
                    if g.running {
                        g.send_stop(5);
                    }
                }
            }
        }

        if ever_connected && gdb.is_none() && rbb.is_none() {
            return ExitCode::SUCCESS;
        }
        if !activity {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

fn main() -> ExitCode {
    let args = parse_args();

    let board_def = match &args.board {
        Some(s) => match weas_sim::defs::load_board(s) {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("board definition error: {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let board_base = board_def
        .as_ref()
        .map(|d| d.path.parent().unwrap_or_else(|| std::path::Path::new(".")))
        .unwrap_or_else(|| std::path::Path::new("."));

    // Single entry point: the board names its chip; the chip names the core
    // and owns the memory map. Read that definition before constructing the
    // VM so Linux targets need no `--kernel`/`--mem-size` flags.
    let chip_name = args
        .chip
        .as_deref()
        .or_else(|| board_def.as_ref().and_then(|d| d.chip.as_deref()));
    let chip_def = match chip_name {
        Some(name) => match weas_sim::defs::load_chip_from(name, Some(board_base)) {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("chip definition error: {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let elf_path = if let Some(path) = args.elf.clone() {
        Some(path)
    } else if let Some(asset) = board_def.as_ref().and_then(|d| d.elf.as_deref()) {
        match resolve_board_path(asset, board_base) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let elf_bytes = if let Some(path) = &elf_path {
        match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("cannot read {path}: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        Vec::new()
    };

    let elf_class = if elf_bytes.is_empty() {
        0
    } else {
        match elf_class(&elf_bytes) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("ELF error: {e}");
                return ExitCode::from(2);
            }
        }
    };

    let elf32 = if elf_class == 32 {
        match Elf32::parse(&elf_bytes) {
            Ok(e) => Some(e),
            Err(e) => {
                eprintln!("ELF32 error: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };
    let elf64 = if elf_class == 64 {
        match Elf64::parse(&elf_bytes) {
            Ok(e) => Some(e),
            Err(e) => {
                eprintln!("ELF64 error: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let kernel_spec = args
        .kernel
        .clone()
        .or_else(|| chip_def.as_ref().and_then(|d| d.kernel.clone()))
        .or_else(|| board_def.as_ref().and_then(|d| d.kernel.clone()));
    let kernel = if let Some(spec) = kernel_spec {
        resolve_kernel_spec(&spec)
    } else if elf_class == 64 && args.chip.is_none() {
        "rv64imac".to_string()
    } else {
        "rv32imac".to_string()
    };

    let needed = elf64.as_ref().map(|e| e.max_addr()).unwrap_or(0);
    // riscv-angel's CPU defaults to 10 MiB; vmlinux expects at least that.
    let min_mem = if elf_class == 64 { 10usize << 20 } else { 1usize << 20 };
    let default_mem = min_mem.max(needed as usize);
    let mem_size = args
        .mem_size
        .or_else(|| chip_def.as_ref().and_then(|d| d.mem_size))
        .or_else(|| board_def.as_ref().and_then(|d| d.mem_size))
        .unwrap_or(default_mem);

    let mut machine = match Machine::with_mem_size(&kernel, mem_size) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("failed to load kernel '{kernel}': {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(chip) = &args.chip {
        if let Err(e) = machine.set_chip(chip) {
            eprintln!("chip definition error: {e}");
            return ExitCode::from(2);
        }
        println!("chip: {} ({})", machine.chip_name(), chip);
    }
    if let Some(board) = &args.board {
        if let Err(e) = machine.set_board(board) {
            eprintln!("board definition error: {e}");
            return ExitCode::from(2);
        }
        if args.chip.is_none() && !machine.chip_name().is_empty() {
            println!("chip: {} (from board)", machine.chip_name());
        }
        println!("board: {} ({})", machine.board_name().unwrap_or("?"), board);
    }
    println!(
        "kernel: {} (xlen={}, {} instructions registered, mem={} bytes)",
        kernel,
        machine.xlen(),
        machine.insn_count,
        mem_size
    );

    let mut tohost = args
        .tohost
        .or_else(|| board_def.as_ref().and_then(|d| d.tohost));
    if let Some(e) = &elf32 {
        e.load(&mut machine);
        println!(
            "ELF32: entry=0x{:08X}, segments={}",
            e.entry,
            e.segments.len()
        );
        if tohost.is_none() {
            tohost = e.symbol("tohost");
            if let Some(t) = tohost {
                println!("tohost symbol @ 0x{t:08X}");
            }
        }
    } else if let Some(e) = &elf64 {
        e.load(&mut machine);
        // The boot header is part of the chip definition, not a CLI special case.
        if let Some(addr) = chip_def.as_ref().and_then(|d| d.boot_header_addr) {
            let unit = chip_def
                .as_ref()
                .map(|d| d.boot_header_unit)
                .unwrap_or(1);
            machine.mem_write_bytes(addr as u32, &vec![0u8; 0x1000]);
            let units = (mem_size / unit as usize) as u32;
            machine.mem_write_bytes(addr as u32, &units.to_le_bytes());
        }
        println!(
            "ELF64: entry=0x{:016X}, segments={}",
            e.entry,
            e.segments.len()
        );
        if tohost.is_none() {
            if let Some(t) = e.symbol("tohost") {
                if t <= u32::MAX as u64 {
                    tohost = Some(t as u32);
                    println!("tohost symbol @ 0x{t:08X}");
                }
            }
        }
    } else if let Some(path) = &args.bin {
        let data = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("cannot read {path}: {e}");
                return ExitCode::from(2);
            }
        };
        machine.mem_write_bytes(args.bin_addr, &data);
        machine.set_pc(args.bin_addr);
        println!("BIN: {} bytes @ 0x{:08X}", data.len(), args.bin_addr);
    } else if args.elf.is_some() {
        eprintln!("unsupported ELF class");
        return ExitCode::from(2);
    } else {
        eprintln!("need --elf or --bin");
        return ExitCode::from(2);
    }

    // Console input is forwarded to the guest unless explicitly disabled; the
    // reader thread simply sees EOF when stdin is not a terminal.
    let console = std::env::var("WEAS_NO_CONSOLE").is_err();
    if console {
        machine.enable_console();
    }

    // The hart reset address for debuggers is the firmware entry point.
    machine.set_debug_reset_pc(machine.pc64());
    if args.gdb_port.is_some() || args.rbb_port.is_some() {
        return run_debug_session(&mut machine, args.gdb_port, args.rbb_port, &args.debug_wire);
    }

    if let Some(n) = args.bench {
        if let Err(e) = machine.bench(n) {
            eprintln!("bench failed: {e}");
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    // A guest that is waiting at a shell prompt must not be cut off after a
    // fixed number of instructions: when the run is interactive (console input
    // is the terminal) there is no step budget, and Ctrl-C stops it.  Scripted
    // runs keep the historical 1M default.
    let interactive = console && std::io::stdin().is_terminal();
    let board_steps = board_def.as_ref().and_then(|d| d.max_steps);
    let max_steps = match args.max_steps.or(board_steps) {
        Some(n) => n,
        None if interactive => u64::MAX,
        None => 1_000_000,
    };
    if interactive && args.max_steps.is_none() && board_steps.is_none() {
        println!("console: stdin -> /dev/ttyHTIF0 (Ctrl-C to stop)");
    }

    let mut steps: u64 = 0;
    let mut halted = false;
    let mut idle_chunks = 0;
    let hexw = if machine.xlen() == 64 { 16 } else { 8 };
    // Trace modes need per-instruction host involvement; the batched path is
    // what keeps a full vmlinux boot in the tens of seconds instead of minutes.
    let single_step = tracing();

    while steps < max_steps {
        let done = if single_step {
            match machine.step() {
                Ok(()) => 1,
                Err(e) => {
                    eprintln!("execution error after {steps} steps: {e}");
                    return ExitCode::from(1);
                }
            }
        } else {
            let todo = (max_steps - steps).min(1_000_000) as usize;
            match machine.run_chunk(todo) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("execution error after {steps} steps: {e}");
                    return ExitCode::from(1);
                }
            }
        };
        steps += done as u64;

        if let Some(t) = tohost {
            if machine.mem_read_u32(t) != 0 {
                halted = true;
                break;
            }
        }

        if machine.halted() {
            break;
        }
        idle_chunks = if done == 0 { idle_chunks + 1 } else { 0 };
        if idle_chunks > 64 {
            break;
        }
    }

    let pass = match (halted, tohost) {
        (true, Some(t)) => machine.mem_read_u32(t) == 1,
        _ => true,
    };

    println!(
        "stopped after {steps} steps, pc=0x{:0width$X}",
        machine.pc64(),
        width = hexw
    );
    if halted {
        let code = tohost.map(|t| machine.mem_read_u32(t)).unwrap_or(0);
        println!("tohost=0x{code:08X} -> {}", if pass { "PASS" } else { "FAIL" });
    } else if steps >= max_steps {
        println!("reached max-steps (no tohost signal)");
    }

    if args.dump {
        for i in (0..32).step_by(4) {
            let row: Vec<String> = (i..i + 4)
                .map(|j| {
                    format!(
                        "x{:<2}=0x{:0width$X}",
                        j,
                        machine.get_reg64(j),
                        width = hexw
                    )
                })
                .collect();
            println!("{}", row.join("  "));
        }
        for (name, n) in [
            ("mstatus", 0x300u16),
            ("mtvec", 0x305),
            ("mepc", 0x341),
            ("mcause", 0x342),
            ("mtval", 0x343),
            ("mscratch", 0x340),
        ] {
            println!(
                "{:<8} = 0x{:0width$X}",
                name,
                machine.csr64(n),
                width = hexw
            );
        }
        for (name, n) in [
            ("lstatus", 0x50Au16),
            ("lepc", 0x502),
            ("lbadva", 0x503),
            ("lptbr", 0x504),
            ("levec", 0x508),
            ("lcause", 0x509),
            ("tohost", 0x51E),
        ] {
            println!(
                "{:<8} = 0x{:0width$X}",
                name,
                machine.csr64(n),
                width = hexw
            );
        }
        for (name, on) in machine.board_leds() {
            println!("{:<8} = {}", name, if on { "ON" } else { "off" });
        }
    }

    if let Some((addr, len)) = args.dump_mem {
        let mut base = addr;
        while base < addr + len {
            let bytes = machine.mem_read_bytes(base, 16);
            let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
            println!("0x{base:08X}: {}", hex.join(" "));
            base = base.wrapping_add(16);
        }
    }

    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
