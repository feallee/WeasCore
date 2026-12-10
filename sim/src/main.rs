//! Command-line simulator host.
//!
//! Examples
//!   weas-sim --elf test.elf --max-steps 200000
//!   weas-sim --kernel kernel/rv64imac.lua --elf vmlinux --mem-size 0x400000
//!   weas-sim --bin prog.bin --bin-addr 0 --max-steps 10000 --dump
//!   weas-sim --elf test.elf --tohost 0x80001000
//!
//! `--tohost` 指向一个 32 位字：写 1 表示 PASS，写其他非 0 值表示 FAIL。
//! 退出码 0/1 供脚本判定。ELF class 自动选择 RV32/RV64 内核（可用 `--kernel` 覆盖）。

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

struct Args {
    kernel: Option<String>,
    elf: Option<String>,
    bin: Option<String>,
    bin_addr: u32,
    tohost: Option<u32>,
    max_steps: u64,
    mem_size: Option<usize>,
    dump: bool,
    dump_mem: Option<(u32, u32)>,
}

fn parse_args() -> Args {
    let mut a = Args {
        kernel: None,
        elf: None,
        bin: None,
        bin_addr: 0,
        tohost: None,
        max_steps: 1_000_000,
        mem_size: None,
        dump: false,
        dump_mem: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--kernel" => a.kernel = it.next(),
            "--elf" => a.elf = it.next(),
            "--bin" => a.bin = it.next(),
            "--bin-addr" => a.bin_addr = parse_u32(&it.next().unwrap_or_default()),
            "--tohost" => a.tohost = Some(parse_u32(&it.next().unwrap_or_default())),
            "--mem-size" => a.mem_size = Some(parse_u64(&it.next().unwrap_or_default()) as usize),
            "--max-steps" => {
                a.max_steps = it.next().and_then(|s| s.parse().ok()).unwrap_or(1_000_000)
            }
            "--dump" => a.dump = true,
            "--dump-mem" => {
                let addr = parse_u32(&it.next().unwrap_or_default());
                let len = parse_u32(&it.next().unwrap_or_default());
                a.dump_mem = Some((addr, len));
            }
            "-h" | "--help" => {
                println!(
                    "weas-sim [--kernel PATH] (--elf PATH | --bin PATH [--bin-addr ADDR])\n         [--mem-size BYTES] [--tohost ADDR] [--max-steps N] [--dump] [--dump-mem ADDR LEN]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }
    a
}

fn main() -> ExitCode {
    let args = parse_args();

    let elf_bytes = if let Some(path) = &args.elf {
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

    let kernel = args.kernel.clone().unwrap_or_else(|| {
        if elf_class == 64 {
            "kernel/rv64imac.lua".to_string()
        } else {
            "kernel/rv32imac.lua".to_string()
        }
    });

    let needed = elf64.as_ref().map(|e| e.max_addr()).unwrap_or(0);
    // riscv-angel's CPU defaults to 10 MiB; vmlinux expects at least that.
    let min_mem = if elf_class == 64 { 10usize << 20 } else { 1usize << 20 };
    let default_mem = min_mem.max(needed as usize);
    let mem_size = args.mem_size.unwrap_or(default_mem);

    let mut machine = match Machine::with_mem_size(&kernel, mem_size) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("failed to load kernel '{kernel}': {e}");
            return ExitCode::from(2);
        }
    };
    println!(
        "kernel: {} (xlen={}, {} instructions registered, mem={} bytes)",
        kernel,
        machine.xlen(),
        machine.insn_count,
        mem_size
    );

    let mut tohost = args.tohost;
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
        // riscv-angel writes the RAM size (MiB) to physical address 0 after
        // loading the ELF; vmlinux reads it during bootmem setup.
        machine.mem_write_bytes(0, &vec![0u8; 0x1000]);
        let mib = (mem_size / (1 << 20)) as u32;
        machine.mem_write_bytes(0, &mib.to_le_bytes());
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

    let mut steps: u64 = 0;
    let mut halted = false;
    let mut last_pc = u64::MAX;
    let mut stuck = 0;
    let hexw = if machine.xlen() == 64 { 16 } else { 8 };

    while steps < args.max_steps {
        if let Err(e) = machine.step() {
            eprintln!("execution error after {steps} steps: {e}");
            return ExitCode::from(1);
        }
        steps += 1;

        if let Some(t) = tohost {
            if machine.mem_read_u32(t) != 0 {
                halted = true;
                break;
            }
        }

        if machine.pc64() == last_pc {
            stuck += 1;
            if stuck > 4 {
                break;
            }
        } else {
            stuck = 0;
            last_pc = machine.pc64();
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
    } else if steps >= args.max_steps {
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
