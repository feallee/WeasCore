//! Command-line simulator host.
//!
//! Examples
//!   weas-sim --elf test.elf --max-steps 200000
//!   weas-sim --bin prog.bin --bin-addr 0 --max-steps 10000 --dump
//!   weas-sim --elf test.elf --tohost 0x80001000
//!
//! If an ELF contains a `tohost` symbol, the runner stops when that word is
//! non-zero (riscv-arch-test convention: 1 = pass, odd = fail code).

use std::process::ExitCode;

use weas_sim::elf::Elf32;
use weas_sim::machine::Machine;

fn parse_u32(s: &str) -> u32 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

struct Args {
    kernel: String,
    elf: Option<String>,
    bin: Option<String>,
    bin_addr: u32,
    tohost: Option<u32>,
    max_steps: u64,
    dump: bool,
    dump_mem: Option<(u32, u32)>,
}

fn parse_args() -> Args {
    let mut a = Args {
        kernel: "kernel/rv32imac.lua".to_string(),
        elf: None,
        bin: None,
        bin_addr: 0,
        tohost: None,
        max_steps: 1_000_000,
        dump: false,
        dump_mem: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--kernel" => a.kernel = it.next().unwrap_or_default(),
            "--elf" => a.elf = it.next(),
            "--bin" => a.bin = it.next(),
            "--bin-addr" => a.bin_addr = parse_u32(&it.next().unwrap_or_default()),
            "--tohost" => a.tohost = Some(parse_u32(&it.next().unwrap_or_default())),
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
                    "weas-sim --kernel PATH (--elf PATH | --bin PATH [--bin-addr ADDR])\n         [--tohost ADDR] [--max-steps N] [--dump] [--dump-mem ADDR LEN]"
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
    let mut machine = match Machine::new(&args.kernel) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("failed to load kernel '{}': {e}", args.kernel);
            return ExitCode::from(2);
        }
    };
    println!(
        "kernel: {} ({} instructions registered)",
        args.kernel, machine.insn_count
    );

    let mut tohost = args.tohost;
    if let Some(path) = &args.elf {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("cannot read {path}: {e}");
                return ExitCode::from(2);
            }
        };
        let elf = match Elf32::parse(&bytes) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("ELF error: {e}");
                return ExitCode::from(2);
            }
        };
        elf.load(&mut machine);
        println!(
            "ELF: entry=0x{:08X}, segments={}",
            elf.entry,
            elf.segments.len()
        );
        if tohost.is_none() {
            tohost = elf.symbol("tohost");
            if let Some(t) = tohost {
                println!("tohost symbol @ 0x{t:08X}");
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
    } else {
        eprintln!("need --elf or --bin");
        return ExitCode::from(2);
    }

    let mut steps: u64 = 0;
    let mut halted = false;
    let mut last_pc = u32::MAX;
    let mut stuck = 0;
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
        if machine.pc() == last_pc {
            stuck += 1;
            if stuck > 4 {
                break;
            }
        } else {
            stuck = 0;
            last_pc = machine.pc();
        }
    }

    println!(
        "stopped after {steps} steps, pc=0x{:08X}",
        machine.pc()
    );
    if halted {
        let code = machine.mem_read_u32(tohost.unwrap());
        if code == 1 {
            println!("tohost=1 -> PASS");
        } else {
            println!("tohost={code} -> FAIL(code={})", code >> 1);
        }
    } else if steps >= args.max_steps {
        println!("reached max-steps (no tohost signal)");
    }

    if args.dump {
        for i in (0..32).step_by(4) {
            let row: Vec<String> = (i..i + 4)
                .map(|j| format!("x{:<2}=0x{:08X}", j, machine.get_reg(j)))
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
            println!("{:<8} = 0x{:08X}", name, machine.csr(n));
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

    let pass = match (halted, tohost) {
        (true, Some(t)) => machine.mem_read_u32(t) == 1,
        _ => true,
    };
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
