//! Command-line simulator host.
//!
//! Examples
//!   weas-sim --elf test.elf --max-steps 200000
//!   weas-sim --bin prog.bin --bin-addr 0 --max-steps 10000 --dump
//!   weas-sim --elf test.elf --tohost 0x80001000
//!   weas-sim --elf test.elf --arch-test
//!
//! `--arch-test` 使用 riscv-arch-test (ACT4) 的约定：
//!   - `tohost` 低 32 位写 1 = PASS，写 3 = FAIL（Sail HTIF 约定）
//!   - HTIF 控制台：低 32 位写字符，高 32 位写 0x01010000
//!   - 也兼容 CV32E40X 风格：0x20000000 写 123456789 = PASS / 1 = FAIL，
//!     0x10000000 写字符
//! 通过/失败以 `RVCP-SUMMARY: TEST PASSED|FAILED - Test File "<name>"` 输出，
//! 退出码 0/1，可直接被官方 run_tests.py 判分。

use std::path::Path;
use std::process::ExitCode;

use weas_sim::elf::Elf32;
use weas_sim::machine::Machine;

const ALT_HALT_ADDR: u32 = 0x2000_0000;
const ALT_PASS_MAGIC: u32 = 123_456_789;
const ALT_FAIL_MAGIC: u32 = 1;
const ALT_CONSOLE_ADDR: u32 = 0x1000_0000;
const HTIF_CONSOLE_TAG: u32 = 0x0101_0000;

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
    arch_test: bool,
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
        arch_test: false,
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
            "--arch-test" => a.arch_test = true,
            "--dump-mem" => {
                let addr = parse_u32(&it.next().unwrap_or_default());
                let len = parse_u32(&it.next().unwrap_or_default());
                a.dump_mem = Some((addr, len));
            }
            "-h" | "--help" => {
                println!(
                    "weas-sim --kernel PATH (--elf PATH | --bin PATH [--bin-addr ADDR])\n         [--tohost ADDR] [--max-steps N] [--arch-test] [--dump] [--dump-mem ADDR LEN]"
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

fn test_name(args: &Args) -> String {
    let p = args
        .elf
        .as_deref()
        .or(args.bin.as_deref())
        .unwrap_or("unknown");
    Path::new(p)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(p)
        .to_string()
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
    let mut console = String::new();
    let mut last_htif: Option<(u32, u32)> = None;
    let mut last_alt_char: u8 = 0;
    let mut alt_halt: Option<u32> = None;

    while steps < args.max_steps {
        if let Err(e) = machine.step() {
            eprintln!("execution error after {steps} steps: {e}");
            return ExitCode::from(1);
        }
        steps += 1;

        if let Some(t) = tohost {
            let lo = machine.mem_read_u32(t);
            let hi = machine.mem_read_u32(t.wrapping_add(4));
            if args.arch_test {
                // ACT4 的终止码固定为 1(PASS)/3(FAIL)；其余低字写入是 HTIF 控制台字符。
                if lo == 1 || lo == 3 {
                    halted = true;
                    break;
                }
                if hi == HTIF_CONSOLE_TAG
                    && lo != 0
                    && last_htif != Some((lo, hi))
                {
                    console.push((lo & 0xFF) as u8 as char);
                    last_htif = Some((lo, hi));
                }
            } else if lo != 0 {
                halted = true;
                break;
            }
        }

        if args.arch_test {
            let c = (machine.mem_read_u32(ALT_CONSOLE_ADDR) & 0xFF) as u8;
            if c != 0 && c != last_alt_char {
                console.push(c as char);
                last_alt_char = c;
            }
            let h = machine.mem_read_u32(ALT_HALT_ADDR);
            if h == ALT_PASS_MAGIC || h == ALT_FAIL_MAGIC {
                alt_halt = Some(h);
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

    let pass = if args.arch_test {
        if let Some(h) = alt_halt {
            h == ALT_PASS_MAGIC
        } else if let Some(t) = tohost {
            machine.mem_read_u32(t) == 1
        } else {
            false
        }
    } else {
        match (halted, tohost) {
            (true, Some(t)) => machine.mem_read_u32(t) == 1,
            _ => true,
        }
    };

    if !console.is_empty() {
        print!("{console}");
    }

    println!(
        "stopped after {steps} steps, pc=0x{:08X}",
        machine.pc()
    );
    if halted {
        let code = tohost.map(|t| machine.mem_read_u32(t)).unwrap_or(0);
        println!("tohost=0x{code:08X} -> {}", if pass { "PASS" } else { "FAIL" });
    } else if steps >= args.max_steps {
        println!("reached max-steps (no tohost signal)");
    }

    if args.arch_test {
        println!(
            "RVCP-SUMMARY: TEST {} - Test File \"{}\"",
            if pass { "PASSED" } else { "FAILED" },
            test_name(&args)
        );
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

    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
