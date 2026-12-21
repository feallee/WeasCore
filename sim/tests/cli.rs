// Copyright (C) weas.top team. All rights reserved.

//! CLI 集成测试：ELF/BIN 装载、tohost 判分、寄存器 dump、步数上限。
//! 期望值均按指令语义独立计算，不依赖任何外部测试框架。

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use weas_sim::encoding::{i_type, j_type, s_type, u_type};

const KERNEL: &str = "rv32imac";

fn write_bin(name: &str, words: &[u32]) -> PathBuf {
    let path = std::env::temp_dir().join(name);
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for &w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    fs::write(&path, bytes).unwrap();
    path
}

fn put_u16(d: &mut [u8], o: usize, v: u16) {
    d[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(d: &mut [u8], o: usize, v: u32) {
    d[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// 构造最小 RISC-V ELF32：一个 PT_LOAD 段 + 符号表（含 `tohost`）。
fn write_elf(name: &str, words: &[u32], tohost_addr: u32) -> PathBuf {
    let code_off = 52 + 32;
    let code_len = words.len() * 4;
    let sym_off = code_off + code_len;
    let str_off = sym_off + 16;
    let shoff = str_off + 8;
    let mut d = vec![0u8; shoff + 3 * 40];

    d[0..4].copy_from_slice(b"\x7fELF");
    d[4] = 1; // ELFCLASS32
    d[5] = 1; // ELFDATA2LSB
    d[6] = 1;
    put_u16(&mut d, 16, 2); // e_type = EXEC
    put_u16(&mut d, 18, 243); // e_machine = EM_RISCV
    put_u32(&mut d, 20, 1); // e_version
    put_u32(&mut d, 24, 0); // e_entry
    put_u32(&mut d, 28, 52); // e_phoff
    put_u32(&mut d, 32, shoff as u32); // e_shoff
    put_u16(&mut d, 40, 52); // e_ehsize
    put_u16(&mut d, 42, 32); // e_phentsize
    put_u16(&mut d, 44, 1); // e_phnum
    put_u16(&mut d, 46, 40); // e_shentsize
    put_u16(&mut d, 48, 3); // e_shnum

    put_u32(&mut d, 52, 1); // PT_LOAD
    put_u32(&mut d, 56, code_off as u32);
    put_u32(&mut d, 60, 0);
    put_u32(&mut d, 64, 0);
    put_u32(&mut d, 68, code_len as u32);
    put_u32(&mut d, 72, code_len as u32);

    for (i, &w) in words.iter().enumerate() {
        put_u32(&mut d, code_off + i * 4, w);
    }

    put_u32(&mut d, sym_off, 1); // st_name -> "tohost"
    put_u32(&mut d, sym_off + 4, tohost_addr); // st_value
    d[sym_off + 12] = 0x12; // STB_GLOBAL | STT_OBJECT
    put_u16(&mut d, sym_off + 14, 1); // st_shndx
    d[str_off..str_off + 8].copy_from_slice(b"\0tohost\0");

    let s1 = shoff + 40; // .symtab
    put_u32(&mut d, s1 + 4, 2); // SHT_SYMTAB
    put_u32(&mut d, s1 + 16, sym_off as u32);
    put_u32(&mut d, s1 + 20, 16);
    put_u32(&mut d, s1 + 24, 2); // sh_link -> .strtab
    put_u32(&mut d, s1 + 36, 16); // entsize
    let s2 = shoff + 80; // .strtab
    put_u32(&mut d, s2 + 4, 3); // SHT_STRTAB
    put_u32(&mut d, s2 + 16, str_off as u32);
    put_u32(&mut d, s2 + 20, 8);

    let path = std::env::temp_dir().join(name);
    fs::write(&path, &d).unwrap();
    path
}

fn run(args: &[&str]) -> (Output, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .arg("--kernel")
        .arg(KERNEL)
        .args(args)
        .output()
        .expect("run weas-sim");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    (out, stdout, stderr)
}

#[test]
fn cli_bin_pass() {
    // lui x1,1 ; addi x2,x0,1 ; sw x2,0(x1) ; j .
    let p = write_bin(
        "weas_cli_pass.bin",
        &[
            u_type(1, 1, 0x37),
            i_type(1, 0, 0, 2, 0x13),
            s_type(0, 2, 1, 2),
            j_type(0, 0),
        ],
    );
    let p = p.to_string_lossy().to_string();
    let (out, stdout, stderr) = run(&[
        "--bin", &p, "--bin-addr", "0", "--tohost", "0x1000", "--max-steps", "100",
    ]);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("tohost=0x00000001 -> PASS"),
        "stdout={stdout}"
    );
}

#[test]
fn cli_bin_fail() {
    // 同上，但写 tohost=3
    let p = write_bin(
        "weas_cli_fail.bin",
        &[
            u_type(1, 1, 0x37),
            i_type(3, 0, 0, 2, 0x13),
            s_type(0, 2, 1, 2),
            j_type(0, 0),
        ],
    );
    let p = p.to_string_lossy().to_string();
    let (out, stdout, stderr) = run(&[
        "--bin", &p, "--bin-addr", "0", "--tohost", "0x1000", "--max-steps", "100",
    ]);
    assert!(!out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("tohost=0x00000003 -> FAIL"),
        "stdout={stdout}"
    );
}

#[test]
fn cli_dump_registers() {
    // addi x1,x0,42 ; j .
    let p = write_bin(
        "weas_cli_dump.bin",
        &[i_type(42, 0, 0, 1, 0x13), j_type(0, 0)],
    );
    let p = p.to_string_lossy().to_string();
    let (_, stdout, stderr) = run(&[
        "--bin", &p, "--bin-addr", "0", "--dump", "--max-steps", "20",
    ]);
    assert!(stderr.is_empty(), "stderr={stderr}");
    assert!(
        stdout.contains("x1 =0x0000002A"),
        "x1 should be 42: stdout={stdout}"
    );
    assert!(stdout.contains("mstatus"), "CSR dump missing: stdout={stdout}");
}

#[test]
fn cli_max_steps() {
    // 两条指令互相跳转，pc 持续变化，触发步数上限而非卡死检测
    let p = write_bin("weas_cli_steps.bin", &[j_type(4, 0), j_type(-4, 0)]);
    let p = p.to_string_lossy().to_string();
    let (out, stdout, stderr) =
        run(&["--bin", &p, "--bin-addr", "0", "--max-steps", "20"]);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("reached max-steps (no tohost signal)"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("stopped after 20 steps"),
        "stdout={stdout}"
    );
}

#[test]
fn cli_elf_symbol_tohost() {
    // ELF 自带 tohost 符号，CLI 应自动解析并据此判分
    let p = write_elf(
        "weas_cli_symbol.elf",
        &[
            u_type(1, 5, 0x37), // lui x5,1 -> 0x1000
            i_type(1, 0, 0, 1, 0x13), // addi x1,x0,1
            s_type(0, 1, 5, 2), // sw x1,0(x5)
            j_type(0, 0),
        ],
        0x1000,
    );
    let p = p.to_string_lossy().to_string();
    let (out, stdout, stderr) = run(&["--elf", &p, "--max-steps", "100"]);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("tohost symbol @ 0x00001000"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("tohost=0x00000001 -> PASS"),
        "stdout={stdout}"
    );
}

/// One `--board` selects the chip, which owns the RV64 kernel and memory map;
/// the board owns the ELF image, console component and run budget.
#[test]
fn board_owned_vmlinux_profile() {
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .args(["--board", "vmlinux", "--max-steps", "1"])
        .output()
        .expect("run weas-sim");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("chip: riscv64_angel (from board)"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("board: riscv-angel vmlinux (vmlinux)"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("kernel: rv64imac"), "stdout={stdout}");
    assert!(stdout.contains("mem=10485760 bytes"), "stdout={stdout}");
    assert!(stdout.contains("ELF64: entry="), "stdout={stdout}");
}

/// A plain board name selects the compiled-in EVT board; the board itself
/// names the firmware, so no `--elf` flag is required.
#[test]
fn cli_board_name_self_contained() {
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .args(["--board", "ch32v307_evt", "--max-steps", "1"])
        .output()
        .expect("run weas-sim");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("board: CH32V307EVT (ch32v307_evt)"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("ELF32: entry="), "stdout={stdout}");
}

/// The EVT board is also a self-contained single-board entry point.
#[test]
fn cli_evt_board_self_contained() {
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .args(["--board", "ch32v307_evt", "--max-steps", "1"])
        .output()
        .expect("run weas-sim");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("board: CH32V307EVT (ch32v307_evt)"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("chip: CH32V307VCT6 (from board)"), "stdout={stdout}");
    assert!(stdout.contains("ELF32: entry="), "stdout={stdout}");
}

/// The shipped EVT USART_Printf firmware runs through the thin board manifest
/// and the device script's TERM component.
#[test]
fn cli_evt_usart_printf_runs() {
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .args(["--board", "ch32v307_evt"])
        .output()
        .expect("run weas-sim");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("SystemClk:96000000"), "stdout={stdout}");
    assert!(stdout.contains("This is printf example"), "stdout={stdout}");
}

fn firmware(name: &str) -> String {
    format!(
        "{}/../firmware/{name}.elf",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// Run a real CH32V307EVT example ELF (built from the official EVT sources)
/// on the EVT board and return its combined output.
fn run_evt_elf(name: &str, max_steps: u64) -> (String, String) {
    let elf = firmware(name);
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .args([
            "--board", "ch32v307_evt",
            "--elf", &elf,
            "--max-steps", &max_steps.to_string(),
        ])
        .output()
        .expect("run weas-sim");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_evt_gpio_toggle_runs() {
    let (stdout, stderr) = run_evt_elf("GPIO_Toggle", 200_000);
    assert!(stderr.is_empty(), "stderr={stderr}");
    assert!(stdout.contains("GPIO Toggle TEST"), "stdout={stdout}");
    assert!(stdout.contains("ELF32: entry="), "stdout={stdout}");
}

#[test]
fn cli_evt_usart_interrupt_runs() {
    let (stdout, stderr) = run_evt_elf("USART_Interrupt", 200_000);
    assert!(stderr.is_empty(), "stderr={stderr}");
    assert!(stdout.contains("USART Interrupt TEST"), "stdout={stdout}");
}

#[test]
fn cli_evt_exti0_runs() {
    let (stdout, stderr) = run_evt_elf("EXTI0", 200_000);
    assert!(stdout.contains("EXTI0 Test"), "stdout={stdout}");
    // EXTI0 toggles GPIOA; the chip logs GPIO writes to stderr as a diagnostic.
    assert!(stderr.contains("chip: GPIOA ="), "stderr={stderr}");
    assert!(!stderr.contains("unimplemented MMIO"), "stderr={stderr}");
}

#[test]
fn cli_evt_tim_int_runs() {
    let (stdout, stderr) = run_evt_elf("TIM_INT", 200_000);
    assert!(stderr.is_empty(), "stderr={stderr}");
    assert!(stdout.contains("SystemClk:96000000"), "stdout={stdout}");
    assert!(stdout.contains("ELF32: entry="), "stdout={stdout}");
}

#[test]
fn cli_evt_dma_mem2mem_runs() {
    // DMA is driven by the chip tick integrated into Machine::step; the
    // firmware copies SRC_BUF to DST_BUF, compares them and reports success.
    let (stdout, stderr) = run_evt_elf("DMA_MEM2MEM", 2_000_000);
    assert!(stderr.is_empty(), "stderr={stderr}");
    assert!(stdout.contains("DMA MEM2MEM TEST"), "stdout={stdout}");
    assert!(stdout.contains("DMA Transfer Success"), "stdout={stdout}");
    assert!(!stdout.contains("DMA Transfer Fail"), "stdout={stdout}");
}

#[test]
fn cli_evt_systick_interrupt_runs() {
    // The firmware sets CMP = SystemCoreClock-1 (96 MHz); a full period needs
    // ~96M host steps. Here we only assert the real ELF loads and runs; the
    // SysCnt edge interrupt itself is covered by the chip-level unit tests.
    let (stdout, stderr) = run_evt_elf("SYSTICK_Interrupt", 200_000);
    assert!(stderr.is_empty(), "stderr={stderr}");
    assert!(stdout.contains("SystemClk:96000000"), "stdout={stdout}");
    assert!(stdout.contains("ELF32: entry="), "stdout={stdout}");
}
