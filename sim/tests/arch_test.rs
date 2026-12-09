//! 验证 CLI 与 riscv-arch-test (ACT4) 的上报协议兼容：
//! tohost=1/3 终止、HTIF 控制台输出、RVCP-SUMMARY 判分与退出码。

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use weas_sim::encoding::{i_type, j_type, s_type, u_type};

const KERNEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kernel/rv32imac.lua");

fn write_bin(name: &str, words: &[u32]) -> PathBuf {
    let path = std::env::temp_dir().join(name);
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for &w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    fs::write(&path, bytes).unwrap();
    path
}

fn run(bin: &PathBuf) -> (Output, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_weas-sim"))
        .args(["--kernel", KERNEL, "--bin"])
        .arg(bin)
        .args([
            "--bin-addr",
            "0",
            "--tohost",
            "0x1000",
            "--arch-test",
            "--max-steps",
            "100",
        ])
        .output()
        .expect("run weas-sim");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    (out, stdout, stderr)
}

#[test]
fn act4_halt_pass() {
    // lui x1,1 (tohost=0x1000) ; addi x2,x0,1 ; sw x2,0(x1) ; j .
    let p = write_bin(
        "weas_act4_pass.bin",
        &[
            u_type(1, 1, 0x37),
            i_type(1, 0, 0, 2, 0x13),
            s_type(0, 2, 1, 2),
            j_type(0, 0),
        ],
    );
    let (out, stdout, stderr) = run(&p);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("RVCP-SUMMARY: TEST PASSED - Test File \"weas_act4_pass.bin\""),
        "stdout={stdout}"
    );
}

#[test]
fn act4_halt_fail() {
    // 与上面相同，但 tohost=3
    let p = write_bin(
        "weas_act4_fail.bin",
        &[
            u_type(1, 1, 0x37),
            i_type(3, 0, 0, 2, 0x13),
            s_type(0, 2, 1, 2),
            j_type(0, 0),
        ],
    );
    let (out, stdout, stderr) = run(&p);
    assert!(!out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("RVCP-SUMMARY: TEST FAILED - Test File \"weas_act4_fail.bin\""),
        "stdout={stdout}"
    );
}

#[test]
fn act4_htif_console_and_pass() {
    // 通过 HTIF 打印 'A'，随后写 tohost=1 终止。
    // lui x1,1 ; addi x2,x0,'A' ; sw x2,0(x1)
    // lui x3,0x01010 (0x01010000) ; sw x3,4(x1)
    // addi x2,x0,1 ; sw x2,0(x1) ; sw x0,4(x1) ; j .
    let p = write_bin(
        "weas_act4_console.bin",
        &[
            u_type(1, 1, 0x37),
            i_type(0x41, 0, 0, 2, 0x13),
            s_type(0, 2, 1, 2),
            u_type(0x01010, 3, 0x37),
            s_type(4, 3, 1, 2),
            i_type(1, 0, 0, 2, 0x13),
            s_type(0, 2, 1, 2),
            s_type(4, 0, 1, 2),
            j_type(0, 0),
        ],
    );
    let (out, stdout, stderr) = run(&p);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains('A'), "console output missing: stdout={stdout}");
    assert!(
        stdout.contains("RVCP-SUMMARY: TEST PASSED - Test File \"weas_act4_console.bin\""),
        "stdout={stdout}"
    );
}
