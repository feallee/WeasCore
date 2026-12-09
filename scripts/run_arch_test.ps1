param(
    [string]$ElfDir = ".arch-test/work/weas-rv32imac/elfs"
)

$root = Split-Path -Parent $PSScriptRoot
$runner = Join-Path $root ".arch-test/riscv-arch-test-main/run_tests.py"
if (-not (Test-Path $runner)) {
    Write-Error "未找到 riscv-arch-test：请先克隆到 .arch-test/riscv-arch-test-main"
    exit 2
}

Push-Location $root
try {
    python $runner "cargo run -q -p weas-sim -- --arch-test --elf" $ElfDir
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
