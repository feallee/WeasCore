# Build selected CH32V307EVT examples into ELF using the MounRiver RISC-V toolchain.
# Usage: powershell -File scripts/build_evt.ps1 [-Out firmware]
param(
    [string]$Out = "firmware",
    [string]$Toolchain = "C:/MounRiver/MounRiver_Studio3/resources/app/resources/win32/components/WCH/Toolchain/RISC-V Embedded GCC/bin"
)

$ErrorActionPreference = "Stop"
$ws = Split-Path -Parent $PSScriptRoot
$evt = "D:/Projects/CH32V307EVT/EXAM"
$src = Join-Path $evt "SRC"
$gcc = Join-Path $Toolchain "riscv-none-embed-gcc.exe"
$objcopy = Join-Path $Toolchain "riscv-none-embed-objcopy.exe"
$outdir = Join-Path $ws $Out
New-Item -ItemType Directory -Force -Path $outdir | Out-Null

$common = @(
    (Join-Path $src "Core/core_riscv.c"),
    (Join-Path $src "Debug/debug.c")
) + @(Get-ChildItem (Join-Path $src "Peripheral/src") -Filter "*.c" | ForEach-Object { $_.FullName })
$inc = @(
    "-I$src/Core", "-I$src/Debug", "-I$src/Peripheral/inc"
)
$startup = Join-Path $src "Startup/startup_ch32v30x_D8.S"
$ld = Join-Path $src "Ld/Link.ld"
$flags = @("-march=rv32imac", "-mabi=ilp32", "-Os", "-ffunction-sections", "-fdata-sections", "-nostartfiles", "-T", $ld, "-Wl,--gc-sections", "-Wl,-Map,map.tmp", "-specs=nano.specs", "-specs=nosys.specs")

$examples = @(
    @{ name = "USART_Printf";     dir = "USART/USART_Printf/User"; mains = @("main.c") },
    @{ name = "GPIO_Toggle";      dir = "GPIO/GPIO_Toggle/User";   mains = @("main.c") },
    @{ name = "SYSTICK_Interrupt";dir = "SYSTICK/SYSTICK_Interrupt/User"; mains = @("main.c") },
    @{ name = "USART_Interrupt";  dir = "USART/USART_Interrupt/User"; mains = @("main.c") },
    @{ name = "EXTI0";            dir = "EXTI/EXTI0/User";         mains = @("main.c", "ch32v30x_it.c") },
    @{ name = "TIM_INT";          dir = "TIM/TIM_INT/User";        mains = @("main.c", "ch32v30x_it.c") },
    @{ name = "DMA_MEM2MEM";      dir = "DMA/DMA_MEM2MEM/User";    mains = @("main.c") }
)

foreach ($ex in $examples) {
    $edir = Join-Path $evt $ex.dir
    $userInc = "-I$edir"
    $sources = @()
    foreach ($m in $ex.mains) { $sources += (Join-Path $edir $m) }
    # User code always includes system_ch32v30x.c
    $sources += (Join-Path $edir "system_ch32v30x.c")
    $allSrc = @($startup) + $common + $sources
    $elf = Join-Path $outdir ($ex.name + ".elf")
    Write-Host "Building $($ex.name) ..."
    $args = @("-o", $elf) + $flags + $inc + @($userInc) + $allSrc
    $log = & $gcc @args 2>&1
    $log | Where-Object { $_ -match "error|Error|undefined" } | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { $log | Set-Content (Join-Path $outdir ($ex.name + ".build.log")) }
    if (Test-Path $elf) {
        $size = (Get-Item $elf).Length
        Write-Host "  -> $elf ($size bytes)"
    } else {
        Write-Host "  FAILED"
    }
}
