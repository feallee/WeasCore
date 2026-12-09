/* WeasCore RV32IMAC 链接脚本：1 MiB 平坦内存，tohost 放在 0x00080000 */
OUTPUT_ARCH(riscv)
ENTRY(_start)

MEMORY
{
  ram (rwx) : ORIGIN = 0x00000000, LENGTH = 1M
}

SECTIONS
{
  . = ORIGIN(ram) + 0x100;
  .text : { *(.text.init) *(.text) *(.text.*) } > ram
  .rodata : { *(.rodata*) } > ram
  .data : { *(.data*) } > ram
  .bss : { *(.bss*) *(COMMON) } > ram
  . = ALIGN(8);
  .tohost 0x00080000 : { *(.tohost) }
}
