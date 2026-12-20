-- Copyright (C) weas.top team. All rights reserved.

-- ============================================================================
-- rv32imac kernel — RV32IMAC + Zicsr + system, self-contained
--
-- This file is purely the ISA declaration + instruction table.  Everything
-- else (the arithmetic/bit helpers, the `insn` validator, and the whole
-- decode/step/disasm engine) lives in the shared module `cores/core.lua`
-- (loaded with `require("core")`; see `sim/src/helpers.rs`).  `isa{...}`
-- declares this ISA's parameters and installs the `core` helpers; the host then
-- calls `core.install()` to build the engine from the table below.
--
-- Host access: instruction exec reaches everything through `core` only —
--   registers  core.rd / core.wr
--   PC         core.getpc / core.setpc
--   memory     core.mem_read / core.mem_write
--   CSR        core.csr_read / core.csr_write
--   actions    core.raise / core.mret / core.wfi
--   helpers    core.band / core.sext / core.mul* / core.idiv* / core.br /
--              core.amo / core.MASK / ...
-- The raw host objects (X / FR / Mem / Csr / pc / set_pc / ...) are private to
-- `core.lua`; instruction scripts never reference them directly.
--
-- ==== 指令增删改指南 ====
--   增加：复制任一 insn{...} 块，改 name / asm / match / mask / vars / exec 六项。
--   删除：整块删掉，无其他引用。
--   修改：只改该块内字段；加载期自动校验重复名 / 重复编码 / 位越界。
--   vars：每条指令显式内联字段定义（位段），不引用共享字段组。
--   asm ：反汇编模板；%字段 对应 vars 字段名，x 开头输出 xN，前置 f 输出 fN。
-- ============================================================================

require("core").isa{
  name       = "rv32imac",
  xlen       = 32,
  nreg       = 32,
  nhart      = 1,
  priv       = "M",
  extensions = { "I", "M", "A", "C", "Zicsr", "Sm" },
  csr        = { "machine" },
  reset_pc   = 0x00000000,
}

-- ---------------------------------------------------------------------------
-- Instruction-behaviour helpers are exposed by the host as the object `core`
-- (core.band / core.rd / core.wr / core.sext / core.mul* / core.idiv* / core.amo / core.MASK / ...),
-- from the shared module `cores/core.lua`, installed by `isa{...}` at load
-- time (see `sim/src/helpers.rs`).  This script defines none of them locally.
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- Instruction table
-- ---------------------------------------------------------------------------
insn{
  name  = "add",
  asm   = "add %xd, %xs1, %xs2",
  match = 0x00000033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.rd(f.xs1) + core.rd(f.xs2)) end,
}
insn{
  name  = "sub",
  asm   = "sub %xd, %xs1, %xs2",
  match = 0x40000033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.rd(f.xs1) - core.rd(f.xs2)) end,
}
insn{
  name  = "sll",
  asm   = "sll %xd, %xs1, %xs2",
  match = 0x00001033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.LSHIFT(core.rd(f.xs1), core.BAND(core.rd(f.xs2), 31))) end,
}
insn{
  name  = "slt",
  asm   = "slt %xd, %xs1, %xs2",
  match = 0x00002033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.signed(core.rd(f.xs1)) < core.signed(core.rd(f.xs2)) and 1 or 0) end,
}
insn{
  name  = "sltu",
  asm   = "sltu %xd, %xs1, %xs2",
  match = 0x00003033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.rd(f.xs1) < core.rd(f.xs2) and 1 or 0) end,
}
insn{
  name  = "xor",
  asm   = "xor %xd, %xs1, %xs2",
  match = 0x00004033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BXOR(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "srl",
  asm   = "srl %xd, %xs1, %xs2",
  match = 0x00005033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.RSHIFT(core.rd(f.xs1), core.BAND(core.rd(f.xs2), 31))) end,
}
insn{
  name  = "sra",
  asm   = "sra %xd, %xs1, %xs2",
  match = 0x40005033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sra(core.rd(f.xs1), core.BAND(core.rd(f.xs2), 31))) end,
}
insn{
  name  = "or",
  asm   = "or %xd, %xs1, %xs2",
  match = 0x00006033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BOR(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "and",
  asm   = "and %xd, %xs1, %xs2",
  match = 0x00007033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BAND(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "mul",
  asm   = "mul %xd, %xs1, %xs2",
  match = 0x02000033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mul32(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "mulh",
  asm   = "mulh %xd, %xs1, %xs2",
  match = 0x02001033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mulh(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "mulhsu",
  asm   = "mulhsu %xd, %xs1, %xs2",
  match = 0x02002033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mulhsu(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "mulhu",
  asm   = "mulhu %xd, %xs1, %xs2",
  match = 0x02003033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mulhu(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "div",
  asm   = "div %xd, %xs1, %xs2",
  match = 0x02004033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.idiv(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "divu",
  asm   = "divu %xd, %xs1, %xs2",
  match = 0x02005033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.idivu(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "rem",
  asm   = "rem %xd, %xs1, %xs2",
  match = 0x02006033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.irem(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "remu",
  asm   = "remu %xd, %xs1, %xs2",
  match = 0x02007033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.iremu(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "addi",
  asm   = "addi %xd, %xs1, %imm",
  match = 0x00000013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.rd(f.xs1) + f.imm) end,
}
insn{
  name  = "slti",
  asm   = "slti %xd, %xs1, %imm",
  match = 0x00002013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.signed(core.rd(f.xs1)) < core.signed(f.imm) and 1 or 0) end,
}
insn{
  name  = "sltiu",
  asm   = "sltiu %xd, %xs1, %imm",
  match = 0x00003013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.rd(f.xs1) < f.imm and 1 or 0) end,
}
insn{
  name  = "xori",
  asm   = "xori %xd, %xs1, %imm",
  match = 0x00004013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BXOR(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "ori",
  asm   = "ori %xd, %xs1, %imm",
  match = 0x00006013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BOR(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "andi",
  asm   = "andi %xd, %xs1, %imm",
  match = 0x00007013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BAND(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "slli",
  asm   = "slli %xd, %xs1, %imm",
  match = 0x00001013, mask = 0xFE00707F,
  vars  = {
    imm  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.LSHIFT(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "srli",
  asm   = "srli %xd, %xs1, %imm",
  match = 0x00005013, mask = 0xFE00707F,
  vars  = {
    imm  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.RSHIFT(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "srai",
  asm   = "srai %xd, %xs1, %imm",
  match = 0x40005013, mask = 0xFE00707F,
  vars  = {
    imm  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sra(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "lui",
  asm   = "lui %xd, %imm",
  match = 0x00000037, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.LSHIFT(f.imm, 12)) end,
}
insn{
  name  = "auipc",
  asm   = "auipc %xd, %imm",
  match = 0x00000017, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.getpc() + core.LSHIFT(f.imm, 12)) end,
}
insn{
  name  = "lb",
  asm   = "lb %xd, %imm(%xs1)",
  match = 0x00000003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext(core.mem_read(1, core.rd(f.xs1) + f.imm), 8)) end,
}
insn{
  name  = "lh",
  asm   = "lh %xd, %imm(%xs1)",
  match = 0x00001003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext(core.mem_read(2, core.rd(f.xs1) + f.imm), 16)) end,
}
insn{
  name  = "lw",
  asm   = "lw %xd, %imm(%xs1)",
  match = 0x00002003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mem_read(4, core.rd(f.xs1) + f.imm)) end,
}
insn{
  name  = "lbu",
  asm   = "lbu %xd, %imm(%xs1)",
  match = 0x00004003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mem_read(1, core.rd(f.xs1) + f.imm)) end,
}
insn{
  name  = "lhu",
  asm   = "lhu %xd, %imm(%xs1)",
  match = 0x00005003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mem_read(2, core.rd(f.xs1) + f.imm)) end,
}
insn{
  name  = "sb",
  asm   = "sb %xs2, %imm(%xs1)",
  match = 0x00000023, mask = 0x0000707F,
  vars  = {
    imm  = {{31,25},{11,7}, signed=true},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.mem_write(1, core.rd(f.xs1) + f.imm, core.rd(f.xs2)) end,
}
insn{
  name  = "sh",
  asm   = "sh %xs2, %imm(%xs1)",
  match = 0x00001023, mask = 0x0000707F,
  vars  = {
    imm  = {{31,25},{11,7}, signed=true},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.mem_write(2, core.rd(f.xs1) + f.imm, core.rd(f.xs2)) end,
}
insn{
  name  = "sw",
  asm   = "sw %xs2, %imm(%xs1)",
  match = 0x00002023, mask = 0x0000707F,
  vars  = {
    imm  = {{31,25},{11,7}, signed=true},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.mem_write(4, core.rd(f.xs1) + f.imm, core.rd(f.xs2)) end,
}
insn{
  name  = "lr.w",
  asm   = "lr.w %xd, (%xs1)",
  match = 0x1000202F, mask = 0xF800707F,
  vars  = { xd = {11,7}, xs1 = {19,15} },
  exec  = function(f) core.lr(f) end,
}
insn{
  name  = "sc.w",
  asm   = "sc.w %xd, %xs2, (%xs1)",
  match = 0x1800202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.sc(f) end,
}
insn{
  name  = "amoswap.w",
  asm   = "amoswap.w %xd, %xs2, (%xs1)",
  match = 0x0800202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "swap") end,
}
insn{
  name  = "amoadd.w",
  asm   = "amoadd.w %xd, %xs2, (%xs1)",
  match = 0x0000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "add") end,
}
insn{
  name  = "amoxor.w",
  asm   = "amoxor.w %xd, %xs2, (%xs1)",
  match = 0x2000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "xor") end,
}
insn{
  name  = "amoand.w",
  asm   = "amoand.w %xd, %xs2, (%xs1)",
  match = 0x6000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "and") end,
}
insn{
  name  = "amoor.w",
  asm   = "amoor.w %xd, %xs2, (%xs1)",
  match = 0x4000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "or") end,
}
insn{
  name  = "amomin.w",
  asm   = "amomin.w %xd, %xs2, (%xs1)",
  match = 0x8000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "min") end,
}
insn{
  name  = "amomax.w",
  asm   = "amomax.w %xd, %xs2, (%xs1)",
  match = 0xA000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "max") end,
}
insn{
  name  = "amominu.w",
  asm   = "amominu.w %xd, %xs2, (%xs1)",
  match = 0xC000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "minu") end,
}
insn{
  name  = "amomaxu.w",
  asm   = "amomaxu.w %xd, %xs2, (%xs1)",
  match = 0xE000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, "maxu") end,
}
insn{
  name  = "beq",
  asm   = "beq %xs1, %xs2, %imm",
  match = 0x00000063, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.br(f, core.rd(f.xs1) == core.rd(f.xs2)) end,
}
insn{
  name  = "bne",
  asm   = "bne %xs1, %xs2, %imm",
  match = 0x00001063, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.br(f, core.rd(f.xs1) ~= core.rd(f.xs2)) end,
}
insn{
  name  = "blt",
  asm   = "blt %xs1, %xs2, %imm",
  match = 0x00004063, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.br(f, core.signed(core.rd(f.xs1)) < core.signed(core.rd(f.xs2))) end,
}
insn{
  name  = "bge",
  asm   = "bge %xs1, %xs2, %imm",
  match = 0x00005063, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.br(f, core.signed(core.rd(f.xs1)) >= core.signed(core.rd(f.xs2))) end,
}
insn{
  name  = "bltu",
  asm   = "bltu %xs1, %xs2, %imm",
  match = 0x00006063, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.br(f, core.rd(f.xs1) < core.rd(f.xs2)) end,
}
insn{
  name  = "bgeu",
  asm   = "bgeu %xs1, %xs2, %imm",
  match = 0x00007063, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.br(f, core.rd(f.xs1) >= core.rd(f.xs2)) end,
}
insn{
  name  = "jal",
  asm   = "jal %xd, %imm",
  match = 0x0000006F, mask = 0x0000007F, jumps = true,
  vars  = {
    imm  = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.getpc() + 4); core.setpc(core.getpc() + f.imm) end,
}
insn{
  name  = "jalr",
  asm   = "jalr %xd, %imm(%xs1)",
  match = 0x00000067, mask = 0x0000707F, jumps = true,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local t = core.BAND(core.rd(f.xs1) + f.imm, core.BNOT(1))
    core.wr(f.xd, core.getpc() + 4)
    core.setpc(t)
  end,
}
insn{
  name  = "fence",
  asm   = "fence",
  match = 0x0000000F, mask = 0x0000007F,
  vars  = {},
  exec  = function(f) end,
}
insn{
  name  = "ecall",
  asm   = "ecall",
  match = 0x00000073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) core.raise(11) end,
}
insn{
  name  = "ebreak",
  asm   = "ebreak",
  match = 0x00100073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) core.raise(3) end,
}
insn{
  name  = "mret",
  asm   = "mret",
  match = 0x30200073, mask = 0xFFFFFFFF, jumps = true,
  vars  = {},
  exec  = function(f) core.mret() end,
}
insn{
  name  = "wfi",
  asm   = "wfi",
  match = 0x10500073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) core.wfi() end,
}
insn{
  name  = "csrrw",
  asm   = "csrrw %xd, %csr, %xs1",
  match = 0x00001073, mask = 0x0000707F,
  vars  = {
    csr  = {31,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local old = core.csr_read(f.csr)
    core.csr_write(f.csr, core.rd(f.xs1))
    core.wr(f.xd, old)
  end,
}
insn{
  name  = "csrrs",
  asm   = "csrrs %xd, %csr, %xs1",
  match = 0x00002073, mask = 0x0000707F,
  vars  = {
    csr  = {31,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local old = core.csr_read(f.csr)
    if f.xs1 ~= 0 then core.csr_write(f.csr, core.BOR(old, core.rd(f.xs1))) end
    core.wr(f.xd, old)
  end,
}
insn{
  name  = "csrrc",
  asm   = "csrrc %xd, %csr, %xs1",
  match = 0x00003073, mask = 0x0000707F,
  vars  = {
    csr  = {31,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local old = core.csr_read(f.csr)
    if f.xs1 ~= 0 then core.csr_write(f.csr, core.BAND(old, core.BNOT(core.rd(f.xs1)))) end
    core.wr(f.xd, old)
  end,
}
insn{
  name  = "csrrwi",
  asm   = "csrrwi %xd, %csr, %uimm",
  match = 0x00005073, mask = 0x0000707F,
  vars  = {
    csr  = {31,20},
    uimm = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local old = core.csr_read(f.csr)
    core.csr_write(f.csr, f.uimm)
    core.wr(f.xd, old)
  end,
}
insn{
  name  = "csrrsi",
  asm   = "csrrsi %xd, %csr, %uimm",
  match = 0x00006073, mask = 0x0000707F,
  vars  = {
    csr  = {31,20},
    uimm = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local old = core.csr_read(f.csr)
    if f.uimm ~= 0 then core.csr_write(f.csr, core.BOR(old, f.uimm)) end
    core.wr(f.xd, old)
  end,
}
insn{
  name  = "csrrci",
  asm   = "csrrci %xd, %csr, %uimm",
  match = 0x00007073, mask = 0x0000707F,
  vars  = {
    csr  = {31,20},
    uimm = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local old = core.csr_read(f.csr)
    if f.uimm ~= 0 then core.csr_write(f.csr, core.BAND(old, core.BNOT(f.uimm))) end
    core.wr(f.xd, old)
  end,
}
insn{
  name  = "c.addi4spn",
  asm   = "c.addi4spn %xdp, %imm",
  match = 0x00000000, mask = 0x0000E003, len = 16,
  vars  = { xdp = {4,2, add=8}, imm = {{10,7},{12,11},{5,5},{6,6}} },
  exec  = function(f) core.wr(f.xdp, core.rd(2) + core.LSHIFT(f.imm, 2)) end,
}
insn{
  name  = "c.lw",
  asm   = "c.lw %xdp, %imm(%xs1p)",
  match = 0x00004000, mask = 0x0000E003, len = 16,
  vars  = { xdp = {4,2, add=8}, xs1p = {9,7, add=8},
    imm = {{5,5},{12,10},{6,6}} },
  exec  = function(f) core.wr(f.xdp, core.mem_read(4, core.rd(f.xs1p) + core.LSHIFT(f.imm, 2))) end,
}
insn{
  name  = "c.sw",
  asm   = "c.sw %xs2p, %imm(%xs1p)",
  match = 0x0000C000, mask = 0x0000E003, len = 16,
  vars  = { xs2p = {4,2, add=8}, xs1p = {9,7, add=8},
    imm = {{5,5},{12,10},{6,6}} },
  exec  = function(f) core.mem_write(4, core.rd(f.xs1p) + core.LSHIFT(f.imm, 2), core.rd(f.xs2p)) end,
}
insn{
  name  = "c.addi",
  asm   = "c.addi %xd, %imm",
  match = 0x00000001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) core.wr(f.xd, core.rd(f.xd) + f.imm) end,
}
insn{
  name  = "c.jal",
  asm   = "c.jal %imm",
  match = 0x00002001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { imm = {{12,12},{8,8},{10,9},{6,6},{7,7},{2,2},{11,11},{5,3}, signed=true, shift=1} },
  exec  = function(f) core.wr(1, core.getpc() + 2); core.setpc(core.getpc() + f.imm) end,
}
insn{
  name  = "c.li",
  asm   = "c.li %xd, %imm",
  match = 0x00004001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) core.wr(f.xd, f.imm) end,
}
insn{
  name  = "c.addi16sp",
  asm   = "c.addi16sp sp, %imm",
  match = 0x00006101, mask = 0x0000EF83, len = 16,
  vars  = { b12={12,12}, b6={6,6}, b5={5,5}, b4={4,4}, b3={3,3}, b2={2,2},
    imm = {{12,12},{4,4},{3,3},{5,5},{2,2},{6,6}, signed=true, shift=4} },
  exec  = function(f)
    local n = core.BOR(core.BOR(core.BOR(core.BOR(core.BOR(core.LSHIFT(f.b12,5), core.LSHIFT(f.b4,4)),
              core.LSHIFT(f.b3,3)), core.LSHIFT(f.b5,2)), core.LSHIFT(f.b2,1)), f.b6)
    local imm = core.LSHIFT(n, 4)
    if core.BAND(imm, 0x200) ~= 0 then imm = core.BOR(imm, 0xFFFFFC00) end
    core.wr(2, core.rd(2) + imm)
  end,
}
insn{
  name  = "c.lui",
  asm   = "c.lui %xd, %imm",
  match = 0x00006001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) core.wr(f.xd, core.LSHIFT(f.imm, 12)) end,
}
insn{
  name  = "c.srli",
  asm   = "c.srli %xdp, %imm",
  match = 0x00008001, mask = 0x0000FC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}} },
  exec  = function(f) core.wr(f.xdp, core.RSHIFT(core.rd(f.xdp), f.imm)) end,
}
insn{
  name  = "c.srai",
  asm   = "c.srai %xdp, %imm",
  match = 0x00008401, mask = 0x0000FC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}} },
  exec  = function(f) core.wr(f.xdp, core.sra(core.rd(f.xdp), f.imm)) end,
}
insn{
  name  = "c.sub",
  asm   = "c.sub %xdp, %xs2p",
  match = 0x00008C01, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) core.wr(f.xdp, core.rd(f.xdp) - core.rd(f.xs2p)) end,
}
insn{
  name  = "c.xor",
  asm   = "c.xor %xdp, %xs2p",
  match = 0x00008C21, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) core.wr(f.xdp, core.BXOR(core.rd(f.xdp), core.rd(f.xs2p))) end,
}
insn{
  name  = "c.or",
  asm   = "c.or %xdp, %xs2p",
  match = 0x00008C41, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) core.wr(f.xdp, core.BOR(core.rd(f.xdp), core.rd(f.xs2p))) end,
}
insn{
  name  = "c.and",
  asm   = "c.and %xdp, %xs2p",
  match = 0x00008C61, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) core.wr(f.xdp, core.BAND(core.rd(f.xdp), core.rd(f.xs2p))) end,
}
insn{
  name  = "c.andi",
  asm   = "c.andi %xdp, %imm",
  match = 0x00008801, mask = 0x0000EC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) core.wr(f.xdp, core.BAND(core.rd(f.xdp), f.imm)) end,
}
insn{
  name  = "c.j",
  asm   = "c.j %imm",
  match = 0x0000A001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { imm = {{12,12},{8,8},{10,9},{6,6},{7,7},{2,2},{11,11},{5,3}, signed=true, shift=1} },
  exec  = function(f) core.setpc(core.getpc() + f.imm) end,
}
insn{
  name  = "c.beqz",
  asm   = "c.beqz %xs1p, %imm",
  match = 0x0000C001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { xs1p = {9,7, add=8},
    imm = {{12,12},{6,5},{2,2},{11,10},{4,3}, signed=true, shift=1} },
  exec  = function(f)
    if core.rd(f.xs1p) == 0 then core.setpc(core.getpc() + f.imm) else core.setpc(core.getpc() + 2) end
  end,
}
insn{
  name  = "c.bnez",
  asm   = "c.bnez %xs1p, %imm",
  match = 0x0000E001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { xs1p = {9,7, add=8},
    imm = {{12,12},{6,5},{2,2},{11,10},{4,3}, signed=true, shift=1} },
  exec  = function(f)
    if core.rd(f.xs1p) ~= 0 then core.setpc(core.getpc() + f.imm) else core.setpc(core.getpc() + 2) end
  end,
}
insn{
  name  = "c.slli",
  asm   = "c.slli %xd, %imm",
  match = 0x00000002, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}} },
  exec  = function(f) core.wr(f.xd, core.LSHIFT(core.rd(f.xd), f.imm)) end,
}
insn{
  name  = "c.lwsp",
  asm   = "c.lwsp %xd, %imm(sp)",
  match = 0x00004002, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{3,2},{12,12},{6,4}} },
  exec  = function(f) core.wr(f.xd, core.mem_read(4, core.rd(2) + core.LSHIFT(f.imm, 2))) end,
}
insn{
  name  = "c.jr",
  asm   = "c.jr %xs1",
  match = 0x00008002, mask = 0x0000F07F, len = 16, jumps = true,
  vars  = { xs1 = {11,7} },
  exec  = function(f) core.setpc(core.BAND(core.rd(f.xs1), core.BNOT(1))) end,
}
insn{
  name  = "c.jalr",
  asm   = "c.jalr %xs1",
  match = 0x00009002, mask = 0x0000F07F, len = 16, jumps = true,
  vars  = { xs1 = {11,7} },
  exec  = function(f)
    local t = core.BAND(core.rd(f.xs1), core.BNOT(1))
    core.wr(1, core.getpc() + 2)
    core.setpc(t)
  end,
}
insn{
  name  = "c.mv",
  asm   = "c.mv %xd, %xs2",
  match = 0x00008002, mask = 0x0000F003, len = 16,
  vars  = { xd = {11,7}, xs2 = {6,2} },
  exec  = function(f) core.wr(f.xd, core.rd(f.xs2)) end,
}
insn{
  name  = "c.add",
  asm   = "c.add %xd, %xs2",
  match = 0x00009002, mask = 0x0000F003, len = 16,
  vars  = { xd = {11,7}, xs2 = {6,2} },
  exec  = function(f) core.wr(f.xd, core.rd(f.xd) + core.rd(f.xs2)) end,
}
insn{
  name  = "c.swsp",
  asm   = "c.swsp %xs2, %imm(sp)",
  match = 0x0000C002, mask = 0x0000E003, len = 16,
  vars  = { xs2 = {6,2}, imm = {{8,7},{12,9}} },
  exec  = function(f) core.mem_write(4, core.rd(2) + core.LSHIFT(f.imm, 2), core.rd(f.xs2)) end,
}
