-- Copyright (C) weas.top team. All rights reserved.

-- ============================================================================
-- rv64imac kernel — RV64IMAC + F/D + Zicsr + system, self-contained
--
-- This file is purely the ISA declaration + instruction table.  Everything
-- else (the arithmetic/bit/FP helpers, the `insn` validator, and the whole
-- decode/step/disasm engine) lives in the shared module `cores/core.lua`
-- (loaded with `require("core")`; see `sim/src/helpers.rs`).  `isa{...}`
-- declares this ISA's parameters and installs the `core` helpers; the host then
-- calls `core.install()` to build the engine from the table below.
--
-- 64-bit values travel as Lua doubles when exactly representable and as FFI
-- int64 cdata otherwise; all arithmetic goes through the injected core helpers
-- so no 64-bit value is ever silently rounded.
--
-- Host access: instruction exec reaches everything through `core` only —
--   registers  core.rd / core.wr / core.frd / core.fwr
--   PC         core.getpc / core.setpc
--   memory     core.mem_read / core.mem_write / core.mem_write64 / core.mem_words64
--   CSR        core.csr_read / core.csr_write
--   actions    core.raise / core.mret / core.wfi; flag core.legacy
--   helpers    core.BAND / core.pack / core.BADD / core.mul / core.sext /
--              core.bit_band / ...
-- The raw host objects (X / FR / Mem / Csr / pc / set_pc / ...) are private to
-- `core.lua`; instruction scripts never reference them directly.
-- ============================================================================

require("core").isa{
  name       = "rv64imac",
  xlen       = 64,
  nreg       = 32,
  nhart      = 1,
  priv       = "M",
  abi        = "angel",
  extensions = { "I", "M", "A", "F", "D", "C", "Zicsr", "Sm" },
  csr        = { "machine" },
  reset_pc   = 0x00000000,
}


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
  exec  = function(f) core.wr(f.xd, core.BADD(core.rd(f.xs1), core.rd(f.xs2))) end,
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
  exec  = function(f) core.wr(f.xd, core.BSUB(core.rd(f.xs1), core.rd(f.xs2))) end,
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
  exec  = function(f) core.wr(f.xd, core.LSHIFT(core.rd(f.xs1), core.BAND(core.rd(f.xs2), 63))) end,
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
  exec  = function(f) core.wr(f.xd, core.SLT(core.rd(f.xs1), core.rd(f.xs2)) and 1 or 0) end,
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
  exec  = function(f) core.wr(f.xd, core.ULT(core.rd(f.xs1), core.rd(f.xs2)) and 1 or 0) end,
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
  exec  = function(f) core.wr(f.xd, core.RSHIFT(core.rd(f.xs1), core.BAND(core.rd(f.xs2), 63))) end,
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
  exec  = function(f) core.wr(f.xd, core.SRA(core.rd(f.xs1), core.BAND(core.rd(f.xs2), 63))) end,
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
  name  = "addi",
  asm   = "addi %xd, %xs1, %imm",
  match = 0x00000013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.BADD(core.rd(f.xs1), f.imm)) end,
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
  exec  = function(f) core.wr(f.xd, core.SLT(core.rd(f.xs1), f.imm) and 1 or 0) end,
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
  exec  = function(f) core.wr(f.xd, core.ULT(core.rd(f.xs1), f.imm) and 1 or 0) end,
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
  match = 0x00001013, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.LSHIFT(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "srli",
  asm   = "srli %xd, %xs1, %imm",
  match = 0x00005013, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.RSHIFT(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "srai",
  asm   = "srai %xd, %xs1, %imm",
  match = 0x40005013, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.SRA(core.rd(f.xs1), f.imm)) end,
}
insn{
  name  = "lui",
  asm   = "lui %xd, %imm",
  match = 0x00000037, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.LSHIFT(f.imm, 12))) end,
}
insn{
  name  = "auipc",
  asm   = "auipc %xd, %imm",
  match = 0x00000017, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.auipc_value(f.imm)) end,
}
insn{
  name  = "addw",
  asm   = "addw %xd, %xs1, %xs2",
  match = 0x0000003B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.BADD(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "subw",
  asm   = "subw %xd, %xs1, %xs2",
  match = 0x4000003B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.BSUB(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "sllw",
  asm   = "sllw %xd, %xs1, %xs2",
  match = 0x0000103B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.LSHIFT(core.sext32(core.rd(f.xs1)), core.BAND(core.rd(f.xs2), 31)))) end,
}
insn{
  name  = "srlw",
  asm   = "srlw %xd, %xs1, %xs2",
  match = 0x0000503B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    core.wr(f.xd, core.sext32(core.BAND(core.RSHIFT(core.BAND(core.rd(f.xs1), 0xFFFFFFFF), core.BAND(core.rd(f.xs2), 31)), 0xFFFFFFFF)))
  end,
}
insn{
  name  = "sraw",
  asm   = "sraw %xd, %xs1, %xs2",
  match = 0x4000503B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.SRA(core.sext32(core.rd(f.xs1)), core.BAND(core.rd(f.xs2), 31)))) end,
}
insn{
  name  = "addiw",
  asm   = "addiw %xd, %xs1, %imm",
  match = 0x0000001B, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.BADD(core.sext32(core.rd(f.xs1)), f.imm))) end,
}
insn{
  name  = "slliw",
  asm   = "slliw %xd, %xs1, %imm",
  match = 0x0000101B, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.LSHIFT(core.sext32(core.rd(f.xs1)), f.imm))) end,
}
insn{
  name  = "srliw",
  asm   = "srliw %xd, %xs1, %imm",
  match = 0x0000501B, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    core.wr(f.xd, core.sext32(core.BAND(core.RSHIFT(core.BAND(core.rd(f.xs1), 0xFFFFFFFF), f.imm), 0xFFFFFFFF)))
  end,
}
insn{
  name  = "sraiw",
  asm   = "sraiw %xd, %xs1, %imm",
  match = 0x4000501B, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.SRA(core.sext32(core.rd(f.xs1)), f.imm))) end,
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
  exec  = function(f) core.wr(f.xd, core.mul(core.rd(f.xs1), core.rd(f.xs2))) end,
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
  name  = "mulw",
  asm   = "mulw %xd, %xs1, %xs2",
  match = 0x0200003B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.mul(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "divw",
  asm   = "divw %xd, %xs1, %xs2",
  match = 0x0200403B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.idiv(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "divuw",
  asm   = "divuw %xd, %xs1, %xs2",
  match = 0x0200503B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.idivu(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "remw",
  asm   = "remw %xd, %xs1, %xs2",
  match = 0x0200603B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.irem(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "remuw",
  asm   = "remuw %xd, %xs1, %xs2",
  match = 0x0200703B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.sext32(core.iremu(core.sext32(core.rd(f.xs1)), core.sext32(core.rd(f.xs2))))) end,
}
insn{
  name  = "lr.w",
  asm   = "lr.w %xd, (%xs1)",
  match = 0x1000202F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.lr(f, 4) end,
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
  exec  = function(f) core.sc(f, 4) end,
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
  exec  = function(f) core.amo(f, 4, function(a, b) return b end) end,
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
  exec  = function(f) core.amo(f, 4, core.BADD) end,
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
  exec  = function(f) core.amo(f, 4, core.BXOR) end,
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
  exec  = function(f) core.amo(f, 4, core.BOR) end,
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
  exec  = function(f) core.amo(f, 4, core.BAND) end,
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
  exec  = function(f) core.amo(f, 4, function(a, b) return core.SLT(a, b) and a or b end) end,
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
  exec  = function(f) core.amo(f, 4, function(a, b) return core.SLT(a, b) and b or a end) end,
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
  exec  = function(f) core.amo(f, 4, function(a, b) return core.ULT(a, b) and a or b end) end,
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
  exec  = function(f) core.amo(f, 4, function(a, b) return core.ULT(a, b) and b or a end) end,
}
insn{
  name  = "lr.d",
  asm   = "lr.d %xd, (%xs1)",
  match = 0x1000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.lr(f, 8) end,
}
insn{
  name  = "sc.d",
  asm   = "sc.d %xd, %xs2, (%xs1)",
  match = 0x1800302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.sc(f, 8) end,
}
insn{
  name  = "amoswap.d",
  asm   = "amoswap.d %xd, %xs2, (%xs1)",
  match = 0x0800302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, function(a, b) return b end) end,
}
insn{
  name  = "amoadd.d",
  asm   = "amoadd.d %xd, %xs2, (%xs1)",
  match = 0x0000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, core.BADD) end,
}
insn{
  name  = "amoxor.d",
  asm   = "amoxor.d %xd, %xs2, (%xs1)",
  match = 0x2000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, core.BXOR) end,
}
insn{
  name  = "amoor.d",
  asm   = "amoor.d %xd, %xs2, (%xs1)",
  match = 0x4000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, core.BOR) end,
}
insn{
  name  = "amoand.d",
  asm   = "amoand.d %xd, %xs2, (%xs1)",
  match = 0x6000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, core.BAND) end,
}
insn{
  name  = "amomin.d",
  asm   = "amomin.d %xd, %xs2, (%xs1)",
  match = 0x8000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, function(a, b) return core.SLT(a, b) and a or b end) end,
}
insn{
  name  = "amomax.d",
  asm   = "amomax.d %xd, %xs2, (%xs1)",
  match = 0xA000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, function(a, b) return core.SLT(a, b) and b or a end) end,
}
insn{
  name  = "amominu.d",
  asm   = "amominu.d %xd, %xs2, (%xs1)",
  match = 0xC000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, function(a, b) return core.ULT(a, b) and a or b end) end,
}
insn{
  name  = "amomaxu.d",
  asm   = "amomaxu.d %xd, %xs2, (%xs1)",
  match = 0xE000302F, mask = 0xF800707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.amo(f, 8, function(a, b) return core.ULT(a, b) and b or a end) end,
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
  exec  = function(f) core.wr(f.xd, core.SEXT(core.mem_read(1, core.BADD(core.rd(f.xs1), f.imm)), 8)) end,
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
  exec  = function(f) core.wr(f.xd, core.SEXT(core.mem_read(2, core.BADD(core.rd(f.xs1), f.imm)), 16)) end,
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
  exec  = function(f) core.wr(f.xd, core.SEXT(core.mem_read(4, core.BADD(core.rd(f.xs1), f.imm)), 32)) end,
}
insn{
  name  = "ld",
  asm   = "ld %xd, %imm(%xs1)",
  match = 0x00003003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local lo, hi = core.mem_words64(core.BADD(core.rd(f.xs1), f.imm))
    core.wr(f.xd, core.bits.pack(lo, hi))
  end,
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
  exec  = function(f) core.wr(f.xd, core.mem_read(1, core.BADD(core.rd(f.xs1), f.imm))) end,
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
  exec  = function(f) core.wr(f.xd, core.mem_read(2, core.BADD(core.rd(f.xs1), f.imm))) end,
}
insn{
  name  = "lwu",
  asm   = "lwu %xd, %imm(%xs1)",
  match = 0x00006003, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.mem_read(4, core.BADD(core.rd(f.xs1), f.imm))) end,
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
  exec  = function(f) core.store_mem(1, core.BADD(core.rd(f.xs1), f.imm), core.rd(f.xs2)) end,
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
  exec  = function(f) core.store_mem(2, core.BADD(core.rd(f.xs1), f.imm), core.rd(f.xs2)) end,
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
  exec  = function(f) core.store_mem(4, core.BADD(core.rd(f.xs1), f.imm), core.rd(f.xs2)) end,
}
insn{
  name  = "sd",
  asm   = "sd %xs2, %imm(%xs1)",
  match = 0x00003023, mask = 0x0000707F,
  vars  = {
    imm  = {{31,25},{11,7}, signed=true},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f) core.store_mem(8, core.BADD(core.rd(f.xs1), f.imm), core.rd(f.xs2)) end,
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
  exec  = function(f) core.br(f, core.SLT(core.rd(f.xs1), core.rd(f.xs2))) end,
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
  exec  = function(f) core.br(f, not core.SLT(core.rd(f.xs1), core.rd(f.xs2))) end,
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
  exec  = function(f) core.br(f, core.ULT(core.rd(f.xs1), core.rd(f.xs2))) end,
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
  exec  = function(f) core.br(f, not core.ULT(core.rd(f.xs1), core.rd(f.xs2))) end,
}
insn{
  name  = "jal",
  asm   = "jal %xd, %imm",
  match = 0x0000006F, mask = 0x0000007F, jumps = true,
  vars  = {
    imm  = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.link_value()); core.setpc(core.jal_target(f.imm)) end,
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
    core.wr(f.xd, core.link_value())
    core.setpc(core.jalr_target(core.rd(f.xs1), f.imm))
  end,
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
    if f.xs1 ~= 0 then core.csr_write(f.csr, core.rd(f.xs1)) end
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
    if f.uimm ~= 0 then core.csr_write(f.csr, f.uimm) end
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
  name  = "fence",
  asm   = "fence",
  match = 0x0000000F, mask = 0x0000707F,
  vars  = {},
  exec  = function(f) end,
}
insn{
  name  = "fence.i",
  asm   = "fence.i",
  match = 0x0000100F, mask = 0x0000707F,
  vars  = {},
  exec  = function(f) end,
}
insn{
  name  = "ecall",
  asm   = "ecall",
  match = 0x00000073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) core.raise(core.legacy and 6 or 11) end,
}
insn{
  name  = "ebreak",
  asm   = "ebreak",
  match = 0x00100073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) core.raise(core.legacy and 3 or 2) end,
}
insn{
  name  = "sret",
  asm   = "sret",
  match = 0x80000073, mask = 0xFFFFFFFF, jumps = true,
  vars  = {},
  exec  = function(f) core.mret() end,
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
  name  = "fld",
  asm   = "fld %fxd, %imm(%xs1)",
  match = 0x00003007, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local lo, hi = core.mem_words64(core.BADD(core.rd(f.xs1), f.imm))
    core.fwr(f.xd, core.bits2d(lo, hi))
  end,
}
insn{
  name  = "flw",
  asm   = "flw %fxd, %imm(%xs1)",
  match = 0x00002007, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    core.fwr(f.xd, core.bits2f(core.BAND(core.mem_read(4, core.BADD(core.rd(f.xs1), f.imm)), 0xFFFFFFFF)))
  end,
}
insn{
  name  = "fsd",
  asm   = "fsd %fxs2, %imm(%xs1)",
  match = 0x00003027, mask = 0x0000707F,
  vars  = {
    imm  = {{31,25},{11,7}, signed=true},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f)
    local lo, hi = core.d2bits(core.frd(f.xs2))
    core.mem_write64(core.BADD(core.rd(f.xs1), f.imm), lo, hi)
  end,
}
insn{
  name  = "fsw",
  asm   = "fsw %fxs2, %imm(%xs1)",
  match = 0x00002027, mask = 0x0000707F,
  vars  = {
    imm  = {{31,25},{11,7}, signed=true},
    xs2  = {24,20},
    xs1  = {19,15},
  },
  exec  = function(f)
    core.mem_write(4, core.BADD(core.rd(f.xs1), f.imm), core.f2bits(core.frd(f.xs2)))
  end,
}
insn{
  name  = "fadd.s",
  asm   = "fadd.s %fxd, %fxs1, %fxs2",
  match = 0x00000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.f32(core.f32(core.frd(f.xs1)) + core.f32(core.frd(f.xs2)))) end,
}
insn{
  name  = "fadd.d",
  asm   = "fadd.d %fxd, %fxs1, %fxs2",
  match = 0x02000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.frd(f.xs1) + core.frd(f.xs2)) end,
}
insn{
  name  = "fsub.s",
  asm   = "fsub.s %fxd, %fxs1, %fxs2",
  match = 0x08000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.f32(core.f32(core.frd(f.xs1)) - core.f32(core.frd(f.xs2)))) end,
}
insn{
  name  = "fsub.d",
  asm   = "fsub.d %fxd, %fxs1, %fxs2",
  match = 0x0A000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.frd(f.xs1) - core.frd(f.xs2)) end,
}
insn{
  name  = "fmul.s",
  asm   = "fmul.s %fxd, %fxs1, %fxs2",
  match = 0x10000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.f32(core.f32(core.frd(f.xs1)) * core.f32(core.frd(f.xs2)))) end,
}
insn{
  name  = "fmul.d",
  asm   = "fmul.d %fxd, %fxs1, %fxs2",
  match = 0x12000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.frd(f.xs1) * core.frd(f.xs2)) end,
}
insn{
  name  = "fdiv.s",
  asm   = "fdiv.s %fxd, %fxs1, %fxs2",
  match = 0x18000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.f32(core.f32(core.frd(f.xs1)) / core.f32(core.frd(f.xs2)))) end,
}
insn{
  name  = "fdiv.d",
  asm   = "fdiv.d %fxd, %fxs1, %fxs2",
  match = 0x1A000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.frd(f.xs1) / core.frd(f.xs2)) end,
}
insn{
  name  = "fsqrt.s",
  asm   = "fsqrt.s %fxd, %fxs1",
  match = 0x58000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.f32(math.sqrt(core.f32(core.frd(f.xs1))))) end,
}
insn{
  name  = "fsqrt.d",
  asm   = "fsqrt.d %fxd, %fxs1",
  match = 0x5A000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, math.sqrt(core.frd(f.xs1))) end,
}
insn{
  name  = "fsgnj.s",
  asm   = "fsgnj.s %fxd, %fxs1, %fxs2",
  match = 0x20000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b = core.frd(f.xs1), core.frd(f.xs2)
    core.fwr(f.xd, core.fsign(b) and -math.abs(a) or math.abs(a))
  end,
}
insn{
  name  = "fsgnj.d",
  asm   = "fsgnj.d %fxd, %fxs1, %fxs2",
  match = 0x22000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b = core.frd(f.xs1), core.frd(f.xs2)
    core.fwr(f.xd, core.fsign(b) and -math.abs(a) or math.abs(a))
  end,
}
insn{
  name  = "fmin.s",
  asm   = "fmin.s %fxd, %fxs1, %fxs2",
  match = 0x28000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b = core.frd(f.xs1), core.frd(f.xs2)
    if a ~= a then core.fwr(f.xd, b) return end
    if b ~= b then core.fwr(f.xd, a) return end
    if a == 0 and b == 0 then
      core.fwr(f.xd, core.fsign(a) and a or b)
      return
    end
    core.fwr(f.xd, a < b and a or b)
  end,
}
insn{
  name  = "fmin.d",
  asm   = "fmin.d %fxd, %fxs1, %fxs2",
  match = 0x2A000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b = core.frd(f.xs1), core.frd(f.xs2)
    if a ~= a then core.fwr(f.xd, b) return end
    if b ~= b then core.fwr(f.xd, a) return end
    if a == 0 and b == 0 then
      core.fwr(f.xd, core.fsign(a) and a or b)
      return
    end
    core.fwr(f.xd, a < b and a or b)
  end,
}
insn{
  name  = "fcmp.s",
  asm   = "fcmp.s %fxd, %fxs1, %fxs2",
  match = 0xA0000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b = core.frd(f.xs1), core.frd(f.xs2)
    core.wr(f.xd, a <= b and 1 or 0)
  end,
}
insn{
  name  = "fcmp.d",
  asm   = "fcmp.d %fxd, %fxs1, %fxs2",
  match = 0xA2000053, mask = 0xFE00707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b = core.frd(f.xs1), core.frd(f.xs2)
    core.wr(f.xd, a <= b and 1 or 0)
  end,
}
insn{
  name  = "fcvt.s.d",
  asm   = "fcvt.s.d %fxd, %fxs1",
  match = 0x40100053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.f32(core.frd(f.xs1))) end,
}
insn{
  name  = "fcvt.d.s",
  asm   = "fcvt.d.s %fxd, %fxs1",
  match = 0x42000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.fwr(f.xd, core.frd(f.xs1)) end,
}
insn{
  name  = "fcvt.w.s",
  asm   = "fcvt.w.s %xd, %fxs1",
  match = 0xC0000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_w(core.f32(core.frd(f.xs1)))) end,
}
insn{
  name  = "fcvt.wu.s",
  asm   = "fcvt.wu.s %xd, %fxs1",
  match = 0xC0100053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_wu(core.f32(core.frd(f.xs1)))) end,
}
insn{
  name  = "fcvt.l.s",
  asm   = "fcvt.l.s %xd, %fxs1",
  match = 0xC0200053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_l(core.f32(core.frd(f.xs1)))) end,
}
insn{
  name  = "fcvt.lu.s",
  asm   = "fcvt.lu.s %xd, %fxs1",
  match = 0xC0300053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_lu(core.f32(core.frd(f.xs1)))) end,
}
insn{
  name  = "fcvt.w.d",
  asm   = "fcvt.w.d %xd, %fxs1",
  match = 0xC2000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_w(core.frd(f.xs1))) end,
}
insn{
  name  = "fcvt.wu.d",
  asm   = "fcvt.wu.d %xd, %fxs1",
  match = 0xC2100053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_wu(core.frd(f.xs1))) end,
}
insn{
  name  = "fcvt.l.d",
  asm   = "fcvt.l.d %xd, %fxs1",
  match = 0xC2200053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_l(core.frd(f.xs1))) end,
}
insn{
  name  = "fcvt.lu.d",
  asm   = "fcvt.lu.d %xd, %fxs1",
  match = 0xC2300053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.cvt_lu(core.frd(f.xs1))) end,
}
insn{
  name  = "fmv.x.w",
  asm   = "fmv.x.w %xd, %fxs1",
  match = 0xE0000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = core.fmvxw,
}
insn{
  name  = "fclass.s",
  asm   = "fclass.s %xd, %fxs1",
  match = 0xE0001053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.fclasss(core.frd(f.xs1))) end,
}
insn{
  name  = "fmv.x.d",
  asm   = "fmv.x.d %xd, %fxs1",
  match = 0xE2000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = core.fmvxd,
}
insn{
  name  = "fclass.d",
  asm   = "fclass.d %xd, %fxs1",
  match = 0xE2001053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) core.wr(f.xd, core.fclassd(core.frd(f.xs1))) end,
}
insn{
  name  = "fmv.w.x",
  asm   = "fmv.w.x %fxd, %xs1",
  match = 0xF0000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = core.fmvwx,
}
insn{
  name  = "fmv.d.x",
  asm   = "fmv.d.x %fxd, %xs1",
  match = 0xF2000053, mask = 0xFFF0707F,
  vars  = {
    rm   = {14,12},
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = core.fmvdx,
}
insn{
  name  = "fmadd.s",
  asm   = "fmadd.s %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x00000043, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.f32(core.frd(f.xs1)), core.f32(core.frd(f.xs2)), core.f32(core.frd(f.xs3))
    core.fwr(f.xd, core.f32(a * b + c))
  end,
}
insn{
  name  = "fmadd.d",
  asm   = "fmadd.d %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x02000043, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.frd(f.xs1), core.frd(f.xs2), core.frd(f.xs3)
    core.fwr(f.xd, a * b + c)
  end,
}
insn{
  name  = "fmsub.s",
  asm   = "fmsub.s %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x00000047, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.f32(core.frd(f.xs1)), core.f32(core.frd(f.xs2)), core.f32(core.frd(f.xs3))
    core.fwr(f.xd, core.f32(a * b - c))
  end,
}
insn{
  name  = "fmsub.d",
  asm   = "fmsub.d %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x02000047, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.frd(f.xs1), core.frd(f.xs2), core.frd(f.xs3)
    core.fwr(f.xd, a * b - c)
  end,
}
insn{
  name  = "fnmsub.s",
  asm   = "fnmsub.s %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x0000004B, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.f32(core.frd(f.xs1)), core.f32(core.frd(f.xs2)), core.f32(core.frd(f.xs3))
    core.fwr(f.xd, core.f32(-(a * b) + c))
  end,
}
insn{
  name  = "fnmsub.d",
  asm   = "fnmsub.d %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x0200004B, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.frd(f.xs1), core.frd(f.xs2), core.frd(f.xs3)
    core.fwr(f.xd, -(a * b) + c)
  end,
}
insn{
  name  = "fnmadd.s",
  asm   = "fnmadd.s %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x0000004F, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.f32(core.frd(f.xs1)), core.f32(core.frd(f.xs2)), core.f32(core.frd(f.xs3))
    core.fwr(f.xd, core.f32(-(a * b) - c))
  end,
}
insn{
  name  = "fnmadd.d",
  asm   = "fnmadd.d %fxd, %fxs1, %fxs2, %fxs3",
  match = 0x0200004F, mask = 0x0600007F,
  vars  = {
    xs3  = {31,27},
    xs2  = {24,20},
    xs1  = {19,15},
    rm   = {14,12},
    xd   = {11,7},
  },
  exec  = function(f)
    local a, b, c = core.frd(f.xs1), core.frd(f.xs2), core.frd(f.xs3)
    core.fwr(f.xd, -(a * b) - c)
  end,
}
