-- ============================================================================
-- rv64imac kernel — instruction templates (RV64I/M/A + Zicsr + system)
--
-- One isa() call carrying the profile + insn{...} blocks only, same layout as
-- rv32imac.lua. Decode/execute machinery and all helpers live in common.lua;
-- state is injected by the Rust host (X / pc / Mem / Csr / raise / set_pc /
-- mret / wfi). xlen/abi in the profile decide the legacy 32-bit PC semantics.
--
-- ==== 指令增删改指南 ==== 见 rv32imac.lua 文件头。
-- ============================================================================

require("common").isa{
  name       = "rv64imac",
  xlen       = 64,
  nreg       = 32,
  nhart      = 1,
  priv       = "M",
  abi        = "angel",
  extensions = { "I", "M", "A", "C", "F", "D", "Zicsr", "Sm" },
  csr        = { "machine" },
  reset_pc   = 0x00000000,
}

-- ==== 整数 ALU（寄存器） ====================================================

insn{
  name  = "add",
  match = 0x00000033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, BADD(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "sub",
  match = 0x40000033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, BSUB(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "sll",
  match = 0x00001033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), BAND(rd(f.xs2), 63))) end,
}

insn{
  name  = "slt",
  match = 0x00002033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, SLT(rd(f.xs1), rd(f.xs2)) and 1 or 0) end,
}

insn{
  name  = "sltu",
  match = 0x00003033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, ULT(rd(f.xs1), rd(f.xs2)) and 1 or 0) end,
}

insn{
  name  = "xor",
  match = 0x00004033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, BXOR(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "srl",
  match = 0x00005033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), BAND(rd(f.xs2), 63))) end,
}

insn{
  name  = "sra",
  match = 0x40005033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, SRA(rd(f.xs1), BAND(rd(f.xs2), 63))) end,
}

insn{
  name  = "or",
  match = 0x00006033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, BOR(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "and",
  match = 0x00007033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, BAND(rd(f.xs1), rd(f.xs2))) end,
}

-- ==== 整数 ALU（立即数） ====================================================

insn{
  name  = "addi",
  match = 0x00000013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, BADD(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "slti",
  match = 0x00002013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, SLT(rd(f.xs1), f.imm) and 1 or 0) end,
}

insn{
  name  = "sltiu",
  match = 0x00003013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, ULT(rd(f.xs1), f.imm) and 1 or 0) end,
}

insn{
  name  = "xori",
  match = 0x00004013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, BXOR(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "ori",
  match = 0x00006013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, BOR(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "andi",
  match = 0x00007013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, BAND(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "slli",
  match = 0x00001013, mask = 0xFC00707F,
  vars  = I,
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "srli",
  match = 0x00005013, mask = 0xFC00707F,
  vars  = I,
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "srai",
  match = 0x40005013, mask = 0xFC00707F,
  vars  = I,
  exec  = function(f) wr(f.xd, SRA(rd(f.xs1), f.imm)) end,
}

-- ==== 高位立即数 ============================================================

insn{
  name  = "lui",
  match = 0x00000037, mask = 0x0000007F,
  vars  = U,
  exec  = function(f) wr(f.xd, sext32(LSHIFT(f.imm, 12))) end,
}

insn{
  name  = "auipc",
  match = 0x00000017, mask = 0x0000007F,
  vars  = U,
  exec  = function(f) wr(f.xd, auipc_value(f.imm)) end,
}

-- ==== 32 位字操作（W 后缀） =================================================

insn{
  name  = "addw",
  match = 0x0000003B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

insn{
  name  = "subw",
  match = 0x4000003B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(BSUB(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

insn{
  name  = "sllw",
  match = 0x0000103B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end,
}

insn{
  name  = "srlw",
  match = 0x0000503B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f)
    wr(f.xd, sext32(BAND(RSHIFT(BAND(rd(f.xs1), 0xFFFFFFFF), BAND(rd(f.xs2), 31)), 0xFFFFFFFF)))
  end,
}

insn{
  name  = "sraw",
  match = 0x4000503B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end,
}

insn{
  name  = "addiw",
  match = 0x0000001B, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), f.imm))) end,
}

insn{
  name  = "slliw",
  match = 0x0000101B, mask = 0xFC00707F,
  vars  = I,
  exec  = function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), f.imm))) end,
}

insn{
  name  = "srliw",
  match = 0x0000501B, mask = 0xFC00707F,
  vars  = I,
  exec  = function(f)
    wr(f.xd, sext32(BAND(RSHIFT(BAND(rd(f.xs1), 0xFFFFFFFF), f.imm), 0xFFFFFFFF)))
  end,
}

insn{
  name  = "sraiw",
  match = 0x4000501B, mask = 0xFC00707F,
  vars  = I,
  exec  = function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), f.imm))) end,
}

-- ==== M 扩展：乘除法 ========================================================

insn{
  name  = "mul",
  match = 0x02000033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, mul(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "mulh",
  match = 0x02001033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, mulh(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "mulhsu",
  match = 0x02002033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, mulhsu(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "mulhu",
  match = 0x02003033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, mulhu(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "div",
  match = 0x02004033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, idiv(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "divu",
  match = 0x02005033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, idivu(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "rem",
  match = 0x02006033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, irem(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "remu",
  match = 0x02007033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, iremu(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "mulw",
  match = 0x0200003B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(mul(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

insn{
  name  = "divw",
  match = 0x0200403B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(idiv(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

insn{
  name  = "divuw",
  match = 0x0200503B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(idivu(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

insn{
  name  = "remw",
  match = 0x0200603B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(irem(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

insn{
  name  = "remuw",
  match = 0x0200703B, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sext32(iremu(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
}

-- ==== A 扩展：原子指令（单 hart 下 read-modify-write 天然原子） ============

insn{
  name  = "lr.w",
  match = 0x1000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) lr(f, 4) end,
}

insn{
  name  = "sc.w",
  match = 0x1800202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) sc(f, 4) end,
}

insn{
  name  = "amoswap.w",
  match = 0x0800202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, function(a, b) return b end) end,
}

insn{
  name  = "amoadd.w",
  match = 0x0000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, BADD) end,
}

insn{
  name  = "amoxor.w",
  match = 0x2000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, BXOR) end,
}

insn{
  name  = "amoor.w",
  match = 0x4000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, BOR) end,
}

insn{
  name  = "amoand.w",
  match = 0x6000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, BAND) end,
}

insn{
  name  = "amomin.w",
  match = 0x8000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, function(a, b) return SLT(a, b) and a or b end) end,
}

insn{
  name  = "amomax.w",
  match = 0xA000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, function(a, b) return SLT(a, b) and b or a end) end,
}

insn{
  name  = "amominu.w",
  match = 0xC000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, function(a, b) return ULT(a, b) and a or b end) end,
}

insn{
  name  = "amomaxu.w",
  match = 0xE000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 4, function(a, b) return ULT(a, b) and b or a end) end,
}

insn{
  name  = "lr.d",
  match = 0x1000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) lr(f, 8) end,
}

insn{
  name  = "sc.d",
  match = 0x1800302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) sc(f, 8) end,
}

insn{
  name  = "amoswap.d",
  match = 0x0800302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, function(a, b) return b end) end,
}

insn{
  name  = "amoadd.d",
  match = 0x0000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, BADD) end,
}

insn{
  name  = "amoxor.d",
  match = 0x2000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, BXOR) end,
}

insn{
  name  = "amoor.d",
  match = 0x4000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, BOR) end,
}

insn{
  name  = "amoand.d",
  match = 0x6000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, BAND) end,
}

insn{
  name  = "amomin.d",
  match = 0x8000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, function(a, b) return SLT(a, b) and a or b end) end,
}

insn{
  name  = "amomax.d",
  match = 0xA000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, function(a, b) return SLT(a, b) and b or a end) end,
}

insn{
  name  = "amominu.d",
  match = 0xC000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, function(a, b) return ULT(a, b) and a or b end) end,
}

insn{
  name  = "amomaxu.d",
  match = 0xE000302F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, 8, function(a, b) return ULT(a, b) and b or a end) end,
}

-- ==== load ==================================================================

insn{
  name  = "lb",
  match = 0x00000003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, SEXT(Mem:read(1, BADD(rd(f.xs1), f.imm)), 8)) end,
}

insn{
  name  = "lh",
  match = 0x00001003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, SEXT(Mem:read(2, BADD(rd(f.xs1), f.imm)), 16)) end,
}

insn{
  name  = "lw",
  match = 0x00002003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, SEXT(Mem:read(4, BADD(rd(f.xs1), f.imm)), 32)) end,
}

insn{
  name  = "ld",
  match = 0x00003003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f)
    local lo, hi = Mem:words64(BADD(rd(f.xs1), f.imm))
    wr(f.xd, bits.pack(lo, hi))
  end,
}

insn{
  name  = "lbu",
  match = 0x00004003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, Mem:read(1, BADD(rd(f.xs1), f.imm))) end,
}

insn{
  name  = "lhu",
  match = 0x00005003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, Mem:read(2, BADD(rd(f.xs1), f.imm))) end,
}

insn{
  name  = "lwu",
  match = 0x00006003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, Mem:read(4, BADD(rd(f.xs1), f.imm))) end,
}

-- ==== store =================================================================

insn{
  name  = "sb",
  match = 0x00000023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) store_mem(1, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
}

insn{
  name  = "sh",
  match = 0x00001023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) store_mem(2, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
}

insn{
  name  = "sw",
  match = 0x00002023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) store_mem(4, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
}

insn{
  name  = "sd",
  match = 0x00003023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) store_mem(8, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
}

-- ==== branch ================================================================

insn{
  name  = "beq",
  match = 0x00000063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, rd(f.xs1) == rd(f.xs2)) end,
}

insn{
  name  = "bne",
  match = 0x00001063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, rd(f.xs1) ~= rd(f.xs2)) end,
}

insn{
  name  = "blt",
  match = 0x00004063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, SLT(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "bge",
  match = 0x00005063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, not SLT(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "bltu",
  match = 0x00006063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, ULT(rd(f.xs1), rd(f.xs2))) end,
}

insn{
  name  = "bgeu",
  match = 0x00007063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, not ULT(rd(f.xs1), rd(f.xs2))) end,
}

-- ==== jump ==================================================================

insn{
  name  = "jal",
  match = 0x0000006F, mask = 0x0000007F, jumps = true,
  vars  = J,
  exec  = function(f) wr(f.xd, link_value()); set_pc(jal_target(f.imm)) end,
}

insn{
  name  = "jalr",
  match = 0x00000067, mask = 0x0000707F, jumps = true,
  vars  = I,
  exec  = function(f)
    wr(f.xd, link_value())
    set_pc(jalr_target(rd(f.xs1), f.imm))
  end,
}

-- ==== Zicsr =================================================================

insn{
  name  = "csrrw",
  match = 0x00001073, mask = 0x0000707F,
  vars  = CSR,
  exec  = function(f)
    local old = csr_read(f.csr)
    if f.xs1 ~= 0 then csr_write(f.csr, rd(f.xs1)) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrs",
  match = 0x00002073, mask = 0x0000707F,
  vars  = CSR,
  exec  = function(f)
    local old = csr_read(f.csr)
    if f.xs1 ~= 0 then csr_write(f.csr, BOR(old, rd(f.xs1))) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrc",
  match = 0x00003073, mask = 0x0000707F,
  vars  = CSR,
  exec  = function(f)
    local old = csr_read(f.csr)
    if f.xs1 ~= 0 then csr_write(f.csr, BAND(old, BNOT(rd(f.xs1)))) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrwi",
  match = 0x00005073, mask = 0x0000707F,
  vars  = CSRI,
  exec  = function(f)
    local old = csr_read(f.csr)
    if f.uimm ~= 0 then csr_write(f.csr, f.uimm) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrsi",
  match = 0x00006073, mask = 0x0000707F,
  vars  = CSRI,
  exec  = function(f)
    local old = csr_read(f.csr)
    if f.uimm ~= 0 then csr_write(f.csr, BOR(old, f.uimm)) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrci",
  match = 0x00007073, mask = 0x0000707F,
  vars  = CSRI,
  exec  = function(f)
    local old = csr_read(f.csr)
    if f.uimm ~= 0 then csr_write(f.csr, BAND(old, BNOT(f.uimm))) end
    wr(f.xd, old)
  end,
}

-- ==== fence / system ========================================================

insn{
  name  = "fence",
  match = 0x0000000F, mask = 0x0000707F,
  vars  = nil,
  exec  = function(f) end,
}

insn{
  name  = "fence.i",
  match = 0x0000100F, mask = 0x0000707F,
  vars  = nil,
  exec  = function(f) end,
}

insn{
  name  = "ecall",
  match = 0x00000073, mask = 0xFFFFFFFF,
  vars  = nil,
  exec  = function(f) raise(LEGACY and 6 or 11) end,
}

insn{
  name  = "ebreak",
  match = 0x00100073, mask = 0xFFFFFFFF,
  vars  = nil,
  exec  = function(f) raise(LEGACY and 3 or 2) end,
}

insn{
  name  = "sret",
  match = 0x80000073, mask = 0xFFFFFFFF, jumps = true,
  vars  = nil,
  exec  = function(f) mret() end,
}

insn{
  name  = "mret",
  match = 0x30200073, mask = 0xFFFFFFFF, jumps = true,
  vars  = nil,
  exec  = function(f) mret() end,
}

insn{
  name  = "wfi",
  match = 0x10500073, mask = 0xFFFFFFFF,
  vars  = nil,
  exec  = function(f) wfi() end,
}

-- ==== 浮点 F/D（Lua double 软实现） =========================================
-- 浮点寄存器放在 _G.FR（Lua number/double）；单精度指令用 f32() 回舍。
-- 舍入模式固定 RNE，fcsr 只保存数值，不产生异常标志。

local FP  = { rm = {14,12}, xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} }
local FPS = { imm = {{31,25},{11,7}, signed=true}, xs2 = {24,20}, xs1 = {19,15} }
local FM4 = { xs3 = {31,27}, xs2 = {24,20}, xs1 = {19,15}, rm = {14,12}, xd = {11,7} }

-- fnidx: 整型寄存器 <-> 浮点寄存器
local function fmvxw(f)
  local w = f2bits(frd(f.xs1))
  wr(f.xd, w >= 0x80000000 and w - 0x100000000 or w)
end

local function fmvxd(f)
  local lo, hi = d2bits(frd(f.xs1))
  wr(f.xd, bits.pack(lo, hi))
end

local function fmvwx(f) fwr(f.xd, bits2f(BAND(rd(f.xs1), 0xFFFFFFFF))) end

local function fmvdx(f)
  local lo, hi = bits.lohi(rd(f.xs1))
  fwr(f.xd, bits2d(lo, hi))
end

local function fsgn(f)
  local a, b = frd(f.xs1), frd(f.xs2)
  local mag = math.abs(a)
  local neg
  if f.rm == 0 then neg = fsign(b)
  elseif f.rm == 1 then neg = not fsign(b)
  elseif f.rm == 2 then neg = fsign(a) ~= fsign(b)
  else return raise(2) end
  fwr(f.xd, neg and -mag or mag)
end

local function fminmax(f, want_max)
  local a, b = frd(f.xs1), frd(f.xs2)
  if a ~= a then fwr(f.xd, b) return end
  if b ~= b then fwr(f.xd, a) return end
  if a == 0 and b == 0 then
    -- 0 的符号位：min 取负零，max 取正零
    if want_max then fwr(f.xd, fsign(a) and b or a)
    else fwr(f.xd, fsign(a) and a or b) end
    return
  end
  if want_max then fwr(f.xd, a > b and a or b) else fwr(f.xd, a < b and a or b) end
end

local function fcmp(f)
  local a, b = frd(f.xs1), frd(f.xs2)
  local r
  if f.rm == 2 then r = a == b
  elseif f.rm == 1 then r = a < b
  elseif f.rm == 0 then r = a <= b
  else return raise(2) end
  wr(f.xd, r and 1 or 0)
end

local I32MIN, I32MAX, U32MAX = -0x80000000, 0x7FFFFFFF, 0xFFFFFFFF
local I64MAX = bits.pack(0xFFFFFFFF, 0x7FFFFFFF)
local TWO63 = 9223372036854775808.0

local function rne(x)
  local r = math.floor(x)
  local d = x - r
  if d > 0.5 then return r + 1 end
  if d == 0.5 and (r % 2) ~= 0 then return r + 1 end
  return r
end

local function cvt_w(x)
  if x ~= x then return I32MAX end
  if x <= I32MIN then return I32MIN end
  if x >= I32MAX then return I32MAX end
  return rne(x)
end

local function cvt_wu(x)
  if x ~= x or x <= 0 then return 0 end
  if x >= U32MAX then return U32MAX end
  return rne(x)
end

local function cvt_l(x)
  if x ~= x then return I64MAX end
  if x <= -TWO63 then return -TWO63 end
  if x >= TWO63 then return I64MAX end
  return rne(x)
end

local function cvt_lu(x)
  if x ~= x or x <= 0 then return 0 end
  if x >= TWO63 * 2 then return -1 end
  return rne(x)
end

local function fclassbits(neg, exp, frac, maxexp)
  if exp == maxexp then
    if frac then return 512 end              -- qNaN
    return neg and 1 or 128                  -- -inf / +inf
  end
  if exp == 0 then
    if frac then return neg and 4 or 32 end  -- 次正规数
    return neg and 8 or 16                   -- -0 / +0
  end
  return neg and 2 or 64
end

local function fclassd(x)
  local lo, hi = d2bits(x)
  return fclassbits(hi >= 0x80000000, BAND(RSHIFT(hi, 20), 0x7FF),
    BAND(hi, 0xFFFFF) ~= 0 or lo ~= 0, 0x7FF)
end

local function fclasss(x)
  local w = f2bits(x)
  return fclassbits(w >= 0x80000000, BAND(RSHIFT(w, 23), 0xFF),
    BAND(w, 0x7FFFFF) ~= 0, 0xFF)
end

local function ffma(f, negmul, negadd, single)
  local a, b, c = frd(f.xs1), frd(f.xs2), frd(f.xs3)
  if single then a, b, c = f32(a), f32(b), f32(c) end
  local r = a * b
  if negmul then r = -r end
  if negadd then r = r - c else r = r + c end
  if single then r = f32(r) end
  fwr(f.xd, r)
end

-- 载入 / 存储
insn{
  name  = "fld", match = 0x00003007, mask = 0x0000707F, vars = I,
  exec  = function(f)
    local lo, hi = Mem:words64(BADD(rd(f.xs1), f.imm))
    fwr(f.xd, bits2d(lo, hi))
  end,
}

insn{
  name  = "flw", match = 0x00002007, mask = 0x0000707F, vars = I,
  exec  = function(f)
    fwr(f.xd, bits2f(BAND(Mem:read(4, BADD(rd(f.xs1), f.imm)), 0xFFFFFFFF)))
  end,
}

insn{
  name  = "fsd", match = 0x00003027, mask = 0x0000707F, vars = S,
  exec  = function(f)
    local lo, hi = d2bits(frd(f.xs2))
    Mem:write64(BADD(rd(f.xs1), f.imm), lo, hi)
  end,
}

insn{
  name  = "fsw", match = 0x00002027, mask = 0x0000707F, vars = S,
  exec  = function(f)
    Mem:write(4, BADD(rd(f.xs1), f.imm), f2bits(frd(f.xs2)))
  end,
}

-- 算术
insn{
  name  = "fadd.s", match = 0x00000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) + f32(frd(f.xs2)))) end,
}

insn{
  name  = "fadd.d", match = 0x02000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, frd(f.xs1) + frd(f.xs2)) end,
}

insn{
  name  = "fsub.s", match = 0x08000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) - f32(frd(f.xs2)))) end,
}

insn{
  name  = "fsub.d", match = 0x0A000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, frd(f.xs1) - frd(f.xs2)) end,
}

insn{
  name  = "fmul.s", match = 0x10000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) * f32(frd(f.xs2)))) end,
}

insn{
  name  = "fmul.d", match = 0x12000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, frd(f.xs1) * frd(f.xs2)) end,
}

insn{
  name  = "fdiv.s", match = 0x18000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) / f32(frd(f.xs2)))) end,
}

insn{
  name  = "fdiv.d", match = 0x1A000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fwr(f.xd, frd(f.xs1) / frd(f.xs2)) end,
}

insn{
  name  = "fsqrt.s", match = 0x58000053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) fwr(f.xd, f32(math.sqrt(f32(frd(f.xs1))))) end,
}

insn{
  name  = "fsqrt.d", match = 0x5A000053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) fwr(f.xd, math.sqrt(frd(f.xs1))) end,
}

-- 符号注入 / 最小最大 / 比较
insn{
  name  = "fsgnj.s", match = 0x20000053, mask = 0xFE00707F, vars = FP,
  exec  = fsgn,
}

insn{
  name  = "fsgnj.d", match = 0x22000053, mask = 0xFE00707F, vars = FP,
  exec  = fsgn,
}

insn{
  name  = "fmin.s", match = 0x28000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fminmax(f, f.rm == 1) end,
}

insn{
  name  = "fmin.d", match = 0x2A000053, mask = 0xFE00707F, vars = FP,
  exec  = function(f) fminmax(f, f.rm == 1) end,
}

insn{
  name  = "fcmp.s", match = 0xA0000053, mask = 0xFE00707F, vars = FP,
  exec  = fcmp,
}

insn{
  name  = "fcmp.d", match = 0xA2000053, mask = 0xFE00707F, vars = FP,
  exec  = fcmp,
}

-- 转换 / 移动 / 分类
insn{
  name  = "fcvt.s.d", match = 0x40100053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) fwr(f.xd, f32(frd(f.xs1))) end,
}

insn{
  name  = "fcvt.d.s", match = 0x42000053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) fwr(f.xd, frd(f.xs1)) end,
}

insn{
  name  = "fcvt.w.s", match = 0xC0000053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_w(f32(frd(f.xs1)))) end,
}

insn{
  name  = "fcvt.wu.s", match = 0xC0100053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_wu(f32(frd(f.xs1)))) end,
}

insn{
  name  = "fcvt.l.s", match = 0xC0200053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_l(f32(frd(f.xs1)))) end,
}

insn{
  name  = "fcvt.lu.s", match = 0xC0300053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_lu(f32(frd(f.xs1)))) end,
}

insn{
  name  = "fcvt.w.d", match = 0xC2000053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_w(frd(f.xs1))) end,
}

insn{
  name  = "fcvt.wu.d", match = 0xC2100053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_wu(frd(f.xs1))) end,
}

insn{
  name  = "fcvt.l.d", match = 0xC2200053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_l(frd(f.xs1))) end,
}

insn{
  name  = "fcvt.lu.d", match = 0xC2300053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, cvt_lu(frd(f.xs1))) end,
}

insn{
  name  = "fmv.x.w", match = 0xE0000053, mask = 0xFFF0707F, vars = FP,
  exec  = fmvxw,
}

insn{
  name  = "fclass.s", match = 0xE0001053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, fclasss(frd(f.xs1))) end,
}

insn{
  name  = "fmv.x.d", match = 0xE2000053, mask = 0xFFF0707F, vars = FP,
  exec  = fmvxd,
}

insn{
  name  = "fclass.d", match = 0xE2001053, mask = 0xFFF0707F, vars = FP,
  exec  = function(f) wr(f.xd, fclassd(frd(f.xs1))) end,
}

insn{
  name  = "fmv.w.x", match = 0xF0000053, mask = 0xFFF0707F, vars = FP,
  exec  = fmvwx,
}

insn{
  name  = "fmv.d.x", match = 0xF2000053, mask = 0xFFF0707F, vars = FP,
  exec  = fmvdx,
}

-- 融合乘加
insn{
  name  = "fmadd.s", match = 0x00000043, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, false, false, true) end,
}

insn{
  name  = "fmadd.d", match = 0x02000043, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, false, false, false) end,
}

insn{
  name  = "fmsub.s", match = 0x00000047, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, false, true, true) end,
}

insn{
  name  = "fmsub.d", match = 0x02000047, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, false, true, false) end,
}

insn{
  name  = "fnmsub.s", match = 0x0000004B, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, true, false, true) end,
}

insn{
  name  = "fnmsub.d", match = 0x0200004B, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, true, false, false) end,
}

insn{
  name  = "fnmadd.s", match = 0x0000004F, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, true, true, true) end,
}

insn{
  name  = "fnmadd.d", match = 0x0200004F, mask = 0x0600007F, vars = FM4,
  exec  = function(f) ffma(f, true, true, false) end,
}
