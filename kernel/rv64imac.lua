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
  extensions = { "I", "M", "A", "C", "Zicsr", "Sm" },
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
