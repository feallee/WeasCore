-- ============================================================================
-- rv64imac kernel — RV64I/M + Zicsr + machine system instructions
--
-- Shares decode/registry/fetch with rv32imac.lua via kernel/common.lua.
-- State is injected by the Rust host: X / pc / Mem / Csr / raise / set_pc /
-- mret / wfi. This script holds no architectural state.
-- ============================================================================

profile{
  name       = "rv64imac",
  xlen       = 64,
  nreg       = 32,
  nhart      = 1,
  priv       = "M",
  extensions = { "I", "M", "A", "C", "Zicsr", "Sm" },
  csr        = { "machine" },
  reset_pc   = 0x00000000,
}

api_version("1.0")

local common = require("common")
local bits = common.bits64()

local BAND, BOR, BXOR, BNOT = bits.band, bits.bor, bits.bxor, bits.bnot
local BADD, BSUB = bits.add, bits.sub
local LSHIFT, RSHIFT, SRA = bits.lshift, bits.rshift, bits.sra
local SEXT = bits.sext
local SLT, ULT = bits.slt, bits.ult

local reg = common.registry(bits)
local insn = reg.insn
reg.install()

local function norm(v) return BADD(v, 0) end
local function sext32(v) return SEXT(v, 32) end
local function rd(i) return i == 0 and 0 or norm(X[i]) end
local function wr(i, v) if i ~= 0 then X[i] = norm(v) end end

local R  = { xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} }
local I  = { imm = {31,20, signed=true}, xs1 = {19,15}, xd = {11,7} }
local S  = { imm = {{31,25},{11,7}, signed=true}, xs2 = {24,20}, xs1 = {19,15} }
local Bf = { imm = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
             xs2 = {24,20}, xs1 = {19,15} }
local J  = { imm = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1}, xd = {11,7} }
local U  = { imm = {31,12}, xd = {11,7} }
local CSR  = { csr = {31,20}, xs1 = {19,15}, xd = {11,7} }
local CSRI = { csr = {31,20}, uimm = {19,15}, xd = {11,7} }

local function br(f, cond)
  set_pc(cond and BADD(pc, f.imm) or BADD(pc, 4))
end

local MIN64 = -0x8000000000000000

local function idiv(a, b)
  if b == 0 then return -1 end
  local sa, sb = bits.signed(a), bits.signed(b)
  if sa == MIN64 and sb == -1 then return MIN64 end
  local q = math.floor(sa / sb)
  if (sa % sb) ~= 0 and ((sa < 0) ~= (sb < 0)) then q = q + 1 end
  return norm(q)
end

local function idivu(a, b)
  if b == 0 then return -1 end
  local ua = a < 0 and a + 0x10000000000000000 or a
  local ub = b < 0 and b + 0x10000000000000000 or b
  return norm(math.floor(ua / ub))
end

local function irem(a, b)
  if b == 0 then return a end
  local sa, sb = bits.signed(a), bits.signed(b)
  if sa == MIN64 and sb == -1 then return 0 end
  return BSUB(a, bits.mul(idiv(a, b), b))
end

local function iremu(a, b)
  if b == 0 then return a end
  local ua = a < 0 and a + 0x10000000000000000 or a
  local ub = b < 0 and b + 0x10000000000000000 or b
  return norm(ua % ub)
end

-- ==== RV64I integer register/register =========================================

local function regop(name, match, exec)
  insn{ name=name, match=match, mask=0xFE00707F, vars=R, exec=exec }
end

regop("add",  0x00000033, function(f) wr(f.xd, BADD(rd(f.xs1), rd(f.xs2))) end)
regop("sub",  0x40000033, function(f) wr(f.xd, BSUB(rd(f.xs1), rd(f.xs2))) end)
regop("sll",  0x00001033, function(f) wr(f.xd, LSHIFT(rd(f.xs1), BAND(rd(f.xs2), 63))) end)
regop("slt",  0x00002033, function(f) wr(f.xd, SLT(rd(f.xs1), rd(f.xs2)) and 1 or 0) end)
regop("sltu", 0x00003033, function(f) wr(f.xd, ULT(rd(f.xs1), rd(f.xs2)) and 1 or 0) end)
regop("xor",  0x00004033, function(f) wr(f.xd, BXOR(rd(f.xs1), rd(f.xs2))) end)
regop("srl",  0x00005033, function(f) wr(f.xd, RSHIFT(rd(f.xs1), BAND(rd(f.xs2), 63))) end)
regop("sra",  0x40005033, function(f) wr(f.xd, SRA(rd(f.xs1), BAND(rd(f.xs2), 63))) end)
regop("or",   0x00006033, function(f) wr(f.xd, BOR(rd(f.xs1), rd(f.xs2))) end)
regop("and",  0x00007033, function(f) wr(f.xd, BAND(rd(f.xs1), rd(f.xs2))) end)

-- ==== RV64I integer register/immediate ========================================

local function immop(name, match, mask, exec)
  insn{ name=name, match=match, mask=mask, vars=I, exec=exec }
end

immop("addi",  0x00000013, 0x0000707F, function(f) wr(f.xd, BADD(rd(f.xs1), f.imm)) end)
immop("slti",  0x00002013, 0x0000707F, function(f) wr(f.xd, SLT(rd(f.xs1), f.imm) and 1 or 0) end)
immop("sltiu", 0x00003013, 0x0000707F, function(f) wr(f.xd, ULT(rd(f.xs1), f.imm) and 1 or 0) end)
immop("xori",  0x00004013, 0x0000707F, function(f) wr(f.xd, BXOR(rd(f.xs1), f.imm)) end)
immop("ori",   0x00006013, 0x0000707F, function(f) wr(f.xd, BOR(rd(f.xs1), f.imm)) end)
immop("andi",  0x00007013, 0x0000707F, function(f) wr(f.xd, BAND(rd(f.xs1), f.imm)) end)
immop("slli",  0x00001013, 0xFC00707F, function(f) wr(f.xd, LSHIFT(rd(f.xs1), f.imm)) end)
immop("srli",  0x00005013, 0xFC00707F, function(f) wr(f.xd, RSHIFT(rd(f.xs1), f.imm)) end)
immop("srai",  0x40005013, 0xFC00707F, function(f) wr(f.xd, SRA(rd(f.xs1), f.imm)) end)

-- ==== RV64I upper immediates ===================================================

insn{
  name="lui", match=0x00000037, mask=0x0000007F, vars=U,
  exec=function(f) wr(f.xd, sext32(LSHIFT(f.imm, 12))) end,
}
insn{
  name="auipc", match=0x00000017, mask=0x0000007F, vars=U,
  exec=function(f) wr(f.xd, BADD(pc, sext32(LSHIFT(f.imm, 12)))) end,
}

-- ==== RV64I 32-bit word operations ============================================

regop("addw", 0x0000003B, function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("subw", 0x4000003B, function(f) wr(f.xd, sext32(BSUB(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("sllw", 0x0000103B, function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end)
regop("srlw", 0x0000503B, function(f) wr(f.xd, sext32(RSHIFT(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end)
regop("sraw", 0x4000503B, function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end)

immop("addiw", 0x0000001B, 0x0000707F, function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), f.imm))) end)
immop("slliw", 0x0000101B, 0xFC00707F, function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), f.imm))) end)
immop("srliw", 0x0000501B, 0xFC00707F, function(f) wr(f.xd, sext32(RSHIFT(sext32(rd(f.xs1)), f.imm))) end)
immop("sraiw", 0x4000501B, 0xFC00707F, function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), f.imm))) end)

-- ==== M extension =============================================================

regop("mul",    0x02000033, function(f) wr(f.xd, bits.mul(rd(f.xs1), rd(f.xs2))) end)
regop("mulh",   0x02001033, function(f) wr(f.xd, bits.mulh(rd(f.xs1), rd(f.xs2))) end)
regop("mulhsu", 0x02002033, function(f) wr(f.xd, bits.mulhsu(rd(f.xs1), rd(f.xs2))) end)
regop("mulhu",  0x02003033, function(f) wr(f.xd, bits.mulhu(rd(f.xs1), rd(f.xs2))) end)
regop("div",    0x02004033, function(f) wr(f.xd, idiv(rd(f.xs1), rd(f.xs2))) end)
regop("divu",   0x02005033, function(f) wr(f.xd, idivu(rd(f.xs1), rd(f.xs2))) end)
regop("rem",    0x02006033, function(f) wr(f.xd, irem(rd(f.xs1), rd(f.xs2))) end)
regop("remu",   0x02007033, function(f) wr(f.xd, iremu(rd(f.xs1), rd(f.xs2))) end)
regop("mulw",   0x0200003B, function(f) wr(f.xd, sext32(bits.mul(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("divw",   0x0200403B, function(f) wr(f.xd, sext32(idiv(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("divuw",  0x0200503B, function(f) wr(f.xd, sext32(idivu(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("remw",   0x0200603B, function(f) wr(f.xd, sext32(irem(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("remuw",  0x0200703B, function(f) wr(f.xd, sext32(iremu(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)

-- ==== loads / stores ==========================================================

local function load(name, match, width, signed)
  insn{
    name=name, match=match, mask=0x0000707F, vars=I,
    exec=function(f)
      local v = Mem:read(width, BADD(rd(f.xs1), f.imm))
      if signed then v = SEXT(v, width * 8) end
      wr(f.xd, v)
    end,
  }
end

load("lb",  0x00000003, 1, true)
load("lh",  0x00001003, 2, true)
load("lw",  0x00002003, 4, true)
load("ld",  0x00003003, 8, false)
load("lbu", 0x00004003, 1, false)
load("lhu", 0x00005003, 2, false)
load("lwu", 0x00006003, 4, false)

local function store(name, match, width)
  insn{
    name=name, match=match, mask=0x0000707F, vars=S,
    exec=function(f) Mem:write(width, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
  }
end

store("sb", 0x00000023, 1)
store("sh", 0x00001023, 2)
store("sw", 0x00002023, 4)
store("sd", 0x00003023, 8)

-- ==== branches / jumps ========================================================

local function branch(name, match, cond)
  insn{
    name=name, match=match, mask=0x0000707F, vars=Bf, jumps=true,
    exec=function(f) br(f, cond(rd(f.xs1), rd(f.xs2))) end,
  }
end

branch("beq",  0x00000063, function(a, b) return a == b end)
branch("bne",  0x00001063, function(a, b) return a ~= b end)
branch("blt",  0x00004063, function(a, b) return SLT(a, b) end)
branch("bge",  0x00005063, function(a, b) return not SLT(a, b) end)
branch("bltu", 0x00006063, function(a, b) return ULT(a, b) end)
branch("bgeu", 0x00007063, function(a, b) return not ULT(a, b) end)

insn{
  name="jal", match=0x0000006F, mask=0x0000007F, vars=J, jumps=true,
  exec=function(f) wr(f.xd, BADD(pc, 4)); set_pc(BADD(pc, f.imm)) end,
}
insn{
  name="jalr", match=0x00000067, mask=0x0000707F, vars=I, jumps=true,
  exec=function(f)
    local t = BAND(BADD(rd(f.xs1), f.imm), BNOT(1))
    wr(f.xd, BADD(pc, 4))
    set_pc(t)
  end,
}

-- ==== Zicsr ===================================================================

local function csrrr(name, match, write)
  insn{
    name=name, match=match, mask=0x0000707F, vars=CSR,
    exec=function(f)
      local old = Csr:read(f.csr)
      if f.xs1 ~= 0 then Csr:write(f.csr, write(old, rd(f.xs1))) end
      wr(f.xd, old)
    end,
  }
end

csrrr("csrrw", 0x00001073, function(_, v) return v end)
csrrr("csrrs", 0x00002073, function(o, v) return BOR(o, v) end)
csrrr("csrrc", 0x00003073, function(o, v) return BAND(o, BNOT(v)) end)

local function csrimm(name, match, write)
  insn{
    name=name, match=match, mask=0x0000707F, vars=CSRI,
    exec=function(f)
      local old = Csr:read(f.csr)
      if f.uimm ~= 0 then Csr:write(f.csr, write(old, f.uimm)) end
      wr(f.xd, old)
    end,
  }
end

csrimm("csrrwi", 0x00005073, function(_, v) return v end)
csrimm("csrrsi", 0x00006073, function(o, v) return BOR(o, v) end)
csrimm("csrrci", 0x00007073, function(o, v) return BAND(o, BNOT(v)) end)

-- ==== system / fence ==========================================================

insn{ name="fence",   match=0x0000000F, mask=0x0000707F, exec=function() end }
insn{ name="fence.i", match=0x0000100F, mask=0x0000707F, exec=function() end }
insn{ name="ecall",   match=0x00000073, mask=0xFFFFFFFF, exec=function() raise(11) end }
insn{ name="ebreak",  match=0x00100073, mask=0xFFFFFFFF, exec=function() raise(2) end }
insn{ name="mret",    match=0x30200073, mask=0xFFFFFFFF, jumps=true, exec=function() mret() end }
insn{ name="wfi",     match=0x10500073, mask=0xFFFFFFFF, exec=function() wfi() end }

reg.install_step()
