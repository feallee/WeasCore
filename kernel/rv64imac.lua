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
  abi        = "angel",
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

local LEGACY = true

XLO, XHI = {}, {}

local function norm(v) return v end
local function sext32(v) return SEXT(v, 32) end
local function rd(i)
  if i == 0 then return 0 end
  if XLO[i] then return bits.pack(XLO[i], XHI[i]) end
  return norm(X[i])
end
local function wr(i, v)
  if i == 0 then return end
  X[i] = norm(v)
  XLO[i], XHI[i] = bits.lohi(v)
end

local function csr_read(n)
  local lo, hi = Csr:words64(n)
  return bits.pack(lo, hi)
end

local function csr_write(n, v)
  Csr:write(n, bits.tonum(v), bits.low32(v))
end

local reservation = nil
local function store_mem(width, addr, v)
  reservation = nil
  if width == 8 then
    local lo, hi = bits.lohi(v)
    Mem:write64(addr, lo, hi)
  else
    Mem:write(width, addr, bits.tonum(v))
  end
end

-- riscv-angel 的 RV64 实现把 PC 当作 32 位值做 LUI/AUIPC/JAL/JALR 运算，
-- 结果再符号扩展到 64 位；JALR 也不清除 bit0。
local function link_value()
  if LEGACY then return sext32(BADD(pc, 4)) end
  return BADD(pc, 4)
end
local function auipc_value(imm)
  local uimm = LSHIFT(imm, 12)
  if LEGACY then return sext32(BADD(BAND(pc, 0xFFFFF000), uimm)) end
  return BADD(pc, sext32(uimm))
end
local function jal_target(imm)
  if LEGACY then return sext32(BADD(BAND(pc, 0xFFFFFFFF), imm)) end
  return BADD(pc, imm)
end
local function jalr_target(rs1, imm)
  if LEGACY then return sext32(BADD(BAND(rs1, 0xFFFFFFFF), imm)) end
  return BAND(BADD(rs1, imm), BNOT(1))
end

function next_pc(len)
  if LEGACY then return sext32(BADD(pc, len)) end
  return BADD(pc, len)
end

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
  set_pc(cond and jal_target(f.imm) or next_pc(4))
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
  local ua, ub = bits.tonum(a), bits.tonum(b)
  if ua < 0 then ua = ua + 0x10000000000000000 end
  if ub < 0 then ub = ub + 0x10000000000000000 end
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
  exec=function(f) wr(f.xd, auipc_value(f.imm)) end,
}

-- ==== RV64I 32-bit word operations ============================================

regop("addw", 0x0000003B, function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("subw", 0x4000003B, function(f) wr(f.xd, sext32(BSUB(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end)
regop("sllw", 0x0000103B, function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end)
regop("srlw", 0x0000503B, function(f) wr(f.xd, sext32(BAND(RSHIFT(BAND(rd(f.xs1), 0xFFFFFFFF), BAND(rd(f.xs2), 31)), 0xFFFFFFFF))) end)
regop("sraw", 0x4000503B, function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end)

immop("addiw", 0x0000001B, 0x0000707F, function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), f.imm))) end)
immop("slliw", 0x0000101B, 0xFC00707F, function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), f.imm))) end)
immop("srliw", 0x0000501B, 0xFC00707F, function(f) wr(f.xd, sext32(BAND(RSHIFT(BAND(rd(f.xs1), 0xFFFFFFFF), f.imm), 0xFFFFFFFF))) end)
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

-- ==== A extension: atomic memory operations ====================================
-- riscv-angel 的早期启动代码用 amoor.d / amoand.d 维护位图，单 hart 下直接
-- 读-改-写即可；aq/rl 位忽略。
local AMO = { xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} }

local function amo(name, funct5, width, op)
  local f3 = width == 8 and 3 or 2
  local match = BOR(LSHIFT(funct5, 27), BOR(LSHIFT(f3, 12), 0x2F))
  local mask = BOR(0xF8000000, BOR(LSHIFT(7, 12), 0x7F))
  insn{
    name=name, match=match, mask=mask, vars=AMO,
    exec=function(f)
      local addr = rd(f.xs1)
      local old
      if width == 8 then
        local lo, hi = Mem:words64(addr)
        old = bits.pack(lo, hi)
      else
        old = Mem:read(width, addr, "load")
      end
      local b = rd(f.xs2)
      local a = old
      if width == 4 then a, b = SEXT(old, 32), sext32(b) end
      local new = op(a, b)
      if width == 4 then new = BAND(new, 0xFFFFFFFF) end
      store_mem(width, addr, new)
      wr(f.xd, width == 4 and SEXT(old, 32) or old)
    end,
  }
end

for _, width in ipairs({4, 8}) do
  local s = width == 8 and ".d" or ".w"
  amo("amoswap" .. s, 0x01, width, function(_, b) return b end)
  amo("amoadd"  .. s, 0x00, width, BADD)
  amo("amoxor"  .. s, 0x04, width, BXOR)
  amo("amoor"   .. s, 0x08, width, BOR)
  amo("amoand"  .. s, 0x0C, width, BAND)
  amo("amomin"  .. s, 0x10, width, function(a, b) return SLT(a, b) and a or b end)
  amo("amomax"  .. s, 0x14, width, function(a, b) return SLT(a, b) and b or a end)
  amo("amominu" .. s, 0x18, width, function(a, b) return ULT(a, b) and a or b end)
  amo("amomaxu" .. s, 0x1C, width, function(a, b) return ULT(a, b) and b or a end)
end

local function lr(name, funct5, width)
  local f3 = width == 8 and 3 or 2
  insn{
    name=name,
    match=BOR(LSHIFT(funct5, 27), BOR(LSHIFT(f3, 12), 0x2F)),
    mask=BOR(0xF8000000, BOR(LSHIFT(7, 12), 0x7F)),
    vars=AMO,
    exec=function(f)
      local addr = rd(f.xs1)
      reservation = addr
      local v
      if width == 8 then
        local lo, hi = Mem:words64(addr)
        v = bits.pack(lo, hi)
      else
        v = SEXT(Mem:read(width, addr, "load"), 32)
      end
      wr(f.xd, v)
    end,
  }
end

local function sc(name, funct5, width)
  local f3 = width == 8 and 3 or 2
  insn{
    name=name,
    match=BOR(LSHIFT(funct5, 27), BOR(LSHIFT(f3, 12), 0x2F)),
    mask=BOR(0xF8000000, BOR(LSHIFT(7, 12), 0x7F)),
    vars=AMO,
    exec=function(f)
      local addr = rd(f.xs1)
      if reservation ~= addr then
        wr(f.xd, 1)
        return
      end
      store_mem(width, addr, rd(f.xs2))
      reservation = nil
      wr(f.xd, 0)
    end,
  }
end

for _, width in ipairs({4, 8}) do
  local s = width == 8 and ".d" or ".w"
  lr("lr" .. s, 0x02, width)
  sc("sc" .. s, 0x03, width)
end

-- ==== loads / stores ==========================================================

local function load(name, match, width, signed)
  insn{
    name=name, match=match, mask=0x0000707F, vars=I,
    exec=function(f)
      local addr = BADD(rd(f.xs1), f.imm)
      if width == 8 then
        local lo, hi = Mem:words64(addr)
        wr(f.xd, bits.pack(lo, hi))
      else
        local v = Mem:read(width, addr)
        if signed then v = SEXT(v, width * 8) end
        wr(f.xd, v)
      end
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
    exec=function(f) store_mem(width, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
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
  exec=function(f) wr(f.xd, link_value()); set_pc(jal_target(f.imm)) end,
}
insn{
  name="jalr", match=0x00000067, mask=0x0000707F, vars=I, jumps=true,
  exec=function(f)
    wr(f.xd, link_value())
    set_pc(jalr_target(rd(f.xs1), f.imm))
  end,
}

-- ==== Zicsr ===================================================================

local function csrrr(name, match, write)
  insn{
    name=name, match=match, mask=0x0000707F, vars=CSR,
    exec=function(f)
      local old = csr_read(f.csr)
      if f.xs1 ~= 0 then csr_write(f.csr, write(old, rd(f.xs1))) end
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
      local old = csr_read(f.csr)
      if f.uimm ~= 0 then csr_write(f.csr, write(old, f.uimm)) end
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
insn{ name="ecall",   match=0x00000073, mask=0xFFFFFFFF, exec=function() raise(LEGACY and 6 or 11) end }
insn{ name="ebreak",  match=0x00100073, mask=0xFFFFFFFF, exec=function() raise(LEGACY and 3 or 2) end }
insn{ name="sret",    match=0x80000073, mask=0xFFFFFFFF, jumps=true, exec=function() mret() end }
insn{ name="mret",    match=0x30200073, mask=0xFFFFFFFF, jumps=true, exec=function() mret() end }
insn{ name="wfi",     match=0x10500073, mask=0xFFFFFFFF, exec=function() wfi() end }

reg.install_step()
