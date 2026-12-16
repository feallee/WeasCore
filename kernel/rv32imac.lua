-- ============================================================================
-- rv32imac kernel — RV32IMAC + Zicsr + system, self-contained
--
-- This file declares its profile, its instruction table and step().  There is
-- no shared module: every helper used by exec is defined here, on top of the
-- host-provided objects X / FR / Mem / Csr and the functions raise / set_pc /
-- mret / wfi.  Integer bit ops use LuaJIT's `bit.*`.
--
-- Host API used here:
--   X:read(i)     -> lo, hi (32-bit halves; RV32 uses lo)
--   X:write(i, lo[, hi])
--   Mem:read(w,a) / write(w,a,v) / fetch(pc)
--   Csr:read(n) / write(n, lo[, hi])
--   raise(cause) / set_pc(target) / mret() / wfi()
--   profile(t)    called once below with this ISA's parameters
--
-- ==== 指令增删改指南 ====
--   增加：复制任一 insn{...} 块，改 name / asm / match / mask / vars / exec 六项。
--   删除：整块删掉，无其他引用。
--   修改：只改该块内字段；加载期自动校验重复名 / 重复编码 / 位越界。
--   vars：每条指令显式内联字段定义（位段），不引用共享字段组。
--   asm ：反汇编模板；%字段 对应 vars 字段名，x 开头输出 xN，前置 f 输出 fN。
-- ============================================================================

profile{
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
-- Instruction behaviour helpers (RV32).  All arithmetic is exact 32-bit.
-- ---------------------------------------------------------------------------
-- LuaJIT bit.* returns signed int32; wrap to unsigned [0, 2^32) so values
-- compare equal to the positive `match`/`mask` literals in the table.
local function ub(x) return x >= 0 and x or x + 0x100000000 end
local band, bor, bxor = function(a, b, ...) return ub(bit.band(a, b, ...)) end,
                       function(a, b, ...) return ub(bit.bor(a, b, ...)) end,
                       function(a, b, ...) return ub(bit.bxor(a, b, ...)) end
local bnot = function(a) return ub(bit.bnot(a)) end
local lshift = function(a, n) return ub(bit.lshift(a, n)) end
local rshift = function(a, n) return ub(bit.rshift(a, n)) end

local BAND, BOR, BXOR, BNOT = band, bor, bxor, bnot
local LSHIFT, RSHIFT = lshift, rshift

local MASK = 0xFFFFFFFF
local SIGN = 0x80000000

-- Register access through host methods.  X:read returns (lo, hi); RV32 uses lo.
local function rd(i) if i == 0 then return 0 end local lo = X:read(i) return lo end
local function wr(i, v) X:write(i, band(v, MASK)) end

local function sext(v, bits)
  local m = lshift(1, bits - 1)
  v = band(v, lshift(1, bits) - 1)
  if band(v, m) ~= 0 then v = bor(v, bnot(lshift(1, bits) - 1)) end
  return band(v, MASK)
end
local function signed(v) return band(v, SIGN) ~= 0 and (v - 0x100000000) or v end
local function sra(v, n)
  n = band(n, 31)
  if n == 0 then return band(v, MASK) end
  if band(v, SIGN) ~= 0 then return band(bor(rshift(v, n), lshift(MASK, 32 - n)), MASK) end
  return band(rshift(v, n), MASK)
end

local function mul32(a, b)
  local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
  local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
  local mid = (a1 * b0 + a0 * b1) % 0x10000
  return band(a0 * b0 + mid * 0x10000, MASK)
end
local function mulhu(a, b)
  local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
  local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
  local p00, p01, p10, p11 = a0 * b0, a0 * b1, a1 * b0, a1 * b1
  local mid = math.floor(p00 / 0x10000) + (p01 % 0x10000) + (p10 % 0x10000)
  return band(p11 + math.floor(p01 / 0x10000) + math.floor(p10 / 0x10000)
    + math.floor(mid / 0x10000), MASK)
end
local function mulh(a, b)
  local hi = mulhu(a, b)
  if signed(a) < 0 then hi = band(hi - b, MASK) end
  if signed(b) < 0 then hi = band(hi - a, MASK) end
  return hi
end
local function mulhsu(a, b)
  local hi = mulhu(a, b)
  if signed(a) < 0 then hi = band(hi - b, MASK) end
  return hi
end
local function idivq(sa, sb)
  local q = math.floor(sa / sb)
  if (sa % sb) ~= 0 and ((sa < 0) ~= (sb < 0)) then q = q + 1 end
  return q
end
local function idiv(a, b)
  if b == 0 then return MASK end
  local sa, sb = signed(a), signed(b)
  if sa == -0x80000000 and sb == -1 then return 0x80000000 end
  return band(idivq(sa, sb), MASK)
end
local function idivu(a, b) if b == 0 then return MASK end return math.floor(a / b) end
local function irem(a, b)
  if b == 0 then return a end
  local sa, sb = signed(a), signed(b)
  if sa == -0x80000000 and sb == -1 then return 0 end
  return band(sa - mul32(idivq(sa, sb), sb), MASK)
end
local function iremu(a, b) if b == 0 then return a end return a % b end

-- Branch / jump: PC arithmetic is 32-bit in RV32.
local function br(f, cond)
  if cond then set_pc(band(pc + f.imm, MASK)) else set_pc(band(pc + 4, MASK)) end
end

-- LR/SC reservation (single hart, conservative: any store clears it).
local lr_addr = nil
local function amo(f, op)
  local a = rd(f.xs1)
  if band(a, 3) ~= 0 then raise(6) end
  local old = Mem:read(4, a)
  local v = rd(f.xs2)
  local new
  if     op == "add"  then new = band(old + v, MASK)
  elseif op == "xor"  then new = bxor(old, v)
  elseif op == "and"  then new = band(old, v)
  elseif op == "or"   then new = bor(old, v)
  elseif op == "swap" then new = v
  elseif op == "min"  then new = signed(old) < signed(v) and old or v
  elseif op == "max"  then new = signed(old) > signed(v) and old or v
  elseif op == "minu" then new = old < v and old or v
  elseif op == "maxu" then new = old > v and old or v
  end
  Mem:write(4, a, new)
  wr(f.xd, old)
  lr_addr = nil
end
local function lr(f)
  local a = rd(f.xs1)
  if band(a, 3) ~= 0 then raise(4) end
  lr_addr = a
  wr(f.xd, Mem:read(4, a))
end
local function sc(f)
  local a = rd(f.xs1)
  if band(a, 3) ~= 0 then raise(6) end
  if lr_addr == a then Mem:write(4, a, rd(f.xs2)); wr(f.xd, 0)
  else wr(f.xd, 1) end
  lr_addr = nil
end

-- ---------------------------------------------------------------------------
-- Instruction table
-- ---------------------------------------------------------------------------
local insns = {}
local seen_name, seen_enc = {}, {}
local function insn(t)
  local name = t.name
  assert(type(name) == "string" and name ~= "", "insn: missing name")
  assert(not seen_name[name], "duplicate insn name: " .. name)
  assert(type(t.asm) == "string" and t.asm ~= "", name .. ": missing asm")
  assert(type(t.exec) == "function", name .. ": exec must be a function")
  local len = t.len or 32
  assert(len == 16 or len == 32, name .. ": len must be 16 or 32")
  local hi_mask = 2 ^ len - 1
  assert(t.match and t.mask, name .. ": missing match/mask")
  assert(band(t.match, hi_mask) == t.match, name .. ": match out of range")
  assert(band(t.mask, hi_mask) == t.mask, name .. ": mask out of range")
  assert(band(band(t.match, bnot(t.mask)), hi_mask) == 0,
    name .. ": match has bits outside mask")
  local enc_key = tostring(len) .. ":" .. string.format("%X/%X", t.match, t.mask)
  assert(not seen_enc[enc_key], "duplicate encoding: " .. name)
  seen_enc[enc_key] = name
  if t.vars then
    for fname, spec in pairs(t.vars) do
      local segs = type(spec[1]) == "table" and spec or { spec }
      for _, sg in ipairs(segs) do
        assert(type(sg) == "table" and #sg >= 2, name .. "." .. fname .. ": bad segment")
        assert(sg[1] >= sg[2] and sg[1] <= len - 1 and sg[2] >= 0,
          name .. "." .. fname .. ": bit range out of bounds")
      end
    end
  end
  seen_name[name] = true
  insns[#insns + 1] = t
end

insn{
  name  = "add",
  asm   = "add %xd, %xs1, %xs2",
  match = 0x00000033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, rd(f.xs1) + rd(f.xs2)) end,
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
  exec  = function(f) wr(f.xd, rd(f.xs1) - rd(f.xs2)) end,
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
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), BAND(rd(f.xs2), 31))) end,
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
  exec  = function(f) wr(f.xd, signed(rd(f.xs1)) < signed(rd(f.xs2)) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, rd(f.xs1) < rd(f.xs2) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, BXOR(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), BAND(rd(f.xs2), 31))) end,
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
  exec  = function(f) wr(f.xd, sra(rd(f.xs1), BAND(rd(f.xs2), 31))) end,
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
  exec  = function(f) wr(f.xd, BOR(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, BAND(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, mul32(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, mulh(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, mulhsu(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, mulhu(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, idiv(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, idivu(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, irem(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, iremu(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, rd(f.xs1) + f.imm) end,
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
  exec  = function(f) wr(f.xd, signed(rd(f.xs1)) < signed(f.imm) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, rd(f.xs1) < f.imm and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, BXOR(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, BOR(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, BAND(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, sra(rd(f.xs1), f.imm)) end,
}
insn{
  name  = "lui",
  asm   = "lui %xd, %imm",
  match = 0x00000037, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, LSHIFT(f.imm, 12)) end,
}
insn{
  name  = "auipc",
  asm   = "auipc %xd, %imm",
  match = 0x00000017, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, pc + LSHIFT(f.imm, 12)) end,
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
  exec  = function(f) wr(f.xd, sext(Mem:read(1, rd(f.xs1) + f.imm), 8)) end,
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
  exec  = function(f) wr(f.xd, sext(Mem:read(2, rd(f.xs1) + f.imm), 16)) end,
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
  exec  = function(f) wr(f.xd, Mem:read(4, rd(f.xs1) + f.imm)) end,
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
  exec  = function(f) wr(f.xd, Mem:read(1, rd(f.xs1) + f.imm)) end,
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
  exec  = function(f) wr(f.xd, Mem:read(2, rd(f.xs1) + f.imm)) end,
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
  exec  = function(f) Mem:write(1, rd(f.xs1) + f.imm, rd(f.xs2)) end,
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
  exec  = function(f) Mem:write(2, rd(f.xs1) + f.imm, rd(f.xs2)) end,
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
  exec  = function(f) Mem:write(4, rd(f.xs1) + f.imm, rd(f.xs2)) end,
}
insn{
  name  = "lr.w",
  asm   = "lr.w %xd, (%xs1)",
  match = 0x1000202F, mask = 0xF800707F,
  vars  = { xd = {11,7}, xs1 = {19,15} },
  exec  = function(f) lr(f) end,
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
  exec  = function(f) sc(f) end,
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
  exec  = function(f) amo(f, "swap") end,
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
  exec  = function(f) amo(f, "add") end,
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
  exec  = function(f) amo(f, "xor") end,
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
  exec  = function(f) amo(f, "and") end,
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
  exec  = function(f) amo(f, "or") end,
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
  exec  = function(f) amo(f, "min") end,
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
  exec  = function(f) amo(f, "max") end,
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
  exec  = function(f) amo(f, "minu") end,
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
  exec  = function(f) amo(f, "maxu") end,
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
  exec  = function(f) br(f, rd(f.xs1) == rd(f.xs2)) end,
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
  exec  = function(f) br(f, rd(f.xs1) ~= rd(f.xs2)) end,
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
  exec  = function(f) br(f, signed(rd(f.xs1)) < signed(rd(f.xs2))) end,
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
  exec  = function(f) br(f, signed(rd(f.xs1)) >= signed(rd(f.xs2))) end,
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
  exec  = function(f) br(f, rd(f.xs1) < rd(f.xs2)) end,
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
  exec  = function(f) br(f, rd(f.xs1) >= rd(f.xs2)) end,
}
insn{
  name  = "jal",
  asm   = "jal %xd, %imm",
  match = 0x0000006F, mask = 0x0000007F, jumps = true,
  vars  = {
    imm  = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, pc + 4); set_pc(pc + f.imm) end,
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
    local t = BAND(rd(f.xs1) + f.imm, BNOT(1))
    wr(f.xd, pc + 4)
    set_pc(t)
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
  exec  = function(f) raise(11) end,
}
insn{
  name  = "ebreak",
  asm   = "ebreak",
  match = 0x00100073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) raise(3) end,
}
insn{
  name  = "mret",
  asm   = "mret",
  match = 0x30200073, mask = 0xFFFFFFFF, jumps = true,
  vars  = {},
  exec  = function(f) mret() end,
}
insn{
  name  = "wfi",
  asm   = "wfi",
  match = 0x10500073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) wfi() end,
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
    local old = Csr:read(f.csr)
    Csr:write(f.csr, rd(f.xs1))
    wr(f.xd, old)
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
    local old = Csr:read(f.csr)
    if f.xs1 ~= 0 then Csr:write(f.csr, BOR(old, rd(f.xs1))) end
    wr(f.xd, old)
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
    local old = Csr:read(f.csr)
    if f.xs1 ~= 0 then Csr:write(f.csr, BAND(old, BNOT(rd(f.xs1)))) end
    wr(f.xd, old)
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
    local old = Csr:read(f.csr)
    Csr:write(f.csr, f.uimm)
    wr(f.xd, old)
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
    local old = Csr:read(f.csr)
    if f.uimm ~= 0 then Csr:write(f.csr, BOR(old, f.uimm)) end
    wr(f.xd, old)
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
    local old = Csr:read(f.csr)
    if f.uimm ~= 0 then Csr:write(f.csr, BAND(old, BNOT(f.uimm))) end
    wr(f.xd, old)
  end,
}
insn{
  name  = "c.addi4spn",
  asm   = "c.addi4spn %xdp, %imm",
  match = 0x00000000, mask = 0x0000E003, len = 16,
  vars  = { xdp = {4,2, add=8}, imm = {{10,7},{12,11},{5,5},{6,6}} },
  exec  = function(f) wr(f.xdp, rd(2) + LSHIFT(f.imm, 2)) end,
}
insn{
  name  = "c.lw",
  asm   = "c.lw %xdp, %imm(%xs1p)",
  match = 0x00004000, mask = 0x0000E003, len = 16,
  vars  = { xdp = {4,2, add=8}, xs1p = {9,7, add=8},
    imm = {{5,5},{12,10},{6,6}} },
  exec  = function(f) wr(f.xdp, Mem:read(4, rd(f.xs1p) + LSHIFT(f.imm, 2))) end,
}
insn{
  name  = "c.sw",
  asm   = "c.sw %xs2p, %imm(%xs1p)",
  match = 0x0000C000, mask = 0x0000E003, len = 16,
  vars  = { xs2p = {4,2, add=8}, xs1p = {9,7, add=8},
    imm = {{5,5},{12,10},{6,6}} },
  exec  = function(f) Mem:write(4, rd(f.xs1p) + LSHIFT(f.imm, 2), rd(f.xs2p)) end,
}
insn{
  name  = "c.addi",
  asm   = "c.addi %xd, %imm",
  match = 0x00000001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xd, rd(f.xd) + f.imm) end,
}
insn{
  name  = "c.jal",
  asm   = "c.jal %imm",
  match = 0x00002001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { imm = {{12,12},{8,8},{10,9},{6,6},{7,7},{2,2},{11,11},{5,3}, signed=true, shift=1} },
  exec  = function(f) wr(1, pc + 2); set_pc(pc + f.imm) end,
}
insn{
  name  = "c.li",
  asm   = "c.li %xd, %imm",
  match = 0x00004001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xd, f.imm) end,
}
insn{
  name  = "c.addi16sp",
  asm   = "c.addi16sp sp, %imm",
  match = 0x00006101, mask = 0x0000EF83, len = 16,
  vars  = { b12={12,12}, b6={6,6}, b5={5,5}, b4={4,4}, b3={3,3}, b2={2,2},
    imm = {{12,12},{4,4},{3,3},{5,5},{2,2},{6,6}, signed=true, shift=4} },
  exec  = function(f)
    local n = BOR(BOR(BOR(BOR(BOR(LSHIFT(f.b12,5), LSHIFT(f.b4,4)),
              LSHIFT(f.b3,3)), LSHIFT(f.b5,2)), LSHIFT(f.b2,1)), f.b6)
    local imm = LSHIFT(n, 4)
    if BAND(imm, 0x200) ~= 0 then imm = BOR(imm, 0xFFFFFC00) end
    wr(2, rd(2) + imm)
  end,
}
insn{
  name  = "c.lui",
  asm   = "c.lui %xd, %imm",
  match = 0x00006001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xd, LSHIFT(f.imm, 12)) end,
}
insn{
  name  = "c.srli",
  asm   = "c.srli %xdp, %imm",
  match = 0x00008001, mask = 0x0000FC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}} },
  exec  = function(f) wr(f.xdp, RSHIFT(rd(f.xdp), f.imm)) end,
}
insn{
  name  = "c.srai",
  asm   = "c.srai %xdp, %imm",
  match = 0x00008401, mask = 0x0000FC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}} },
  exec  = function(f) wr(f.xdp, sra(rd(f.xdp), f.imm)) end,
}
insn{
  name  = "c.sub",
  asm   = "c.sub %xdp, %xs2p",
  match = 0x00008C01, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, rd(f.xdp) - rd(f.xs2p)) end,
}
insn{
  name  = "c.xor",
  asm   = "c.xor %xdp, %xs2p",
  match = 0x00008C21, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, BXOR(rd(f.xdp), rd(f.xs2p))) end,
}
insn{
  name  = "c.or",
  asm   = "c.or %xdp, %xs2p",
  match = 0x00008C41, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, BOR(rd(f.xdp), rd(f.xs2p))) end,
}
insn{
  name  = "c.and",
  asm   = "c.and %xdp, %xs2p",
  match = 0x00008C61, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, BAND(rd(f.xdp), rd(f.xs2p))) end,
}
insn{
  name  = "c.andi",
  asm   = "c.andi %xdp, %imm",
  match = 0x00008801, mask = 0x0000EC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xdp, BAND(rd(f.xdp), f.imm)) end,
}
insn{
  name  = "c.j",
  asm   = "c.j %imm",
  match = 0x0000A001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { imm = {{12,12},{8,8},{10,9},{6,6},{7,7},{2,2},{11,11},{5,3}, signed=true, shift=1} },
  exec  = function(f) set_pc(pc + f.imm) end,
}
insn{
  name  = "c.beqz",
  asm   = "c.beqz %xs1p, %imm",
  match = 0x0000C001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { xs1p = {9,7, add=8},
    imm = {{12,12},{6,5},{2,2},{11,10},{4,3}, signed=true, shift=1} },
  exec  = function(f)
    if rd(f.xs1p) == 0 then set_pc(pc + f.imm) else set_pc(pc + 2) end
  end,
}
insn{
  name  = "c.bnez",
  asm   = "c.bnez %xs1p, %imm",
  match = 0x0000E001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { xs1p = {9,7, add=8},
    imm = {{12,12},{6,5},{2,2},{11,10},{4,3}, signed=true, shift=1} },
  exec  = function(f)
    if rd(f.xs1p) ~= 0 then set_pc(pc + f.imm) else set_pc(pc + 2) end
  end,
}
insn{
  name  = "c.slli",
  asm   = "c.slli %xd, %imm",
  match = 0x00000002, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}} },
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xd), f.imm)) end,
}
insn{
  name  = "c.lwsp",
  asm   = "c.lwsp %xd, %imm(sp)",
  match = 0x00004002, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{3,2},{12,12},{6,4}} },
  exec  = function(f) wr(f.xd, Mem:read(4, rd(2) + LSHIFT(f.imm, 2))) end,
}
insn{
  name  = "c.jr",
  asm   = "c.jr %xs1",
  match = 0x00008002, mask = 0x0000F07F, len = 16, jumps = true,
  vars  = { xs1 = {11,7} },
  exec  = function(f) set_pc(BAND(rd(f.xs1), BNOT(1))) end,
}
insn{
  name  = "c.jalr",
  asm   = "c.jalr %xs1",
  match = 0x00009002, mask = 0x0000F07F, len = 16, jumps = true,
  vars  = { xs1 = {11,7} },
  exec  = function(f)
    local t = BAND(rd(f.xs1), BNOT(1))
    wr(1, pc + 2)
    set_pc(t)
  end,
}
insn{
  name  = "c.mv",
  asm   = "c.mv %xd, %xs2",
  match = 0x00008002, mask = 0x0000F003, len = 16,
  vars  = { xd = {11,7}, xs2 = {6,2} },
  exec  = function(f) wr(f.xd, rd(f.xs2)) end,
}
insn{
  name  = "c.add",
  asm   = "c.add %xd, %xs2",
  match = 0x00009002, mask = 0x0000F003, len = 16,
  vars  = { xd = {11,7}, xs2 = {6,2} },
  exec  = function(f) wr(f.xd, rd(f.xd) + rd(f.xs2)) end,
}
insn{
  name  = "c.swsp",
  asm   = "c.swsp %xs2, %imm(sp)",
  match = 0x0000C002, mask = 0x0000E003, len = 16,
  vars  = { xs2 = {6,2}, imm = {{8,7},{12,9}} },
  exec  = function(f) Mem:write(4, rd(2) + LSHIFT(f.imm, 2), rd(f.xs2)) end,
}

-- ---------------------------------------------------------------------------
-- Decoder / step engine (self-contained)
-- ---------------------------------------------------------------------------
local by16, by32 = {}, {}
for i = 1, #insns do
  local t = insns[i]
  local len, match = t.len or 32, t.match
  if len == 16 then
    local key = band(match, 3) * 8 + band(rshift(match, 13), 7)
    by16[key] = by16[key] or {}
    by16[key][#by16[key] + 1] = t
  else
    local key = band(match, 0x7F)
    by32[key] = by32[key] or {}
    by32[key][#by32[key] + 1] = t
  end
end

local fields_cache = {}
local function compile(vars)
  local out = {}
  if not vars then return out end
  for name, spec in pairs(vars) do
    local segs, extra
    if type(spec[1]) == "table" then segs, extra = spec, spec
    else segs, extra = { spec }, spec end
    local list, total = {}, 0
    for i = 1, #segs do
      list[i] = segs[i]
      total = total + (segs[i][1] - segs[i][2] + 1)
    end
    out[#out + 1] = { name = name, segs = list, width = total,
      signed = extra.signed == true, shift = extra.shift, add = extra.add }
  end
  return out
end
-- Compile each insn's vars once into a private field table.
for i = 1, #insns do
  local t = insns[i]
  t._fields = compile(t.vars)
  t._f = {}
end

local function decode(ins, word)
  local f = ins._f
  local w = word % 0x100000000
  local defs = ins._fields
  for i = 1, #defs do
    local d = defs[i]
    local segs = d.segs
    local v, n = 0, #segs
    if n == 1 then
      local s = segs[1]
      v = band(rshift(w, s[2]), lshift(1, s[1] - s[2] + 1) - 1)
    else
      for j = 1, n do
        local s = segs[j]
        local width = s[1] - s[2] + 1
        v = bor(lshift(v, width), band(rshift(w, s[2]), lshift(1, width) - 1))
      end
    end
    if d.signed then v = sext(v, d.width) end
    if d.shift then v = lshift(v, d.shift) end
    if d.add then v = v + d.add end
    f[d.name] = v
  end
  return f
end

function step()
  local word, len = Mem:fetch(pc)
  local list, w
  if len == 2 then
    w = band(word, 0xFFFF)
    list = by16[band(w, 3) * 8 + band(rshift(w, 13), 7)]
  else
    w = word
    list = by32[band(word, 0x7F)]
  end
  if list then
    for i = 1, #list do
      local ins = list[i]
      if band(w, ins.mask) == ins.match then
        ins.exec(decode(ins, w))
        if not ins.jumps then set_pc(band(pc + len, MASK)) end
        return
      end
    end
  end
  raise(2)
end

function isa_count() return #insns end
function isa_has(name)
  for i = 1, #insns do if insns[i].name == name then return true end end
  return false
end

function disasm(word, lent)
  local is16 = lent == 2 or lent == 16
  if not lent then is16 = band(word, 3) ~= 3 end
  local list, w
  if is16 then
    w = band(word, 0xFFFF)
    list = by16[band(w, 3) * 8 + band(rshift(w, 13), 7)]
  else
    w = word
    list = by32[band(word, 0x7F)]
  end
  if not list then return nil end
  for i = 1, #list do
    local ins = list[i]
    if band(w, ins.mask) == ins.match then
      local f = decode(ins, w)
      local defs = {}
      for j = 1, #ins._fields do local d = ins._fields[j]; defs[d.name] = d end
      local text = string.gsub(ins.asm, "%%(%a%w*)", function(spec)
        local fpreg = spec:sub(1, 1) == "f"
        local name = fpreg and spec:sub(2) or spec
        local v = f[name]
        if v == nil then return "?" end
        if name:sub(1, 1) == "x" then return (fpreg and "f" or "x") .. tostring(v) end
        if defs[name] and defs[name].signed then return tostring(signed(v)) end
        return tostring(v)
      end)
      return text
    end
  end
  return nil
end
