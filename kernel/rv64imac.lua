-- ============================================================================
-- rv64imac kernel — RV64IMAC + F/D + Zicsr + system, self-contained
--
-- This file declares its profile, its instruction table and step().  There is
-- no shared module: every helper used by exec is defined here.  The host
-- provides X / FR / Mem / Csr objects plus raise / set_pc / mret / wfi.
--
-- 64-bit values travel as Lua doubles when exactly representable and as FFI
-- int64 cdata otherwise; all arithmetic goes through the B helpers below so
-- no 64-bit value is ever silently rounded.
--
-- Host API used here:
--   X:read(i)  -> lo, hi       X:write(i, lo[, hi])
--   FR:read(i) / FR:write(i, v)
--   Mem:read(w,a) / write(w,a,v) / write64(a,lo,hi) / words64(a) / fetch(pc)
--   Csr:read(n) / write(n,lo[,hi]) / words64(n)
--   raise(cause) / set_pc(target) / mret() / wfi()
--   profile(t)    called once below
-- ============================================================================

profile{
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

local legacy = _G.legacy == true

-- ---------------------------------------------------------------------------
-- 64-bit arithmetic helpers (inlined; FFI-backed for exactness)
-- ---------------------------------------------------------------------------
local ffi = require("ffi")
local bit_band, bit_bor, bit_bxor, bit_bnot = bit.band, bit.bor, bit.bxor, bit.bnot
local bit_lshift, bit_rshift = bit.lshift, bit.rshift
local i64 = ffi.new
local I64_2P32 = i64("int64_t", 0x100000000)
local B = { xlen = 64, mask = -1, sign = 0x8000000000000000 }
local M32 = 0xFFFFFFFF

local function u32(x) return x % 0x100000000 end
local function words(x)
  if type(x) == "number" then
    return x % 0x100000000, math.floor(x / 0x100000000) % 0x100000000
  end
  return tonumber(bit_band(x, 0xFFFFFFFF)),
         tonumber(bit_band(bit_rshift(x, 32), 0xFFFFFFFF))
end
local function pack(lo, hi)
  lo, hi = u32(lo), u32(hi)
  local sh = hi >= 0x80000000 and hi - 0x100000000 or hi
  if sh >= -2097152 and sh <= 2097151 then return sh * 0x100000000 + lo end
  if sh == 2097152 and lo == 0 then return 9007199254740992 end
  return i64("int64_t", sh) * I64_2P32 + i64("int64_t", lo)
end
local function low32(v) return words(v) end
local function lohi(v) return words(v) end
local function tonum(v) return type(v) == "number" and v or tonumber(v) end

local DU = ffi.new([[union { double d; struct { uint32_t lo, hi; } w; }]])
local FU = ffi.new([[union { float f; uint32_t u; }]])
local function d2bits(x) DU.d = x; return DU.w.lo, DU.w.hi end
local function bits2d(lo, hi) DU.w.lo = lo; DU.w.hi = hi; return DU.d end
local function f2bits(x) FU.f = x; return FU.u end
local function bits2f(w) FU.u = w; return FU.f end
local function f32(x) FU.f = x; return FU.f end

local function mul32(a, b)
  local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
  local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
  local p00, p01, p10, p11 = a0 * b0, a0 * b1, a1 * b0, a1 * b1
  local mid = math.floor(p00 / 0x10000) + (p01 % 0x10000) + (p10 % 0x10000)
  return u32((p00 % 0x10000) + (mid % 0x10000) * 0x10000),
         u32(p11 + math.floor(p01 / 0x10000) + math.floor(p10 / 0x10000)
           + math.floor(mid / 0x10000))
end
local function band(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  return pack(u32(bit_band(al, bl)), u32(bit_band(ah, bh)))
end
local function bor(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  return pack(u32(bit_bor(al, bl)), u32(bit_bor(ah, bh)))
end
local function bxor(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  return pack(u32(bit_bxor(al, bl)), u32(bit_bxor(ah, bh)))
end
local function bnot(a)
  local lo, hi = words(a)
  return pack(u32(bit_bnot(lo)), u32(bit_bnot(hi)))
end
local function BADD(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  local lo = al + bl
  return pack(lo % 0x100000000, ah + bh + math.floor(lo / 0x100000000))
end
local function BSUB(a, b) return BADD(a, BADD(bnot(b), 1)) end
local function lshift(a, n)
  n = n % 64; if n == 0 then return a end
  local lo, hi = words(a)
  if n < 32 then
    return pack(u32(bit_lshift(lo, n)),
      u32(bit_bor(bit_lshift(hi, n), bit_rshift(lo, 32 - n))))
  end
  return pack(0, u32(bit_lshift(lo, n - 32)))
end
local function rshift(a, n)
  n = n % 64; if n == 0 then return a end
  local lo, hi = words(a)
  if n < 32 then
    return pack(u32(bit_bor(bit_rshift(lo, n), bit_lshift(hi, 32 - n))),
      u32(bit_rshift(hi, n)))
  end
  return pack(u32(bit_rshift(hi, n - 32)), 0)
end
local function sra(a, n)
  n = n % 64; if n == 0 then return a end
  local _, hi = words(a)
  local r = rshift(a, n)
  if hi >= 0x80000000 then return bor(r, bnot(rshift(-1, n))) end
  return r
end
local function sext(v, bits)
  if bits >= 64 then return v end
  local m = lshift(1, bits - 1)
  local top = BADD(lshift(1, bits), -1)
  v = band(v, top)
  if band(v, m) ~= 0 then return bor(v, bnot(top)) end
  return v
end
local function signed(v)
  local lo, hi = words(v)
  if hi >= 0x80000000 then hi = hi - 0x100000000 end
  return hi * 0x100000000 + lo
end
local function ult(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  if ah ~= bh then return ah < bh end
  return al < bl
end
local function SLT(a, b) return signed(a) < signed(b) end
local function ULT(a, b) return ult(a, b) end
local function SRA(a, n) return sra(a, n) end
local function SEXT(v, bits) return sext(v, bits) end
local function mul(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  local lo, hi = mul32(al, bl)
  local l1 = mul32(al, bh); local l2 = mul32(ah, bl)
  return pack(lo, hi + l1 + l2)
end
local function mul128(a, b)
  local al, ah = words(a); local bl, bh = words(b)
  local lo00, hi00 = mul32(al, bl)
  local lo01, hi01 = mul32(al, bh)
  local lo10, hi10 = mul32(ah, bl)
  local _, hi11 = mul32(ah, bh)
  local mid = hi00 + lo01 + lo10
  return pack(mid % 0x100000000,
    hi11 + hi01 + hi10 + math.floor(mid / 0x100000000))
end
local function mulhu(a, b) return mul128(a, b) end
local function mulh(a, b)
  local hi = mulhu(a, b)
  if SLT(a, 0) then hi = BSUB(hi, b) end
  if SLT(b, 0) then hi = BSUB(hi, a) end
  return hi
end
local function mulhsu(a, b)
  local hi = mulhu(a, b)
  if SLT(a, 0) then hi = BSUB(hi, b) end
  return hi
end
local BAND, BOR, BXOR, BNOT = band, bor, bxor, bnot
local LSHIFT, RSHIFT = lshift, rshift
local MIN64 = -0x8000000000000000
local function idiv(a, b)
  if b == 0 then return -1 end
  local sa, sb = signed(a), signed(b)
  if sa == MIN64 and sb == -1 then return MIN64 end
  local q = math.floor(sa / sb)
  if (sa % sb) ~= 0 and ((sa < 0) ~= (sb < 0)) then q = q + 1 end
  return q
end
local function idivu(a, b)
  if b == 0 then return -1 end
  local ua, ub = tonum(a), tonum(b)
  if ua < 0 then ua = ua + 0x10000000000000000 end
  if ub < 0 then ub = ub + 0x10000000000000000 end
  return math.floor(ua / ub)
end
local function irem(a, b)
  if b == 0 then return a end
  local sa, sb = signed(a), signed(b)
  if sa == MIN64 and sb == -1 then return 0 end
  return BSUB(a, mul(idiv(a, b), b))
end
local function iremu(a, b)
  if b == 0 then return a end
  local ua = a < 0 and a + 0x10000000000000000 or a
  local ub = b < 0 and b + 0x10000000000000000 or b
  return ua % ub
end
local function norm(v) return v end
local function sext32(v) return sext(v, 32) end

-- `bits` alias used by the FP helpers below (kept from the original ISA file).
local bits = { pack = pack, lohi = lohi, low32 = low32,
  f2bits = f2bits, bits2f = bits2f, d2bits = d2bits, bits2d = bits2d,
  round_s = f32 }

-- Register access through host methods.
local function rd(i)
  if i == 0 then return 0 end
  return pack(X:read(i))
end
local function wr(i, v)
  if i == 0 then return end
  local lo, hi = lohi(v)
  X:write(i, lo, hi)
end
local function frd(i) return FR:read(i) end
local function fwr(i, v) FR:write(i, v) end
local function fsign(x) local _, hi = d2bits(x); return hi >= 0x80000000 end

-- CSR / memory hand-off uses the exact 32-bit halves.
local function csr_read(n)
  local lo, hi = Csr:words64(n)
  return pack(lo, hi)
end
local function csr_write(n, v)
  local lo, hi = lohi(v)
  Csr:write(n, lo, hi)
end
local reservation = nil
local function store_mem(width, addr, v)
  reservation = nil
  if width == 8 then
    local lo, hi = lohi(v)
    Mem:write64(addr, lo, hi)
  else
    Mem:write(width, addr, low32(v))
  end
end

-- Angel ABI: PC arithmetic is 32-bit, results sign-extended to 64 bits.
local function link_value()
  if legacy then return sext32(BADD(pc, 4)) end
  return BADD(pc, 4)
end
local function auipc_value(imm)
  local uimm = lshift(imm, 12)
  if legacy then return sext32(BADD(BAND(pc, 0xFFFFF000), uimm)) end
  return BADD(pc, sext32(uimm))
end
local function jal_target(imm)
  if legacy then return sext32(BADD(BAND(pc, 0xFFFFFFFF), imm)) end
  return BADD(pc, imm)
end
local function jalr_target(rs1, imm)
  if legacy then return sext32(BADD(BAND(rs1, 0xFFFFFFFF), imm)) end
  return BAND(BADD(rs1, imm), BNOT(1))
end
local function next_pc(len)
  if legacy then return sext32(BADD(pc, len)) end
  return BADD(pc, len)
end
function br(f, cond) set_pc(cond and jal_target(f.imm) or next_pc(4)) end

local function amo(f, width, op)
  local addr = rd(f.xs1)
  local old
  if width == 8 then local lo, hi = Mem:words64(addr); old = pack(lo, hi)
  else old = Mem:read(width, addr) end
  local a, b = old, rd(f.xs2)
  if width == 4 then a, b = sext(old, 32), sext32(b) end
  local new = op(a, b)
  if width == 4 then new = BAND(new, 0xFFFFFFFF) end
  store_mem(width, addr, new)
  wr(f.xd, width == 4 and sext(old, 32) or old)
end
local function lr(f, width)
  local addr = rd(f.xs1); reservation = addr
  local v
  if width == 8 then local lo, hi = Mem:words64(addr); v = pack(lo, hi)
  else v = sext(Mem:read(width, addr), 32) end
  wr(f.xd, v)
end
local function sc(f, width)
  local addr = rd(f.xs1)
  if reservation ~= addr then wr(f.xd, 1); return end
  store_mem(width, addr, rd(f.xs2)); reservation = nil; wr(f.xd, 0)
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
  assert(t.match >= 0 and t.match <= hi_mask, name .. ": match out of range")
  assert(t.mask >= 0 and t.mask <= hi_mask, name .. ": mask out of range")
  assert(bit_band(t.match, bit_bnot(t.mask)) % 0x100000000 == 0,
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

insn{
  name  = "add",
  asm   = "add %xd, %xs1, %xs2",
  match = 0x00000033, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, BADD(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, BSUB(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), BAND(rd(f.xs2), 63))) end,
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
  exec  = function(f) wr(f.xd, SLT(rd(f.xs1), rd(f.xs2)) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, ULT(rd(f.xs1), rd(f.xs2)) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), BAND(rd(f.xs2), 63))) end,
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
  exec  = function(f) wr(f.xd, SRA(rd(f.xs1), BAND(rd(f.xs2), 63))) end,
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
  name  = "addi",
  asm   = "addi %xd, %xs1, %imm",
  match = 0x00000013, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, BADD(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, SLT(rd(f.xs1), f.imm) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, ULT(rd(f.xs1), f.imm) and 1 or 0) end,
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
  match = 0x00001013, mask = 0xFC00707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), f.imm)) end,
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
  exec  = function(f) wr(f.xd, SRA(rd(f.xs1), f.imm)) end,
}
insn{
  name  = "lui",
  asm   = "lui %xd, %imm",
  match = 0x00000037, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, sext32(LSHIFT(f.imm, 12))) end,
}
insn{
  name  = "auipc",
  asm   = "auipc %xd, %imm",
  match = 0x00000017, mask = 0x0000007F,
  vars  = {
    imm  = {31,12},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, auipc_value(f.imm)) end,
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
  exec  = function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) wr(f.xd, sext32(BSUB(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end,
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
    wr(f.xd, sext32(BAND(RSHIFT(BAND(rd(f.xs1), 0xFFFFFFFF), BAND(rd(f.xs2), 31)), 0xFFFFFFFF)))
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
  exec  = function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), BAND(rd(f.xs2), 31)))) end,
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
  exec  = function(f) wr(f.xd, sext32(BADD(sext32(rd(f.xs1)), f.imm))) end,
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
  exec  = function(f) wr(f.xd, sext32(LSHIFT(sext32(rd(f.xs1)), f.imm))) end,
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
    wr(f.xd, sext32(BAND(RSHIFT(BAND(rd(f.xs1), 0xFFFFFFFF), f.imm), 0xFFFFFFFF)))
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
  exec  = function(f) wr(f.xd, sext32(SRA(sext32(rd(f.xs1)), f.imm))) end,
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
  exec  = function(f) wr(f.xd, mul(rd(f.xs1), rd(f.xs2))) end,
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
  name  = "mulw",
  asm   = "mulw %xd, %xs1, %xs2",
  match = 0x0200003B, mask = 0xFE00707F,
  vars  = {
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, sext32(mul(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) wr(f.xd, sext32(idiv(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) wr(f.xd, sext32(idivu(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) wr(f.xd, sext32(irem(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) wr(f.xd, sext32(iremu(sext32(rd(f.xs1)), sext32(rd(f.xs2))))) end,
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
  exec  = function(f) lr(f, 4) end,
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
  exec  = function(f) sc(f, 4) end,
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
  exec  = function(f) amo(f, 4, function(a, b) return b end) end,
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
  exec  = function(f) amo(f, 4, BADD) end,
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
  exec  = function(f) amo(f, 4, BXOR) end,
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
  exec  = function(f) amo(f, 4, BOR) end,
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
  exec  = function(f) amo(f, 4, BAND) end,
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
  exec  = function(f) amo(f, 4, function(a, b) return SLT(a, b) and a or b end) end,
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
  exec  = function(f) amo(f, 4, function(a, b) return SLT(a, b) and b or a end) end,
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
  exec  = function(f) amo(f, 4, function(a, b) return ULT(a, b) and a or b end) end,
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
  exec  = function(f) amo(f, 4, function(a, b) return ULT(a, b) and b or a end) end,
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
  exec  = function(f) lr(f, 8) end,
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
  exec  = function(f) sc(f, 8) end,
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
  exec  = function(f) amo(f, 8, function(a, b) return b end) end,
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
  exec  = function(f) amo(f, 8, BADD) end,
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
  exec  = function(f) amo(f, 8, BXOR) end,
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
  exec  = function(f) amo(f, 8, BOR) end,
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
  exec  = function(f) amo(f, 8, BAND) end,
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
  exec  = function(f) amo(f, 8, function(a, b) return SLT(a, b) and a or b end) end,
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
  exec  = function(f) amo(f, 8, function(a, b) return SLT(a, b) and b or a end) end,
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
  exec  = function(f) amo(f, 8, function(a, b) return ULT(a, b) and a or b end) end,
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
  exec  = function(f) amo(f, 8, function(a, b) return ULT(a, b) and b or a end) end,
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
  exec  = function(f) wr(f.xd, SEXT(Mem:read(1, BADD(rd(f.xs1), f.imm)), 8)) end,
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
  exec  = function(f) wr(f.xd, SEXT(Mem:read(2, BADD(rd(f.xs1), f.imm)), 16)) end,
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
  exec  = function(f) wr(f.xd, SEXT(Mem:read(4, BADD(rd(f.xs1), f.imm)), 32)) end,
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
    local lo, hi = Mem:words64(BADD(rd(f.xs1), f.imm))
    wr(f.xd, bits.pack(lo, hi))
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
  exec  = function(f) wr(f.xd, Mem:read(1, BADD(rd(f.xs1), f.imm))) end,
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
  exec  = function(f) wr(f.xd, Mem:read(2, BADD(rd(f.xs1), f.imm))) end,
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
  exec  = function(f) wr(f.xd, Mem:read(4, BADD(rd(f.xs1), f.imm))) end,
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
  exec  = function(f) store_mem(1, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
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
  exec  = function(f) store_mem(2, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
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
  exec  = function(f) store_mem(4, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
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
  exec  = function(f) store_mem(8, BADD(rd(f.xs1), f.imm), rd(f.xs2)) end,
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
  exec  = function(f) br(f, SLT(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) br(f, not SLT(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) br(f, ULT(rd(f.xs1), rd(f.xs2))) end,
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
  exec  = function(f) br(f, not ULT(rd(f.xs1), rd(f.xs2))) end,
}
insn{
  name  = "jal",
  asm   = "jal %xd, %imm",
  match = 0x0000006F, mask = 0x0000007F, jumps = true,
  vars  = {
    imm  = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1},
    xd   = {11,7},
  },
  exec  = function(f) wr(f.xd, link_value()); set_pc(jal_target(f.imm)) end,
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
    wr(f.xd, link_value())
    set_pc(jalr_target(rd(f.xs1), f.imm))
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
    local old = csr_read(f.csr)
    if f.xs1 ~= 0 then csr_write(f.csr, rd(f.xs1)) end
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
    local old = csr_read(f.csr)
    if f.xs1 ~= 0 then csr_write(f.csr, BOR(old, rd(f.xs1))) end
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
    local old = csr_read(f.csr)
    if f.xs1 ~= 0 then csr_write(f.csr, BAND(old, BNOT(rd(f.xs1)))) end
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
    local old = csr_read(f.csr)
    if f.uimm ~= 0 then csr_write(f.csr, f.uimm) end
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
    local old = csr_read(f.csr)
    if f.uimm ~= 0 then csr_write(f.csr, BOR(old, f.uimm)) end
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
    local old = csr_read(f.csr)
    if f.uimm ~= 0 then csr_write(f.csr, BAND(old, BNOT(f.uimm))) end
    wr(f.xd, old)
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
  exec  = function(f) raise(LEGACY and 6 or 11) end,
}
insn{
  name  = "ebreak",
  asm   = "ebreak",
  match = 0x00100073, mask = 0xFFFFFFFF,
  vars  = {},
  exec  = function(f) raise(LEGACY and 3 or 2) end,
}
insn{
  name  = "sret",
  asm   = "sret",
  match = 0x80000073, mask = 0xFFFFFFFF, jumps = true,
  vars  = {},
  exec  = function(f) mret() end,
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
  name  = "fld",
  asm   = "fld %fxd, %imm(%xs1)",
  match = 0x00003007, mask = 0x0000707F,
  vars  = {
    imm  = {31,20, signed=true},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f)
    local lo, hi = Mem:words64(BADD(rd(f.xs1), f.imm))
    fwr(f.xd, bits2d(lo, hi))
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
    fwr(f.xd, bits2f(BAND(Mem:read(4, BADD(rd(f.xs1), f.imm)), 0xFFFFFFFF)))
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
    local lo, hi = d2bits(frd(f.xs2))
    Mem:write64(BADD(rd(f.xs1), f.imm), lo, hi)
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
    Mem:write(4, BADD(rd(f.xs1), f.imm), f2bits(frd(f.xs2)))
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
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) + f32(frd(f.xs2)))) end,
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
  exec  = function(f) fwr(f.xd, frd(f.xs1) + frd(f.xs2)) end,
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
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) - f32(frd(f.xs2)))) end,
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
  exec  = function(f) fwr(f.xd, frd(f.xs1) - frd(f.xs2)) end,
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
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) * f32(frd(f.xs2)))) end,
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
  exec  = function(f) fwr(f.xd, frd(f.xs1) * frd(f.xs2)) end,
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
  exec  = function(f) fwr(f.xd, f32(f32(frd(f.xs1)) / f32(frd(f.xs2)))) end,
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
  exec  = function(f) fwr(f.xd, frd(f.xs1) / frd(f.xs2)) end,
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
  exec  = function(f) fwr(f.xd, f32(math.sqrt(f32(frd(f.xs1))))) end,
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
  exec  = function(f) fwr(f.xd, math.sqrt(frd(f.xs1))) end,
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
  exec  = fsgn,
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
  exec  = fsgn,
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
  exec  = function(f) fminmax(f, f.rm == 1) end,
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
  exec  = function(f) fminmax(f, f.rm == 1) end,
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
  exec  = fcmp,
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
  exec  = fcmp,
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
  exec  = function(f) fwr(f.xd, f32(frd(f.xs1))) end,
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
  exec  = function(f) fwr(f.xd, frd(f.xs1)) end,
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
  exec  = function(f) wr(f.xd, cvt_w(f32(frd(f.xs1)))) end,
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
  exec  = function(f) wr(f.xd, cvt_wu(f32(frd(f.xs1)))) end,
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
  exec  = function(f) wr(f.xd, cvt_l(f32(frd(f.xs1)))) end,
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
  exec  = function(f) wr(f.xd, cvt_lu(f32(frd(f.xs1)))) end,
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
  exec  = function(f) wr(f.xd, cvt_w(frd(f.xs1))) end,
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
  exec  = function(f) wr(f.xd, cvt_wu(frd(f.xs1))) end,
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
  exec  = function(f) wr(f.xd, cvt_l(frd(f.xs1))) end,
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
  exec  = function(f) wr(f.xd, cvt_lu(frd(f.xs1))) end,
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
  exec  = fmvxw,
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
  exec  = function(f) wr(f.xd, fclasss(frd(f.xs1))) end,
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
  exec  = fmvxd,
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
  exec  = function(f) wr(f.xd, fclassd(frd(f.xs1))) end,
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
  exec  = fmvwx,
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
  exec  = fmvdx,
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
  exec  = function(f) ffma(f, false, false, true) end,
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
  exec  = function(f) ffma(f, false, false, false) end,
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
  exec  = function(f) ffma(f, false, true, true) end,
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
  exec  = function(f) ffma(f, false, true, false) end,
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
  exec  = function(f) ffma(f, true, false, true) end,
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
  exec  = function(f) ffma(f, true, false, false) end,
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
  exec  = function(f) ffma(f, true, true, true) end,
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
  exec  = function(f) ffma(f, true, true, false) end,
}

-- ---------------------------------------------------------------------------
-- Decoder / step engine (self-contained)
-- ---------------------------------------------------------------------------
local by16, by32 = {}, {}
for i = 1, #insns do
  local t = insns[i]
  local len, match = t.len or 32, t.match
  if len == 16 then
    local key = bit_band(match, 3) * 8 + bit_band(bit_rshift(match, 13), 7)
    by16[key] = by16[key] or {}
    by16[key][#by16[key] + 1] = t
  else
    local key = bit_band(match, 0x7F)
    by32[key] = by32[key] or {}
    by32[key][#by32[key] + 1] = t
  end
end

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
    local d = defs[i]; local segs = d.segs
    local v, n = 0, #segs
    if n == 1 then
      local s = segs[1]; local width = s[1] - s[2] + 1
      v = bit_band(math.floor(w / (2 ^ s[2])), 2 ^ width - 1)
    else
      for j = 1, n do
        local s = segs[j]; local width = s[1] - s[2] + 1
        v = v * (2 ^ width) + bit_band(math.floor(w / (2 ^ s[2])), 2 ^ width - 1)
      end
    end
    if d.signed then v = sext(v, d.width) end
    if d.shift then v = bit_lshift(v, d.shift) end
    if d.add then v = v + d.add end
    f[d.name] = v
  end
  return f
end

function step()
  local word, len = Mem:fetch(pc)
  local list, w
  if len == 2 then
    w = bit_band(word, 0xFFFF)
    list = by16[bit_band(w, 3) * 8 + bit_band(bit_rshift(w, 13), 7)]
  else
    w = word
    list = by32[bit_band(word, 0x7F)]
  end
  if list then
    for i = 1, #list do
      local ins = list[i]
      if bit_band(w, ins.mask) % 0x100000000 == ins.match then
        ins.exec(decode(ins, w))
        if not ins.jumps then set_pc(next_pc(len)) end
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
  if not lent then is16 = bit_band(word, 3) ~= 3 end
  local list, w
  if is16 then
    w = bit_band(word, 0xFFFF)
    list = by16[bit_band(w, 3) * 8 + bit_band(bit_rshift(w, 13), 7)]
  else
    w = word
    list = by32[bit_band(word, 0x7F)]
  end
  if not list then return nil end
  for i = 1, #list do
    local ins = list[i]
    if bit_band(w, ins.mask) % 0x100000000 == ins.match then
      local f = decode(ins, w)
      local defs = {}
      for j = 1, #ins._fields do local d = ins._fields[j]; defs[d.name] = d end
      local text = string.gsub(ins.asm, "%%(%a%w*)", function(spec)
        local fpreg = spec:sub(1, 1) == "f"
        local name = fpreg and spec:sub(2) or spec
        local v = f[name]
        if v == nil then return "?" end
        if name:sub(1, 1) == "x" then return (fpreg and "f" or "x") .. tostring(v) end
        if defs[name] and defs[name].signed then
          local n = signed(v)
          return tostring(math.floor(n))
        end
        return tostring(v)
      end)
      return text
    end
  end
  return nil
end
