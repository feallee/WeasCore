-- Copyright (C) weas.top team. All rights reserved.

-- ============================================================================
-- Shared instruction-behaviour helpers / core ISA module
--
-- This Lua module is embedded at compile time (include_str!) and registered by
-- the host as `package.loaded.core`, so an ISA script obtains it with
-- `require("core")`.  Its `isa(t)` entry point declares the ISA configuration
-- (the old `profile{...}` call): it asks the host to apply the configuration
-- and installs the `core` helper object built for that xlen.
--
-- `core` wraps the host-provided standard objects (X / FR / Mem / Csr / pc /
-- set_pc / raise / legacy) into the helpers instruction scripts call.  RV32 and
-- RV64 have substantially different arithmetic (32-bit doubles vs FFI int64 +
-- FP bit-casting), so each ISA keeps its own branch in `factory` below; they
-- share the same `core` contract and the same module.
-- ============================================================================

local function factory(xlen)
  if xlen == 64 then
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
    local function d2bits(x)
      DU.d = x; return DU.w.lo, DU.w.hi
    end
    local function bits2d(lo, hi)
      DU.w.lo = lo; DU.w.hi = hi; return DU.d
    end
    local function f2bits(x)
      FU.f = x; return FU.u
    end
    local function bits2f(w)
      FU.u = w; return FU.f
    end
    local function f32(x)
      FU.f = x; return FU.f
    end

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

    local bits = {
      pack = pack,
      lohi = lohi,
      low32 = low32,
      f2bits = f2bits,
      bits2f = bits2f,
      d2bits = d2bits,
      bits2d = bits2d,
      round_s = f32
    }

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
    local function fsign(x)
      local _, hi = d2bits(x); return hi >= 0x80000000
    end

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
    local function br(f, cond) set_pc(cond and jal_target(f.imm) or next_pc(4)) end

    local function amo(f, width, op)
      local addr = rd(f.xs1)
      local old
      if width == 8 then
        local lo, hi = Mem:words64(addr); old = pack(lo, hi)
      else
        old = Mem:read(width, addr)
      end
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
      if width == 8 then
        local lo, hi = Mem:words64(addr); v = pack(lo, hi)
      else
        v = sext(Mem:read(width, addr), 32)
      end
      wr(f.xd, v)
    end
    local function sc(f, width)
      local addr = rd(f.xs1)
      if reservation ~= addr then
        wr(f.xd, 1); return
      end
      store_mem(width, addr, rd(f.xs2)); reservation = nil; wr(f.xd, 0)
    end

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
        if frac then return 512 end
        return neg and 1 or 128
      end
      if exp == 0 then
        if frac then return neg and 4 or 32 end
        return neg and 8 or 16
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
    -- Host-object proxies: instruction scripts reach these through core only.
    local function core_getpc() return pc end
    local function core_setpc(v) set_pc(v) end
    local function core_raise(c) raise(c) end
    local function core_mret() mret() end
    local function core_wfi() wfi() end
    local function core_mem_read(w, a) return Mem:read(w, a) end
    local function core_mem_write(w, a, v) Mem:write(w, a, v) end
    local function core_mem_write64(a, lo, hi) Mem:write64(a, lo, hi) end
    local function core_mem_words64(a) return Mem:words64(a) end

    return {
      getpc = core_getpc,
      setpc = core_setpc,
      raise = core_raise,
      mret = core_mret,
      wfi = core_wfi,
      legacy = legacy,
      mem_read = core_mem_read,
      mem_write = core_mem_write,
      mem_write64 = core_mem_write64,
      mem_words64 = core_mem_words64,
      B = B,
      M32 = M32,
      bit_band = bit_band,
      bit_bor = bit_bor,
      bit_bxor = bit_bxor,
      bit_bnot = bit_bnot,
      bit_lshift = bit_lshift,
      bit_rshift = bit_rshift,
      u32 = u32,
      words = words,
      pack = pack,
      low32 = low32,
      lohi = lohi,
      tonum = tonum,
      d2bits = d2bits,
      bits2d = bits2d,
      f2bits = f2bits,
      bits2f = bits2f,
      f32 = f32,
      mul32 = mul32,
      band = band,
      bor = bor,
      bxor = bxor,
      bnot = bnot,
      BADD = BADD,
      BSUB = BSUB,
      lshift = lshift,
      rshift = rshift,
      sra = sra,
      sext = sext,
      signed = signed,
      ult = ult,
      SLT = SLT,
      ULT = ULT,
      SRA = SRA,
      SEXT = SEXT,
      mul = mul,
      mul128 = mul128,
      mulhu = mulhu,
      mulh = mulh,
      mulhsu = mulhsu,
      BAND = BAND,
      BOR = BOR,
      BXOR = BXOR,
      BNOT = BNOT,
      LSHIFT = LSHIFT,
      RSHIFT = RSHIFT,
      MIN64 = MIN64,
      idiv = idiv,
      idivu = idivu,
      irem = irem,
      iremu = iremu,
      norm = norm,
      sext32 = sext32,
      bits = bits,
      rd = rd,
      wr = wr,
      frd = frd,
      fwr = fwr,
      fsign = fsign,
      csr_read = csr_read,
      csr_write = csr_write,
      store_mem = store_mem,
      link_value = link_value,
      auipc_value = auipc_value,
      jal_target = jal_target,
      jalr_target = jalr_target,
      next_pc = next_pc,
      br = br,
      amo = amo,
      lr = lr,
      sc = sc,
      fmvxw = fmvxw,
      fmvxd = fmvxd,
      fmvwx = fmvwx,
      fmvdx = fmvdx,
      I32MIN = I32MIN,
      I32MAX = I32MAX,
      U32MAX = U32MAX,
      I64MAX = I64MAX,
      TWO63 = TWO63,
      rne = rne,
      cvt_w = cvt_w,
      cvt_wu = cvt_wu,
      cvt_l = cvt_l,
      cvt_lu = cvt_lu,
      fclassbits = fclassbits,
      fclassd = fclassd,
      fclasss = fclasss,
    }
  else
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

    local function rd(i)
      if i == 0 then return 0 end
      local lo = X:read(i)
      return lo
    end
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
    local function idivu(a, b)
      if b == 0 then return MASK end
      return math.floor(a / b)
    end
    local function irem(a, b)
      if b == 0 then return a end
      local sa, sb = signed(a), signed(b)
      if sa == -0x80000000 and sb == -1 then return 0 end
      return band(sa - mul32(idivq(sa, sb), sb), MASK)
    end
    local function iremu(a, b)
      if b == 0 then return a end
      return a % b
    end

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
      if op == "add" then
        new = band(old + v, MASK)
      elseif op == "xor" then
        new = bxor(old, v)
      elseif op == "and" then
        new = band(old, v)
      elseif op == "or" then
        new = bor(old, v)
      elseif op == "swap" then
        new = v
      elseif op == "min" then
        new = signed(old) < signed(v) and old or v
      elseif op == "max" then
        new = signed(old) > signed(v) and old or v
      elseif op == "minu" then
        new = old < v and old or v
      elseif op == "maxu" then
        new = old > v and old or v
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
      if lr_addr == a then
        Mem:write(4, a, rd(f.xs2)); wr(f.xd, 0)
      else
        wr(f.xd, 1)
      end
      lr_addr = nil
    end

    -- Host-object proxies: instruction scripts reach these through core only.
    local function core_getpc() return pc end
    local function core_setpc(v) set_pc(v) end
    local function core_raise(c) raise(c) end
    local function core_mret() mret() end
    local function core_wfi() wfi() end
    local function core_csr_read(n) return Csr:read(n) end
    local function core_csr_write(n, v) Csr:write(n, v) end
    local function core_mem_read(w, a) return Mem:read(w, a) end
    local function core_mem_write(w, a, v) Mem:write(w, a, v) end

    return {
      ub = ub,
      band = band,
      bor = bor,
      bxor = bxor,
      bnot = bnot,
      getpc = core_getpc,
      setpc = core_setpc,
      raise = core_raise,
      mret = core_mret,
      wfi = core_wfi,
      legacy = legacy,
      csr_read = core_csr_read,
      csr_write = core_csr_write,
      mem_read = core_mem_read,
      mem_write = core_mem_write,
      lshift = lshift,
      rshift = rshift,
      BAND = BAND,
      BOR = BOR,
      BXOR = BXOR,
      BNOT = BNOT,
      LSHIFT = LSHIFT,
      RSHIFT = RSHIFT,
      MASK = MASK,
      SIGN = SIGN,
      rd = rd,
      wr = wr,
      sext = sext,
      signed = signed,
      sra = sra,
      mul32 = mul32,
      mulhu = mulhu,
      mulh = mulh,
      mulhsu = mulhsu,
      idivq = idivq,
      idiv = idiv,
      idivu = idivu,
      irem = irem,
      iremu = iremu,
      br = br,
      amo = amo,
      lr = lr,
      sc = sc,
    }
  end
end

-- Module API used by ISA scripts.

-- ============================================================================
-- ISA engine (moved here from the instruction scripts)
--
-- `isa()` initialises per-ISA state and installs a global `insn` constructor so
-- an ISA script is a pure instruction table.  `install()` (called by the host
-- after the script runs) compiles the table and exposes step/disasm to Lua.
-- RV32 and RV64 keep separate engine bodies because their number semantics
-- (unsigned doubles vs FFI int64) require different bit operations.
-- ============================================================================
local state = nil -- set by isa(): { xlen, core, insns, seen_name, seen_enc }

local function new_insn(st)
  if st.xlen == 64 then
    return function(t)
      local insns, seen_name, seen_enc, core = st.insns, st.seen_name, st.seen_enc, st.core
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
      assert(core.bit_band(t.match, core.bit_bnot(t.mask)) % 0x100000000 == 0,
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
  else
    return function(t)
      local insns, seen_name, seen_enc, core = st.insns, st.seen_name, st.seen_enc, st.core
      local name = t.name
      assert(type(name) == "string" and name ~= "", "insn: missing name")
      assert(not seen_name[name], "duplicate insn name: " .. name)
      assert(type(t.asm) == "string" and t.asm ~= "", name .. ": missing asm")
      assert(type(t.exec) == "function", name .. ": exec must be a function")
      local len = t.len or 32
      assert(len == 16 or len == 32, name .. ": len must be 16 or 32")
      local hi_mask = 2 ^ len - 1
      assert(t.match and t.mask, name .. ": missing match/mask")
      assert(core.band(t.match, hi_mask) == t.match, name .. ": match out of range")
      assert(core.band(t.mask, hi_mask) == t.mask, name .. ": mask out of range")
      assert(core.band(core.band(t.match, core.bnot(t.mask)), hi_mask) == 0,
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
  end
end

local function build_engine32(insns, core)
  local by16, by32 = {}, {}
  for i = 1, #insns do
    local t = insns[i]
    local len, match = t.len or 32, t.match
    if len == 16 then
      local key = core.band(match, 3) * 8 + core.band(core.rshift(match, 13), 7)
      by16[key] = by16[key] or {}
      by16[key][#by16[key] + 1] = t
    else
      local key = core.band(match, 0x7F)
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
      if type(spec[1]) == "table" then
        segs, extra = spec, spec
      else
        segs, extra = { spec }, spec
      end
      local list, total = {}, 0
      for i = 1, #segs do
        list[i] = segs[i]
        total = total + (segs[i][1] - segs[i][2] + 1)
      end
      out[#out + 1] = {
        name = name,
        segs = list,
        width = total,
        signed = extra.signed == true,
        shift = extra.shift,
        add = extra.add
      }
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
        v = core.band(core.rshift(w, s[2]), core.lshift(1, s[1] - s[2] + 1) - 1)
      else
        for j = 1, n do
          local s = segs[j]
          local width = s[1] - s[2] + 1
          v = core.bor(core.lshift(v, width), core.band(core.rshift(w, s[2]), core.lshift(1, width) - 1))
        end
      end
      if d.signed then v = core.sext(v, d.width) end
      if d.shift then v = core.lshift(v, d.shift) end
      if d.add then v = v + d.add end
      f[d.name] = v
    end
    return f
  end

  local function step()
    local word, len = Mem:fetch(pc)
    local list, w
    if len == 2 then
      w = core.band(word, 0xFFFF)
      list = by16[core.band(w, 3) * 8 + core.band(core.rshift(w, 13), 7)]
    else
      w = word
      list = by32[core.band(word, 0x7F)]
    end
    if list then
      for i = 1, #list do
        local ins = list[i]
        if core.band(w, ins.mask) == ins.match then
          ins.exec(decode(ins, w))
          if not ins.jumps then set_pc(core.band(pc + len, core.MASK)) end
          return
        end
      end
    end
    raise(2)
  end

  local function isa_count() return #insns end
  local function isa_has(name)
    for i = 1, #insns do if insns[i].name == name then return true end end
    return false
  end

  local function disasm(word, lent)
    local is16 = lent == 2 or lent == 16
    if not lent then is16 = core.band(word, 3) ~= 3 end
    local list, w
    if is16 then
      w = core.band(word, 0xFFFF)
      list = by16[core.band(w, 3) * 8 + core.band(core.rshift(w, 13), 7)]
    else
      w = word
      list = by32[core.band(word, 0x7F)]
    end
    if not list then return nil end
    for i = 1, #list do
      local ins = list[i]
      if core.band(w, ins.mask) == ins.match then
        local f = decode(ins, w)
        local defs = {}
        for j = 1, #ins._fields do
          local d = ins._fields[j]; defs[d.name] = d
        end
        local text = string.gsub(ins.asm, "%%(%a%w*)", function(spec)
          local fpreg = spec:sub(1, 1) == "f"
          local name = fpreg and spec:sub(2) or spec
          local v = f[name]
          if v == nil then return "?" end
          if name:sub(1, 1) == "x" then return (fpreg and "f" or "x") .. tostring(v) end
          if defs[name] and defs[name].signed then return tostring(core.signed(v)) end
          return tostring(v)
        end)
        return text
      end
    end
    return nil
  end
  return step, isa_count, isa_has, disasm
end

local function build_engine64(insns, core)
  local by16, by32 = {}, {}
  for i = 1, #insns do
    local t = insns[i]
    local len, match = t.len or 32, t.match
    if len == 16 then
      local key = core.bit_band(match, 3) * 8 + core.bit_band(core.bit_rshift(match, 13), 7)
      by16[key] = by16[key] or {}
      by16[key][#by16[key] + 1] = t
    else
      local key = core.bit_band(match, 0x7F)
      by32[key] = by32[key] or {}
      by32[key][#by32[key] + 1] = t
    end
  end

  local function compile(vars)
    local out = {}
    if not vars then return out end
    for name, spec in pairs(vars) do
      local segs, extra
      if type(spec[1]) == "table" then
        segs, extra = spec, spec
      else
        segs, extra = { spec }, spec
      end
      local list, total = {}, 0
      for i = 1, #segs do
        list[i] = segs[i]
        total = total + (segs[i][1] - segs[i][2] + 1)
      end
      out[#out + 1] = {
        name = name,
        segs = list,
        width = total,
        signed = extra.signed == true,
        shift = extra.shift,
        add = extra.add
      }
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
        v = core.bit_band(math.floor(w / (2 ^ s[2])), 2 ^ width - 1)
      else
        for j = 1, n do
          local s = segs[j]; local width = s[1] - s[2] + 1
          v = v * (2 ^ width) + core.bit_band(math.floor(w / (2 ^ s[2])), 2 ^ width - 1)
        end
      end
      if d.signed then v = core.sext(v, d.width) end
      if d.shift then v = core.bit_lshift(v, d.shift) end
      if d.add then v = v + d.add end
      f[d.name] = v
    end
    return f
  end

  local function step()
    local word, len = Mem:fetch(pc)
    local list, w
    if len == 2 then
      w = core.bit_band(word, 0xFFFF)
      list = by16[core.bit_band(w, 3) * 8 + core.bit_band(core.bit_rshift(w, 13), 7)]
    else
      w = word
      list = by32[core.bit_band(word, 0x7F)]
    end
    if list then
      for i = 1, #list do
        local ins = list[i]
        if core.bit_band(w, ins.mask) % 0x100000000 == ins.match then
          ins.exec(decode(ins, w))
          if not ins.jumps then set_pc(core.next_pc(len)) end
          return
        end
      end
    end
    raise(2)
  end

  local function isa_count() return #insns end
  local function isa_has(name)
    for i = 1, #insns do if insns[i].name == name then return true end end
    return false
  end

  local function disasm(word, lent)
    local is16 = lent == 2 or lent == 16
    if not lent then is16 = core.bit_band(word, 3) ~= 3 end
    local list, w
    if is16 then
      w = core.bit_band(word, 0xFFFF)
      list = by16[core.bit_band(w, 3) * 8 + core.bit_band(core.bit_rshift(w, 13), 7)]
    else
      w = word
      list = by32[core.bit_band(word, 0x7F)]
    end
    if not list then return nil end
    for i = 1, #list do
      local ins = list[i]
      if core.bit_band(w, ins.mask) % 0x100000000 == ins.match then
        local f = decode(ins, w)
        local defs = {}
        for j = 1, #ins._fields do
          local d = ins._fields[j]; defs[d.name] = d
        end
        local text = string.gsub(ins.asm, "%%(%a%w*)", function(spec)
          local fpreg = spec:sub(1, 1) == "f"
          local name = fpreg and spec:sub(2) or spec
          local v = f[name]
          if v == nil then return "?" end
          if name:sub(1, 1) == "x" then return (fpreg and "f" or "x") .. tostring(v) end
          if defs[name] and defs[name].signed then
            local n = core.signed(v)
            return tostring(math.floor(n))
          end
          return tostring(v)
        end)
        return text
      end
    end
    return nil
  end
  return step, isa_count, isa_has, disasm
end

local M = {}

function M.isa(t)
  profile(t)
  local core = factory(t.xlen)
  _G.core = core
  state = { xlen = t.xlen, core = core, insns = {}, seen_name = {}, seen_enc = {} }
  _G.insn = new_insn(state)
  return M
end

function M.install()
  local step, isa_count, isa_has, disasm
  if state.xlen == 64 then
    step, isa_count, isa_has, disasm = build_engine64(state.insns, state.core)
  else
    step, isa_count, isa_has, disasm = build_engine32(state.insns, state.core)
  end
  _G.step = step
  _G.isa_count = isa_count
  _G.isa_has = isa_has
  _G.disasm = disasm
  return M
end

return M
