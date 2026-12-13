-- ============================================================================
-- Shared kernel infrastructure for rv32imac.lua / rv64imac.lua
--
-- Provides:
--   * isa()     — injects all shared helpers into the caller script's env
--   * bits32()  — LuaJIT-compatible 32-bit arithmetic helpers
--   * bits64()  — 64-bit arithmetic helpers (pairs of 32-bit halves)
--   * field()   — instruction bit-field extraction
--   * fetch()   — 16/32-bit instruction fetch
--   * registry()— instruction registration / decode / step engine
--
-- ISA scripts only declare their profile and instruction templates;
-- everything else lives here. The engine owns no architectural state; it
-- accesses host-injected globals (X / pc / Mem / Csr / raise / set_pc / mret /
-- wfi) only at call time.
-- ============================================================================

local M = {}

-- ---------------------------------------------------------------------------
-- 32-bit arithmetic on LuaJIT doubles
-- ---------------------------------------------------------------------------
function M.bits32()
  local bit_band, bit_bor, bit_bxor, bit_bnot = bit.band, bit.bor, bit.bxor, bit.bnot
  local bit_lshift, bit_rshift = bit.lshift, bit.rshift
  local MASK, SIGN = 0xFFFFFFFF, 0x80000000
  local B = { xlen = 32, mask = MASK, sign = SIGN }

  local function u(x)
    return x % 0x100000000
  end
  local function tobits(x)
    x = x % 0x100000000
    if x >= SIGN then x = x - 0x100000000 end
    return x
  end

  function B.band(a, b) return u(bit_band(tobits(a), tobits(b))) end
  function B.bor(a, b) return u(bit_bor(tobits(a), tobits(b))) end
  function B.bxor(a, b) return u(bit_bxor(tobits(a), tobits(b))) end
  function B.bnot(a) return u(bit_bnot(tobits(a))) end

  function B.lshift(a, n)
    if n >= 32 then return 0 end
    return u(bit_lshift(tobits(a), n))
  end
  function B.rshift(a, n)
    if n >= 32 then return 0 end
    return u(bit_rshift(tobits(a), n))
  end

  function B.add(a, b) return u(a + b) end
  function B.sub(a, b) return u(a - b) end

  -- (a * b) mod 2^32，16 位分块避免 double 丢失 64 位乘积低位
  function B.mul(a, b)
    local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
    local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
    local mid = (a1 * b0 + a0 * b1) % 0x10000
    return B.band(a0 * b0 + mid * 0x10000, MASK)
  end

  function B.sext(v, bits)
    local m = B.lshift(1, bits - 1)
    v = B.band(v, B.lshift(1, bits) - 1)
    if B.band(v, m) ~= 0 then
      return B.band(B.bor(v, B.bnot(B.lshift(1, bits) - 1)), MASK)
    end
    return v
  end

  function B.signed(v)
    return B.band(v, SIGN) ~= 0 and (v - 0x100000000) or v
  end

  function B.sra(v, n)
    n = B.band(n, 31)
    if n == 0 then return B.band(v, MASK) end
    if B.band(v, SIGN) ~= 0 then
      return B.band(B.bor(B.rshift(v, n), B.lshift(MASK, 32 - n)), MASK)
    end
    return B.band(B.rshift(v, n), MASK)
  end

  function B.mulhu(a, b)
    local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
    local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
    local p00, p01 = a0 * b0, a0 * b1
    local p10, p11 = a1 * b0, a1 * b1
    local mid = math.floor(p00 / 0x10000) + (p01 % 0x10000) + (p10 % 0x10000)
    return B.band(p11 + math.floor(p01 / 0x10000) + math.floor(p10 / 0x10000)
      + math.floor(mid / 0x10000), MASK)
  end

  function B.mulh(a, b)
    local hi = B.mulhu(a, b)
    if B.signed(a) < 0 then hi = B.band(hi - b, MASK) end
    if B.signed(b) < 0 then hi = B.band(hi - a, MASK) end
    return hi
  end

  function B.mulhsu(a, b)
    local hi = B.mulhu(a, b)
    if B.signed(a) < 0 then hi = B.band(hi - b, MASK) end
    return hi
  end

  function B.idivq(sa, sb)
    local q = math.floor(sa / sb)
    if (sa % sb) ~= 0 and ((sa < 0) ~= (sb < 0)) then q = q + 1 end
    return q
  end

  function B.idiv(a, b)
    if b == 0 then return MASK end
    local sa, sb = B.signed(a), B.signed(b)
    if sa == -0x80000000 and sb == -1 then return 0x80000000 end
    return B.band(B.idivq(sa, sb), MASK)
  end

  function B.idivu(a, b)
    if b == 0 then return MASK end
    return math.floor(a / b)
  end

  function B.irem(a, b)
    if b == 0 then return a end
    local sa, sb = B.signed(a), B.signed(b)
    if sa == -0x80000000 and sb == -1 then return 0 end
    return B.band(sa - B.mul(B.idivq(sa, sb), sb), MASK)
  end

  function B.iremu(a, b)
    if b == 0 then return a end
    return a % b
  end

  return B
end

-- ---------------------------------------------------------------------------
-- Bit-field extraction
-- ---------------------------------------------------------------------------
-- ---------------------------------------------------------------------------
-- 64-bit arithmetic on LuaJIT doubles, represented as signed 64-bit values.
-- All bit ops split into 32-bit halves so no precision is lost.
-- ---------------------------------------------------------------------------
function M.bits64()
  local ffi = require("ffi")
  local bit_band, bit_bor, bit_bxor, bit_bnot = bit.band, bit.bor, bit.bxor, bit.bnot
  local bit_lshift, bit_rshift = bit.lshift, bit.rshift
  local B = { xlen = 64, mask = -1, sign = 0x8000000000000000 }
  local i64 = ffi.new
  local I64_2P32 = i64("int64_t", 0x100000000)

  local function u32(x) return x % 0x100000000 end

  local function words(x)
    if type(x) == "number" then
      return x % 0x100000000, math.floor(x / 0x100000000) % 0x100000000
    end
    return tonumber(bit_band(x, 0xFFFFFFFF)),
           tonumber(bit_band(bit_rshift(x, 32), 0xFFFFFFFF))
  end

  local function pack(lo, hi)
    lo = u32(lo)
    hi = u32(hi)
    local signed_hi = hi >= 0x80000000 and hi - 0x100000000 or hi
    -- Hand back a plain double only when the whole 64-bit value is exactly
    -- representable (|v| <= 2^53 - 2^32, i.e. the high word is small).  The
    -- decision must be made on the 32-bit halves: converting an int64 that is
    -- one past -2^53 to a double rounds it *onto* -2^53 and would silently
    -- drop the low bits (that corrupted bootmem bitmaps during vmlinux boot).
    if signed_hi >= -2097152 and signed_hi <= 2097151 then
      return signed_hi * 0x100000000 + lo
    end
    if signed_hi == 2097152 and lo == 0 then return 9007199254740992 end
    return i64("int64_t", signed_hi) * I64_2P32 + i64("int64_t", lo)
  end

  function B.low32(v) local lo = words(v); return lo end
  function B.lohi(v) return words(v) end
  function B.tonum(v)
    if type(v) == "number" then return v end
    return tonumber(v)
  end
  function B.pack(lo, hi) return pack(lo, hi) end

  -- ------------------------------------------------------------------
  -- IEEE-754 payload helpers for the F/D extension.  FP registers hold
  -- Lua doubles, so only the raw-bits transfers and single-precision
  -- rounding need the FFI unions.
  -- ------------------------------------------------------------------
  local DU = ffi.new([[union { double d; struct { uint32_t lo, hi; } w; }]])
  local FU = ffi.new([[union { float f; uint32_t u; }]])
  function B.d2bits(x) DU.d = x; return DU.w.lo, DU.w.hi end
  function B.bits2d(lo, hi) DU.w.lo = lo; DU.w.hi = hi; return DU.d end
  function B.f2bits(x) FU.f = x; return FU.u end
  function B.bits2f(w) FU.u = w; return FU.f end
  function B.round_s(x) FU.f = x; return FU.f end

  local function mul32(a, b)
    local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
    local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
    local p00, p01 = a0 * b0, a0 * b1
    local p10, p11 = a1 * b0, a1 * b1
    local mid = math.floor(p00 / 0x10000) + (p01 % 0x10000) + (p10 % 0x10000)
    local lo = (p00 % 0x10000) + (mid % 0x10000) * 0x10000
    local hi = p11 + math.floor(p01 / 0x10000) + math.floor(p10 / 0x10000)
      + math.floor(mid / 0x10000)
    return u32(lo), u32(hi)
  end

  function B.band(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    return pack(u32(bit_band(al, bl)), u32(bit_band(ah, bh)))
  end
  function B.bor(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    return pack(u32(bit_bor(al, bl)), u32(bit_bor(ah, bh)))
  end
  function B.bxor(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    return pack(u32(bit_bxor(al, bl)), u32(bit_bxor(ah, bh)))
  end
  function B.bnot(a)
    local lo, hi = words(a)
    return pack(u32(bit_bnot(lo)), u32(bit_bnot(hi)))
  end

  function B.add(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    local lo = al + bl
    return pack(lo % 0x100000000, ah + bh + math.floor(lo / 0x100000000))
  end
  function B.neg(a) return B.add(B.bnot(a), 1) end
  function B.sub(a, b) return B.add(a, B.neg(b)) end

  function B.lshift(a, n)
    n = n % 64
    if n == 0 then return a end
    local lo, hi = words(a)
    if n < 32 then
      return pack(
        u32(bit_lshift(lo, n)),
        u32(bit_bor(bit_lshift(hi, n), bit_rshift(lo, 32 - n)))
      )
    end
    return pack(0, u32(bit_lshift(lo, n - 32)))
  end

  function B.rshift(a, n)
    n = n % 64
    if n == 0 then return a end
    local lo, hi = words(a)
    if n < 32 then
      return pack(
        u32(bit_bor(bit_rshift(lo, n), bit_lshift(hi, 32 - n))),
        u32(bit_rshift(hi, n))
      )
    end
    return pack(u32(bit_rshift(hi, n - 32)), 0)
  end

  function B.sra(a, n)
    n = n % 64
    if n == 0 then return a end
    local _, hi = words(a)
    local r = B.rshift(a, n)
    if hi >= 0x80000000 then
      return B.bor(r, B.bnot(B.rshift(-1, n)))
    end
    return r
  end

  function B.sext(v, bits)
    if bits >= 64 then return v end
    local m = B.lshift(1, bits - 1)
    local top = B.add(B.lshift(1, bits), -1)
    v = B.band(v, top)
    if B.band(v, m) ~= 0 then
      return B.bor(v, B.bnot(top))
    end
    return v
  end

  function B.signed(v)
    local lo, hi = words(v)
    if hi >= 0x80000000 then hi = hi - 0x100000000 end
    return hi * 0x100000000 + lo
  end

  function B.ult(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    if ah ~= bh then return ah < bh end
    return al < bl
  end

  function B.slt(a, b) return B.signed(a) < B.signed(b) end

  function B.mul(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    local lo, hi = mul32(al, bl)
    local l1 = mul32(al, bh)
    local l2 = mul32(ah, bl)
    return pack(lo, hi + l1 + l2)
  end

  local function mul128(a, b)
    local al, ah = words(a)
    local bl, bh = words(b)
    local lo00, hi00 = mul32(al, bl)
    local lo01, hi01 = mul32(al, bh)
    local lo10, hi10 = mul32(ah, bl)
    local _, hi11 = mul32(ah, bh)
    local mid = hi00 + lo01 + lo10
    return pack(mid % 0x100000000,
      hi11 + hi01 + hi10 + math.floor(mid / 0x100000000))
  end

  function B.mulhu(a, b) return mul128(a, b) end
  function B.mulh(a, b)
    local hi = B.mulhu(a, b)
    if B.slt(a, 0) then hi = B.sub(hi, b) end
    if B.slt(b, 0) then hi = B.sub(hi, a) end
    return hi
  end
  function B.mulhsu(a, b)
    local hi = B.mulhu(a, b)
    if B.slt(a, 0) then hi = B.sub(hi, b) end
    return hi
  end

  return B
end

function M.field(B, word, hi, lo)
  return B.band(B.rshift(word, lo), B.lshift(1, hi - lo + 1) - 1)
end

-- ---------------------------------------------------------------------------
-- Fetch: 16-bit prefix decides 16/32-bit length
-- ---------------------------------------------------------------------------
function M.fetch(B)
  -- One host call reads both halves (and keeps the trap address at the
  -- instruction start), which halves the per-instruction callback count.
  return function()
    if B.band(pc, 1) ~= 0 then raise(0) end
    return Mem:fetch(pc)
  end
end

-- ---------------------------------------------------------------------------
-- Instruction registry / decoder / step engine
-- ---------------------------------------------------------------------------
function M.registry(B)
  local bit = require("bit")
  local band, bor, lshift, rshift = bit.band, bit.bor, bit.lshift, bit.rshift
  local by16, by32 = {}, {}
  local seen_name, seen_enc = {}, {}
  local count = 0
  local fetch = M.fetch(B)

  local function compile(f)
    local out = {}
    if not f then return out end
    for name, spec in pairs(f) do
      local segs, extra
      if type(spec[1]) == "table" then segs, extra = spec, spec
      else segs, extra = { spec }, spec end
      local list, total = {}, 0
      for i = 1, #segs do
        list[i] = segs[i]
        total = total + (segs[i][1] - segs[i][2] + 1)
      end
      out[#out + 1] = {
        name   = name,
        segs   = list,
        width  = total,
        signed = extra.signed == true,
        shift  = extra.shift,
        add    = extra.add,
      }
    end
    return out
  end

  local reg = {}

  -- Field extraction runs for every instruction, so it stays on 32-bit
  -- integer ops: the encoding is at most 32 bits wide, and the halves-based
  -- 64-bit helpers cost several float operations per field.
  function reg.decode(ins, word)
    -- The field table is reused per instruction: allocating one per step cost
    -- a table (plus GC work) for every instruction of a 24M-instruction boot.
    -- Every declared field is rewritten below, so stale values cannot leak.
    local f = ins.f
    local defs = ins.fields
    local w = word % 0x100000000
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
      if d.signed then v = B.sext(v, d.width) end
      if d.shift then v = lshift(v, d.shift) end
      if d.add then v = v + d.add end
      f[d.name] = v
    end
    return f
  end

  function reg.insn(t)
    local name = t.name
    assert(type(name) == "string" and name ~= "", "insn: missing name")
    assert(not seen_name[name], "duplicate insn name: " .. name)
    assert(type(t.exec) == "function", name .. ": exec must be a function")

    local len = t.len or 32
    assert(len == 16 or len == 32, name .. ": len must be 16 or 32")
    local hi_mask = B.lshift(1, len) - 1
    assert(t.match and t.mask, name .. ": missing match/mask")
    assert(B.band(t.match, hi_mask) == t.match, name .. ": match out of range")
    assert(B.band(t.mask, hi_mask) == t.mask, name .. ": mask out of range")
    assert(B.band(B.band(t.match, B.bnot(t.mask)), hi_mask) == 0,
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
    count = count + 1

    local ins = { name = name, value = t.match, mask = t.mask, len = len,
                  fields = compile(t.vars), exec = t.exec, f = {},
                  jumps = t.jumps == true }
    local list
    if len == 16 then
      local key = B.band(t.match, 3) * 8 + B.band(B.rshift(t.match, 13), 7)
      by16[key] = by16[key] or {}
      list = by16[key]
    else
      list = by32[B.band(t.match, 0x7F)] or {}
      by32[B.band(t.match, 0x7F)] = list
    end
    list[#list + 1] = ins
  end

  function reg.step()
    local word, len = fetch()

    local list, w
    if len == 2 then
      w = B.band(word, 0xFFFF)
      list = by16[B.band(w, 3) * 8 + B.band(B.rshift(w, 13), 7)]
    else
      w = word
      list = by32[B.band(word, 0x7F)]
    end

    if list then
      for i = 1, #list do
        local ins = list[i]
        if B.band(w, ins.mask) == ins.value then
          ins.exec(reg.decode(ins, w))
          if not ins.jumps then
            if next_pc then set_pc(next_pc(len)) else set_pc(B.add(pc, len)) end
          end
          return
        end
      end
    end

    raise(2)
  end

  function reg.count() return count end
  function reg.has(name) return seen_name[name] == true end

  function reg.install()
    _G.isa_count = reg.count
    _G.isa_has = reg.has
  end

  function reg.install_step()
    _G.step = reg.step
    -- Batch entry point: run up to `n` instructions without returning to the
    -- host between them.  `tick(pc)` (host-provided) services timers, halt
    -- checks and returns true when the host needs to take over (pending trap
    -- or the program stopped).  This removes one host->Lua call per
    -- instruction, which dominated long boots.
    local tick = _G.tick
    _G.run = function(n)
      local i = 0
      while i < n do
        reg.step()
        i = i + 1
        if tick and tick(pc) then break end
      end
      return i
    end
  end

  return reg
end

-- ---------------------------------------------------------------------------
-- ISA script environment
-- ---------------------------------------------------------------------------
-- A kernel script declares everything in one profile table, then lists its
-- instruction templates:
--
--   require("common").isa{
--     name="rv32imac", xlen=32, ...          -- xlen/abi decide the helpers
--   }
--
--   insn{ name="add", match=..., mask=..., vars=R,
--         exec=function(f) wr(f.xd, rd(f.xs1) + rd(f.xs2)) end }
--
-- isa() forwards the table to the host's profile(), derives xlen/legacy from
-- it (so xlen is stated only once), and injects all shared helpers into the
-- caller's environment. Decode tables are live, so step()/isa_count() are
-- installed before the insn{...} blocks run.
function M.isa(profile)
  profile = profile or {}
  _G.profile(profile)
  local xlen = profile.xlen == 64 and 64 or 32
  local legacy = profile.abi == "angel"
  local B = xlen == 64 and M.bits64() or M.bits32()
  local env = setmetatable({}, { __index = _G })
  env.bits = B

  -- Field groups: bit ranges only, shared by both XLENs.
  local R  = { xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} }
  local I  = { imm = {31,20, signed=true}, xs1 = {19,15}, xd = {11,7} }
  local IL = { imm = {24,20}, xs1 = {19,15}, xd = {11,7} }
  local S  = { imm = {{31,25},{11,7}, signed=true}, xs2 = {24,20}, xs1 = {19,15} }
  local Bf = { imm = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
               xs2 = {24,20}, xs1 = {19,15} }
  local J  = { imm = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1}, xd = {11,7} }
  local U  = { imm = {31,12}, xd = {11,7} }
  local CSR  = { csr = {31,20}, xs1 = {19,15}, xd = {11,7} }
  local CSRI = { csr = {31,20}, uimm = {19,15}, xd = {11,7} }
  env.R, env.I, env.IL, env.S, env.B = R, I, IL, S, Bf
  env.J, env.U, env.CSR, env.CSRI = J, U, CSR, CSRI

  local BAND, BOR, BXOR, BNOT = B.band, B.bor, B.bxor, B.bnot
  local LSHIFT, RSHIFT = B.lshift, B.rshift
  env.BAND, env.BOR, env.BXOR, env.BNOT = BAND, BOR, BXOR, BNOT
  env.LSHIFT, env.RSHIFT = LSHIFT, RSHIFT

  local rd, wr, br, amo, lr, sc, next_pc

  if xlen == 32 then
    local MASK = 0xFFFFFFFF
    env.M32 = MASK
    function rd(i) if i == 0 then return 0 end return BAND(X[i], MASK) end
    function wr(i, v) if i ~= 0 then X[i] = BAND(v, MASK) end end
    env.sext, env.signed, env.sra = B.sext, B.signed, B.sra
    env.mul32, env.mulhu = B.mul, B.mulhu
    env.mulh, env.mulhsu = B.mulh, B.mulhsu
    env.idiv, env.idivu = B.idiv, B.idivu
    env.irem, env.iremu = B.irem, B.iremu

    function br(f, cond)
      if cond then set_pc(pc + f.imm) else set_pc(pc + 4) end
    end

    -- LR/SC reservation: any write invalidates it (single-hart, conservative).
    local lr_addr = nil
    function amo(f, op)
      local a = rd(f.xs1)
      if BAND(a, 3) ~= 0 then raise(6) end
      local old = Mem:read(4, a)
      local v = rd(f.xs2)
      local new
      if     op == "add"  then new = BAND(old + v, MASK)
      elseif op == "xor"  then new = BXOR(old, v)
      elseif op == "and"  then new = BAND(old, v)
      elseif op == "or"   then new = BOR(old, v)
      elseif op == "swap" then new = v
      elseif op == "min"  then new = B.signed(old) < B.signed(v) and old or v
      elseif op == "max"  then new = B.signed(old) > B.signed(v) and old or v
      elseif op == "minu" then new = old < v and old or v
      elseif op == "maxu" then new = old > v and old or v
      end
      Mem:write(4, a, new)
      wr(f.xd, old)
      lr_addr = nil
    end
    function lr(f)
      local a = rd(f.xs1)
      if BAND(a, 3) ~= 0 then raise(4) end
      lr_addr = a
      wr(f.xd, Mem:read(4, a))
    end
    function sc(f)
      local a = rd(f.xs1)
      if BAND(a, 3) ~= 0 then raise(6) end
      if lr_addr == a then
        Mem:write(4, a, rd(f.xs2))
        wr(f.xd, 0)
      else
        wr(f.xd, 1)
      end
      lr_addr = nil
    end
  else
    -- The host syncs XLO/XHI when these globals exist.
    if not _G.XLO then _G.XLO = {} end
    if not _G.XHI then _G.XHI = {} end
    local XLO, XHI = _G.XLO, _G.XHI
    local function norm(v) return v end
    local function sext32(v) return B.sext(v, 32) end
    function rd(i)
      if i == 0 then return 0 end
      if XLO[i] then return B.pack(XLO[i], XHI[i]) end
      return norm(X[i])
    end
    function wr(i, v)
      if i == 0 then return end
      X[i] = norm(v)
      XLO[i], XHI[i] = B.lohi(v)
    end

    env.BADD, env.BSUB = B.add, B.sub
    env.SRA, env.SEXT = B.sra, B.sext
    env.SLT, env.ULT = B.slt, B.ult
    env.mul, env.mulh = B.mul, B.mulh
    env.mulhsu, env.mulhu = B.mulhsu, B.mulhu
    env.norm, env.sext32 = norm, sext32
    env.LEGACY = legacy

    -- ---- F/D extension: soft-float on Lua doubles ------------------------
    -- FP registers keep ordinary Lua numbers (doubles); single-precision ops
    -- round through a float union so .s semantics stay exact.  The table is a
    -- global so the host can snapshot it like XLO/XHI.
    if not _G.FR then _G.FR = {} end
    local FR = _G.FR
    local function frd(i) return FR[i] or 0 end
    local function fwr(i, v) FR[i] = v end
    local function fsign(x) local _, hi = B.d2bits(x); return hi >= 0x80000000 end
    local function f32(x) return B.round_s(x) end
    env.frd, env.fwr, env.fsign, env.f32 = frd, fwr, fsign, f32
    env.f2bits, env.bits2f = B.f2bits, B.bits2f
    env.d2bits, env.bits2d = B.d2bits, B.bits2d

    local function csr_read(n)
      local lo, hi = Csr:words64(n)
      return B.pack(lo, hi)
    end
    local function csr_write(n, v)
      -- Exact hand-off: a double cannot hold a 64-bit CSR value (HTIF packets
      -- put the device tag in bits 63:56, and kernel addresses sit at
      -- 0xFFFFFFFF8xxxxxxx), so the two 32-bit halves travel separately.
      local lo, hi = B.lohi(v)
      Csr:write(n, lo, hi)
    end
    env.csr_read, env.csr_write = csr_read, csr_write

    local reservation = nil
    local function store_mem(width, addr, v)
      reservation = nil
      if width == 8 then
        local lo, hi = B.lohi(v)
        Mem:write64(addr, lo, hi)
      else
        -- Only the low word matters and it is exactly representable; going
        -- through a double first would round the byte being stored (the
        -- console ISR stores a whole FROMHOST packet with `sb`, so 0x6C would
        -- arrive as 0x70).
        Mem:write(width, addr, B.low32(v))
      end
    end
    env.store_mem = store_mem

    -- Angel ABI: PC arithmetic is 32-bit, results sign-extended to 64 bits.
    local function link_value()
      if legacy then return sext32(B.add(pc, 4)) end
      return B.add(pc, 4)
    end
    local function auipc_value(imm)
      local uimm = B.lshift(imm, 12)
      if legacy then return sext32(B.add(BAND(pc, 0xFFFFF000), uimm)) end
      return B.add(pc, sext32(uimm))
    end
    local function jal_target(imm)
      if legacy then return sext32(B.add(BAND(pc, 0xFFFFFFFF), imm)) end
      return B.add(pc, imm)
    end
    local function jalr_target(rs1, imm)
      if legacy then return sext32(B.add(BAND(rs1, 0xFFFFFFFF), imm)) end
      return BAND(B.add(rs1, imm), BNOT(1))
    end
    function next_pc(len)
      if legacy then return sext32(B.add(pc, len)) end
      return B.add(pc, len)
    end
    _G.next_pc = next_pc
    env.link_value, env.auipc_value = link_value, auipc_value
    env.jal_target, env.jalr_target = jal_target, jalr_target
    env.next_pc = next_pc

    function br(f, cond)
      set_pc(cond and jal_target(f.imm) or next_pc(4))
    end

    local MIN64 = -0x8000000000000000
    local function idiv(a, b)
      if b == 0 then return -1 end
      local sa, sb = B.signed(a), B.signed(b)
      if sa == MIN64 and sb == -1 then return MIN64 end
      local q = math.floor(sa / sb)
      if (sa % sb) ~= 0 and ((sa < 0) ~= (sb < 0)) then q = q + 1 end
      return norm(q)
    end
    local function idivu(a, b)
      if b == 0 then return -1 end
      local ua, ub = B.tonum(a), B.tonum(b)
      if ua < 0 then ua = ua + 0x10000000000000000 end
      if ub < 0 then ub = ub + 0x10000000000000000 end
      return norm(math.floor(ua / ub))
    end
    local function irem(a, b)
      if b == 0 then return a end
      local sa, sb = B.signed(a), B.signed(b)
      if sa == MIN64 and sb == -1 then return 0 end
      return B.sub(a, B.mul(idiv(a, b), b))
    end
    local function iremu(a, b)
      if b == 0 then return a end
      local ua = a < 0 and a + 0x10000000000000000 or a
      local ub = b < 0 and b + 0x10000000000000000 or b
      return norm(ua % ub)
    end
    env.idiv, env.idivu = idiv, idivu
    env.irem, env.iremu = irem, iremu

    function amo(f, width, op)
      local addr = rd(f.xs1)
      local old
      if width == 8 then
        local lo, hi = Mem:words64(addr)
        old = B.pack(lo, hi)
      else
        old = Mem:read(width, addr)
      end
      local a, b = old, rd(f.xs2)
      if width == 4 then a, b = B.sext(old, 32), sext32(b) end
      local new = op(a, b)
      if width == 4 then new = BAND(new, 0xFFFFFFFF) end
      store_mem(width, addr, new)
      wr(f.xd, width == 4 and B.sext(old, 32) or old)
    end
    function lr(f, width)
      local addr = rd(f.xs1)
      reservation = addr
      local v
      if width == 8 then
        local lo, hi = Mem:words64(addr)
        v = B.pack(lo, hi)
      else
        v = B.sext(Mem:read(width, addr), 32)
      end
      wr(f.xd, v)
    end
    function sc(f, width)
      local addr = rd(f.xs1)
      if reservation ~= addr then
        wr(f.xd, 1)
        return
      end
      store_mem(width, addr, rd(f.xs2))
      reservation = nil
      wr(f.xd, 0)
    end
  end

  env.rd, env.wr = rd, wr
  env.br, env.amo, env.lr, env.sc = br, amo, lr, sc

  local reg = M.registry(B)
  env.insn = reg.insn
  reg.install()
  reg.install_step()

  setfenv(2, env)
  return env
end

return M
