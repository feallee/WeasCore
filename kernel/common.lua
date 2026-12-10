-- ============================================================================
-- Shared kernel infrastructure for rv32imac.lua / rv64imac.lua
--
-- Provides:
--   * bits32()  — LuaJIT-compatible 32-bit arithmetic helpers
--   * field()   — instruction bit-field extraction
--   * registry()— instruction registration / decode / step engine
--
-- The engine owns no architectural state; it accesses host-injected globals
-- (X / pc / Mem / Csr / raise / set_pc / mret / wfi) only at call time.
-- ============================================================================

local M = {}

function M.api_version(v)
  api_version(v)
end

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
    local v = i64("int64_t", signed_hi) * I64_2P32 + i64("int64_t", lo)
    local n = tonumber(v)
    if n >= -9007199254740992 and n <= 9007199254740992 then return n end
    return v
  end

  function B.low32(v) local lo = words(v); return lo end
  function B.lohi(v) return words(v) end
  function B.tonum(v)
    if type(v) == "number" then return v end
    return tonumber(v)
  end
  function B.pack(lo, hi) return pack(lo, hi) end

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
  return function()
    if B.band(pc, 1) ~= 0 then raise(0) end
    local lo = B.band(Mem:read(2, pc, "exec"), 0xFFFF)
    if B.band(lo, 3) ~= 3 then return lo, 2 end
    local hi = B.band(Mem:read(2, B.add(pc, 2), "exec"), 0xFFFF)
    return B.band(B.bor(lo, B.lshift(hi, 16)), B.mask), 4
  end
end

-- ---------------------------------------------------------------------------
-- Instruction registry / decoder / step engine
-- ---------------------------------------------------------------------------
function M.registry(B)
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
      local list = {}
      for i = 1, #segs do list[i] = segs[i] end
      out[#out + 1] = {
        name   = name,
        segs   = list,
        signed = extra.signed == true,
        shift  = extra.shift,
        add    = extra.add,
      }
    end
    return out
  end

  local reg = {}

  function reg.decode(ins, word)
    local f = {}
    local defs = ins.fields
    for i = 1, #defs do
      local d = defs[i]
      local v, total = 0, 0
      for j = 1, #d.segs do
        local s = d.segs[j]
        local w = s[1] - s[2] + 1
        v = B.bor(B.lshift(v, w), M.field(B, word, s[1], s[2]))
        total = total + w
      end
      if d.signed then v = B.sext(v, total) end
      if d.shift then v = B.band(B.lshift(v, d.shift), B.mask) end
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
                  fields = compile(t.vars), exec = t.exec,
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
  end

  return reg
end

return M
