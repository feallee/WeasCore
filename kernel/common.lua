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
function M.field(B, word, hi, lo)
  return B.band(B.rshift(word, lo), B.lshift(1, hi - lo + 1) - 1)
end

-- ---------------------------------------------------------------------------
-- Fetch: 16-bit prefix decides 16/32-bit length
-- ---------------------------------------------------------------------------
function M.fetch(B)
  return function()
    if B.band(pc, 1) ~= 0 then raise(0) end
    local lo = B.band(Mem:read(2, pc), 0xFFFF)
    if B.band(lo, 3) ~= 3 then return lo, 2 end
    local hi = B.band(Mem:read(2, pc + 2), 0xFFFF)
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
          if not ins.jumps then set_pc(pc + len) end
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
