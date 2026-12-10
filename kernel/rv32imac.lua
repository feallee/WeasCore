-- ============================================================================
-- rv32imac kernel — single file, decode + execute in Lua
--
--   step()   从 pc 取指 → 判长 → 译码 → 执行 → 推进 pc
--
-- 所有状态都通过宿主注入的全局访问（X / pc / Mem / Csr / raise / set_pc /
-- mret / wfi）。脚本本身不持有模拟状态。
--
-- ==== 指令增删改指南 ====
--   增加：复制任一 insn{...} 块，改 name / match / mask / vars / exec 五项。
--         match/mask 由 UDB match 位串换算：0/1 位进 mask，1 位进 match。
--   删除：整块删掉，无其他引用。
--   修改：只改该块内字段；加载期自动校验重复名 / 重复编码 / 位越界。
--   复用：R/I/S/B/J/U/CSR/CSRI 是预定义字段组，见下方"常用字段组"。
--   组织：按扩展分区（ALU / M / A / load / store / branch / jump / Zicsr / system / RVC）。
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

api_version("1.0")

-- ============================================================================
-- 基础工具
-- ============================================================================

local M32 = 0xFFFFFFFF

-- LuaJIT (Lua 5.1) has no bitwise operator syntax; use its bit library.
local bit_band, bit_bor, bit_bxor, bit_bnot = bit.band, bit.bor, bit.bxor, bit.bnot
local bit_lshift, bit_rshift = bit.lshift, bit.rshift

local function u32(x)
  x = x % 0x100000000
  return x
end
local function tobits(x)
  x = x % 0x100000000
  if x >= 0x80000000 then x = x - 0x100000000 end
  return x
end
local function BAND(a, b) return u32(bit_band(tobits(a), tobits(b))) end
local function BOR(a, b) return u32(bit_bor(tobits(a), tobits(b))) end
local function BXOR(a, b) return u32(bit_bxor(tobits(a), tobits(b))) end
local function BNOT(a) return u32(bit_bnot(tobits(a))) end
local function LSHIFT(a, n)
  if n >= 32 then return 0 end
  return u32(bit_lshift(tobits(a), n))
end
local function RSHIFT(a, n)
  if n >= 32 then return 0 end
  return u32(bit_rshift(tobits(a), n))
end

-- (a * b) mod 2^32，16 位分块避免 double 丢失 64 位乘积低位
local function mul32(a, b)
  local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
  local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
  local mid = (a1 * b0 + a0 * b1) % 0x10000
  return BAND(a0 * b0 + mid * 0x10000, M32)
end

local function rd(i) return i == 0 and 0 or BAND(X[i], M32) end
local function wr(i, v) if i ~= 0 then X[i] = BAND(v, M32) end end

local function sext(v, bits)
  local m = LSHIFT(1, bits - 1)
  v = BAND(v, LSHIFT(1, bits) - 1)
  if BAND(v, m) ~= 0 then return BAND(BOR(v, BNOT(LSHIFT(1, bits) - 1)), M32) end
  return v
end

local function signed(v)
  return BAND(v, 0x80000000) ~= 0 and (v - 0x100000000) or v
end

-- LuaJIT 的 RSHIFT 是逻辑右移，算术右移需手动补符号位
local function sra(v, n)
  n = BAND(n, 31)
  if n == 0 then return BAND(v, M32) end
  if BAND(v, 0x80000000) ~= 0 then
    return BAND(BOR(RSHIFT(v, n), LSHIFT(M32, 32 - n)), M32)
  end
  return BAND(RSHIFT(v, n), M32)
end

-- M 扩展辅助：16 位分块做 32×32→64 乘法，避免依赖 64 位移位
-- （Lua 5.3 标准与部分嵌入式实现的移位宽度不一致）
local function mulhu(a, b)
  local a0, a1 = a % 0x10000, math.floor(a / 0x10000)
  local b0, b1 = b % 0x10000, math.floor(b / 0x10000)
  local p00, p01 = a0 * b0, a0 * b1
  local p10, p11 = a1 * b0, a1 * b1
  local mid = math.floor(p00 / 0x10000) + (p01 % 0x10000) + (p10 % 0x10000)
  return BAND(p11 + math.floor(p01 / 0x10000) + math.floor(p10 / 0x10000)
          + math.floor(mid / 0x10000), M32)
end

local function mulh(a, b)
  local hi = mulhu(a, b)
  if signed(a) < 0 then hi = BAND(hi - b, M32) end
  if signed(b) < 0 then hi = BAND(hi - a, M32) end
  return hi
end

local function mulhsu(a, b)
  local hi = mulhu(a, b)
  if signed(a) < 0 then hi = BAND(hi - b, M32) end
  return hi
end

-- 向零截断的有符号商；除零与 INT_MIN/-1 溢出由调用方处理
local function idivq(sa, sb)
  local q = math.floor(sa / sb)
  if (sa % sb) ~= 0 and ((sa < 0) ~= (sb < 0)) then q = q + 1 end
  return q
end

local function idiv(a, b)
  if b == 0 then return M32 end                          -- x/0 = -1
  local sa, sb = signed(a), signed(b)
  if sa == -0x80000000 and sb == -1 then return 0x80000000 end  -- 溢出饱和
  return BAND(idivq(sa, sb), M32)
end

local function idivu(a, b)
  if b == 0 then return M32 end
  return math.floor(a / b)
end

local function irem(a, b)
  if b == 0 then return a end                            -- x%0 = x
  local sa, sb = signed(a), signed(b)
  if sa == -0x80000000 and sb == -1 then return 0 end
  return BAND(sa - mul32(idivq(sa, sb), sb), M32)
end

local function iremu(a, b)
  if b == 0 then return a end
  return a % b
end

local function field(word, hi, lo)
  return BAND(RSHIFT(word, lo), LSHIFT(1, hi - lo + 1) - 1)
end

-- 字段规格 -> 预编译的描述
--   {hi, lo}                      连续片段
--   {{h1,l1},{h2,l2}, signed=..}  多段拼接（高位在前）
--   add = 8                       提取后加偏移（压缩指令的 x8..x15）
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

local function decode(ins, word)
  local f = {}
  local defs = ins.fields
  for i = 1, #defs do
    local d = defs[i]
    local v, total = 0, 0
    for j = 1, #d.segs do
      local s = d.segs[j]
      local w = s[1] - s[2] + 1
      v = BOR(LSHIFT(v, w), field(word, s[1], s[2]))
      total = total + w
    end
    if d.signed then v = sext(v, total) end
    if d.shift then v = BAND(LSHIFT(v, d.shift), M32) end
    if d.add then v = v + d.add end
    f[d.name] = v
  end
  return f
end

-- ============================================================================
-- 指令注册（按 opcode 建索引，同类内线性匹配）
-- 加载期自动校验：重复名 / 重复编码 / 字段位越界 / exec 类型
-- ============================================================================

local by32, by16 = {}, {}
local seen_name, seen_enc = {}, {}
local insn_count = 0

local function insn(t)
  local name = t.name
  assert(type(name) == "string" and name ~= "", "insn: missing name")
  assert(not seen_name[name], "duplicate insn name: " .. name)
  assert(type(t.exec) == "function", name .. ": exec must be a function")

  local len = t.len or 32
  assert(len == 16 or len == 32, name .. ": len must be 16 or 32")
  local hi_mask = LSHIFT(1, len) - 1
  assert(t.match and t.mask, name .. ": missing match/mask")
  assert(BAND(t.match, hi_mask) == t.match, name .. ": match out of range")
  assert(BAND(t.mask, hi_mask) == t.mask, name .. ": mask out of range")
  assert(BAND(BAND(t.match, BNOT(t.mask)), hi_mask) == 0, name .. ": match has bits outside mask")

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
  insn_count = insn_count + 1

  local ins = { name = name, value = t.match, mask = t.mask, len = len,
                fields = compile(t.vars), exec = t.exec,
                jumps = t.jumps == true }
  local list
  if len == 16 then
    local key = BAND(t.match, 3) * 8 + BAND(RSHIFT(t.match, 13), 7)
    by16[key] = by16[key] or {}
    list = by16[key]
  else
    list = by32[BAND(t.match, 0x7F)] or {}
    by32[BAND(t.match, 0x7F)] = list
  end
  list[#list + 1] = ins
end

-- 查询：isa_count() / isa_has(name) 供宿主做 profile 一致性校验
function isa_count() return insn_count end
function isa_has(name) return seen_name[name] == true end

-- 常用字段组（复用模板；新增指令优先复用，特殊字段直接写在 vars 里）

local R  = { xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} }
local I  = { imm = {31,20, signed=true}, xs1 = {19,15}, xd = {11,7} }
local IL = { imm = {24,20}, xs1 = {19,15}, xd = {11,7} }
local S  = { imm = {{31,25},{11,7}, signed=true}, xs2 = {24,20}, xs1 = {19,15} }
local B  = { imm = {{31,31},{7,7},{30,25},{11,8}, signed=true, shift=1},
             xs2 = {24,20}, xs1 = {19,15} }
local J  = { imm = {{31,31},{19,12},{20,20},{30,21}, signed=true, shift=1}, xd = {11,7} }
local U  = { imm = {31,12}, xd = {11,7} }
local CSR  = { csr = {31,20}, xs1 = {19,15}, xd = {11,7} }
local CSRI = { csr = {31,20}, uimm = {19,15}, xd = {11,7} }

-- 分支辅助
local function br(f, cond)
  if cond then set_pc(pc + f.imm) else set_pc(pc + 4) end
end

-- ==== 整数 ALU（寄存器） ====================================================

insn{
  name  = "add",
  match = 0x00000033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, rd(f.xs1) + rd(f.xs2)) end,
}

insn{
  name  = "sub",
  match = 0x40000033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, rd(f.xs1) - rd(f.xs2)) end,
}

insn{
  name  = "sll",
  match = 0x00001033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), BAND(rd(f.xs2), 31))) end,
}

insn{
  name  = "slt",
  match = 0x00002033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, signed(rd(f.xs1)) < signed(rd(f.xs2)) and 1 or 0) end,
}

insn{
  name  = "sltu",
  match = 0x00003033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, rd(f.xs1) < rd(f.xs2) and 1 or 0) end,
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
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), BAND(rd(f.xs2), 31))) end,
}

insn{
  name  = "sra",
  match = 0x40005033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, sra(rd(f.xs1), BAND(rd(f.xs2), 31))) end,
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

-- ==== M 扩展：乘除法（funct7 = 0000001） ====================================

insn{
  name  = "mul",
  match = 0x02000033, mask = 0xFE00707F,
  vars  = R,
  exec  = function(f) wr(f.xd, mul32(rd(f.xs1), rd(f.xs2))) end,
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

-- ==== 整数 ALU（立即数） ====================================================

insn{
  name  = "addi",
  match = 0x00000013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, rd(f.xs1) + f.imm) end,
}

insn{
  name  = "slti",
  match = 0x00002013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, signed(rd(f.xs1)) < signed(f.imm) and 1 or 0) end,
}

insn{
  name  = "sltiu",
  match = 0x00003013, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, rd(f.xs1) < f.imm and 1 or 0) end,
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
  match = 0x00001013, mask = 0xFE00707F,
  vars  = IL,
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "srli",
  match = 0x00005013, mask = 0xFE00707F,
  vars  = IL,
  exec  = function(f) wr(f.xd, RSHIFT(rd(f.xs1), f.imm)) end,
}

insn{
  name  = "srai",
  match = 0x40005013, mask = 0xFE00707F,
  vars  = IL,
  exec  = function(f) wr(f.xd, sra(rd(f.xs1), f.imm)) end,
}

-- ==== 高位立即数 ============================================================

insn{
  name  = "lui",
  match = 0x00000037, mask = 0x0000007F,
  vars  = U,
  exec  = function(f) wr(f.xd, LSHIFT(f.imm, 12)) end,
}

insn{
  name  = "auipc",
  match = 0x00000017, mask = 0x0000007F,
  vars  = U,
  exec  = function(f) wr(f.xd, pc + LSHIFT(f.imm, 12)) end,
}

-- ==== load ==================================================================

insn{
  name  = "lb",
  match = 0x00000003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, sext(Mem:read(1, rd(f.xs1) + f.imm), 8)) end,
}

insn{
  name  = "lh",
  match = 0x00001003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, sext(Mem:read(2, rd(f.xs1) + f.imm), 16)) end,
}

insn{
  name  = "lw",
  match = 0x00002003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, Mem:read(4, rd(f.xs1) + f.imm)) end,
}

insn{
  name  = "lbu",
  match = 0x00004003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, Mem:read(1, rd(f.xs1) + f.imm)) end,
}

insn{
  name  = "lhu",
  match = 0x00005003, mask = 0x0000707F,
  vars  = I,
  exec  = function(f) wr(f.xd, Mem:read(2, rd(f.xs1) + f.imm)) end,
}

-- ==== store =================================================================

insn{
  name  = "sb",
  match = 0x00000023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) Mem:write(1, rd(f.xs1) + f.imm, rd(f.xs2)) end,
}

insn{
  name  = "sh",
  match = 0x00001023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) Mem:write(2, rd(f.xs1) + f.imm, rd(f.xs2)) end,
}

insn{
  name  = "sw",
  match = 0x00002023, mask = 0x0000707F,
  vars  = S,
  exec  = function(f) Mem:write(4, rd(f.xs1) + f.imm, rd(f.xs2)) end,
}

-- ==== A 扩展：原子指令（funct3 = 010，单 hart 下 read-modify-write 天然原子）
-- 保留集：lr.w 记录地址，sc.w 命中才写入；任何写内存都会使保留失效

local lr_addr = nil

local function amo(f, op)
  local a = rd(f.xs1)
  if BAND(a, 3) ~= 0 then raise(6) end   -- AMO 地址须自然对齐
  local old = Mem:read(4, a)
  local v = rd(f.xs2)
  local new
  if     op == "add"  then new = BAND(old + v, M32)
  elseif op == "xor"  then new = BXOR(old, v)
  elseif op == "and"  then new = BAND(old, v)
  elseif op == "or"   then new = BOR(old, v)
  elseif op == "swap" then new = v
  elseif op == "min"  then new = signed(old) < signed(v) and old or v
  elseif op == "max"  then new = signed(old) > signed(v) and old or v
  elseif op == "minu" then new = old < v and old or v
  elseif op == "maxu" then new = old > v and old or v
  end
  Mem:write(4, a, new)
  wr(f.xd, old)
  lr_addr = nil        -- 任何写都使保留失效（含其他 hart，单 hart 下保守处理）
end

insn{
  name  = "lr.w",
  match = 0x1000202F, mask = 0xF800707F,
  vars  = { xd = {11,7}, xs1 = {19,15} },
  exec  = function(f)
    local a = rd(f.xs1)
    if BAND(a, 3) ~= 0 then raise(4) end   -- LR 地址须自然对齐
    lr_addr = a
    wr(f.xd, Mem:read(4, a))
  end,
}

insn{
  name  = "sc.w",
  match = 0x1800202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f)
    local a = rd(f.xs1)
    if BAND(a, 3) ~= 0 then raise(6) end   -- SC 地址须自然对齐
    if lr_addr == a then
      Mem:write(4, a, rd(f.xs2))
      wr(f.xd, 0)
    else
      wr(f.xd, 1)
    end
    lr_addr = nil
  end,
}

insn{
  name  = "amoswap.w",
  match = 0x0800202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "swap") end,
}

insn{
  name  = "amoadd.w",
  match = 0x0000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "add") end,
}

insn{
  name  = "amoxor.w",
  match = 0x2000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "xor") end,
}

insn{
  name  = "amoand.w",
  match = 0x6000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "and") end,
}

insn{
  name  = "amoor.w",
  match = 0x4000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "or") end,
}

insn{
  name  = "amomin.w",
  match = 0x8000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "min") end,
}

insn{
  name  = "amomax.w",
  match = 0xA000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "max") end,
}

insn{
  name  = "amominu.w",
  match = 0xC000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "minu") end,
}

insn{
  name  = "amomaxu.w",
  match = 0xE000202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) amo(f, "maxu") end,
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
  exec  = function(f) br(f, signed(rd(f.xs1)) < signed(rd(f.xs2))) end,
}

insn{
  name  = "bge",
  match = 0x00005063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, signed(rd(f.xs1)) >= signed(rd(f.xs2))) end,
}

insn{
  name  = "bltu",
  match = 0x00006063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, rd(f.xs1) < rd(f.xs2)) end,
}

insn{
  name  = "bgeu",
  match = 0x00007063, mask = 0x0000707F, jumps = true,
  vars  = B,
  exec  = function(f) br(f, rd(f.xs1) >= rd(f.xs2)) end,
}

-- ==== jump ==================================================================

insn{
  name  = "jal",
  match = 0x0000006F, mask = 0x0000007F, jumps = true,
  vars  = J,
  exec  = function(f) wr(f.xd, pc + 4); set_pc(pc + f.imm) end,
}

insn{
  name  = "jalr",
  match = 0x00000067, mask = 0x0000707F, jumps = true,
  vars  = I,
  exec  = function(f)
    local t = BAND(rd(f.xs1) + f.imm, BNOT(1))
    wr(f.xd, pc + 4)
    set_pc(t)
  end,
}

-- ==== fence =================================================================

insn{
  name  = "fence",
  match = 0x0000000F, mask = 0x0000007F,
  vars  = nil,
  exec  = function(f) end,
}

-- ==== system ================================================================

insn{
  name  = "ecall",
  match = 0x00000073, mask = 0xFFFFFFFF,
  vars  = nil,
  exec  = function(f) raise(11) end,
}

insn{
  name  = "ebreak",
  match = 0x00100073, mask = 0xFFFFFFFF,
  vars  = nil,
  exec  = function(f) raise(3) end,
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

-- ==== Zicsr =================================================================

insn{
  name  = "csrrw",
  match = 0x00001073, mask = 0x0000707F,
  vars  = CSR,
  exec  = function(f)
    local old = Csr:read(f.csr)
    Csr:write(f.csr, rd(f.xs1))
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrs",
  match = 0x00002073, mask = 0x0000707F,
  vars  = CSR,
  exec  = function(f)
    local old = Csr:read(f.csr)
    if f.xs1 ~= 0 then Csr:write(f.csr, BOR(old, rd(f.xs1))) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrc",
  match = 0x00003073, mask = 0x0000707F,
  vars  = CSR,
  exec  = function(f)
    local old = Csr:read(f.csr)
    if f.xs1 ~= 0 then Csr:write(f.csr, BAND(old, BNOT(rd(f.xs1)))) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrwi",
  match = 0x00005073, mask = 0x0000707F,
  vars  = CSRI,
  exec  = function(f)
    local old = Csr:read(f.csr)
    Csr:write(f.csr, f.uimm)
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrsi",
  match = 0x00006073, mask = 0x0000707F,
  vars  = CSRI,
  exec  = function(f)
    local old = Csr:read(f.csr)
    if f.uimm ~= 0 then Csr:write(f.csr, BOR(old, f.uimm)) end
    wr(f.xd, old)
  end,
}

insn{
  name  = "csrrci",
  match = 0x00007073, mask = 0x0000707F,
  vars  = CSRI,
  exec  = function(f)
    local old = Csr:read(f.csr)
    if f.uimm ~= 0 then Csr:write(f.csr, BAND(old, BNOT(f.uimm))) end
    wr(f.xd, old)
  end,
}

-- ==== RVC quadrant 0 =====================================================

insn{
  name  = "c.addi4spn",
  match = 0x00000000, mask = 0x0000E003, len = 16,
  vars  = { xdp = {4,2, add=8}, imm = {{10,7},{12,11},{5,5},{6,6}} },
  exec  = function(f) wr(f.xdp, rd(2) + LSHIFT(f.imm, 2)) end,
}

insn{
  name  = "c.lw",
  match = 0x00004000, mask = 0x0000E003, len = 16,
  vars  = { xdp = {4,2, add=8}, xs1p = {9,7, add=8},
    imm = {{5,5},{12,10},{6,6}} },
  exec  = function(f) wr(f.xdp, Mem:read(4, rd(f.xs1p) + LSHIFT(f.imm, 2))) end,
}

insn{
  name  = "c.sw",
  match = 0x0000C000, mask = 0x0000E003, len = 16,
  vars  = { xs2p = {4,2, add=8}, xs1p = {9,7, add=8},
    imm = {{5,5},{12,10},{6,6}} },
  exec  = function(f) Mem:write(4, rd(f.xs1p) + LSHIFT(f.imm, 2), rd(f.xs2p)) end,
}

-- ==== RVC quadrant 1 =====================================================

insn{
  name  = "c.addi",
  match = 0x00000001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xd, rd(f.xd) + f.imm) end,
}

insn{
  name  = "c.jal",
  match = 0x00002001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { imm = {{12,12},{8,8},{10,9},{6,6},{7,7},{2,2},{11,11},{5,3}, signed=true, shift=1} },
  exec  = function(f) wr(1, pc + 2); set_pc(pc + f.imm) end,
}

insn{
  name  = "c.li",
  match = 0x00004001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xd, f.imm) end,
}

insn{
  name  = "c.lui",
  match = 0x00006001, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xd, LSHIFT(f.imm, 12)) end,
}

-- ==== RVC quadrant 1 / funct3=100（先具体后一般） ==========================

insn{
  name  = "c.srli",
  match = 0x00008001, mask = 0x0000FC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}} },
  exec  = function(f) wr(f.xdp, RSHIFT(rd(f.xdp), f.imm)) end,
}

insn{
  name  = "c.srai",
  match = 0x00008401, mask = 0x0000FC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}} },
  exec  = function(f) wr(f.xdp, sra(rd(f.xdp), f.imm)) end,
}

insn{
  name  = "c.sub",
  match = 0x00008C01, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, rd(f.xdp) - rd(f.xs2p)) end,
}

insn{
  name  = "c.xor",
  match = 0x00008C21, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, BXOR(rd(f.xdp), rd(f.xs2p))) end,
}

insn{
  name  = "c.or",
  match = 0x00008C41, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, BOR(rd(f.xdp), rd(f.xs2p))) end,
}

insn{
  name  = "c.and",
  match = 0x00008C61, mask = 0x0000FC63, len = 16,
  vars  = { xdp = {9,7, add=8}, xs2p = {4,2, add=8} },
  exec  = function(f) wr(f.xdp, BAND(rd(f.xdp), rd(f.xs2p))) end,
}

insn{
  name  = "c.andi",
  match = 0x00008801, mask = 0x0000EC03, len = 16,
  vars  = { xdp = {9,7, add=8}, imm = {{12,12},{6,2}, signed=true} },
  exec  = function(f) wr(f.xdp, BAND(rd(f.xdp), f.imm)) end,
}

-- ==== RVC quadrant 1 / branch&jump ========================================

insn{
  name  = "c.j",
  match = 0x0000A001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { imm = {{12,12},{8,8},{10,9},{6,6},{7,7},{2,2},{11,11},{5,3}, signed=true, shift=1} },
  exec  = function(f) set_pc(pc + f.imm) end,
}

insn{
  name  = "c.beqz",
  match = 0x0000C001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { xs1p = {9,7, add=8},
    imm = {{12,12},{6,5},{2,2},{11,10},{4,3}, signed=true, shift=1} },
  exec  = function(f)
    if rd(f.xs1p) == 0 then set_pc(pc + f.imm) else set_pc(pc + 2) end
  end,
}

insn{
  name  = "c.bnez",
  match = 0x0000E001, mask = 0x0000E003, len = 16, jumps = true,
  vars  = { xs1p = {9,7, add=8},
    imm = {{12,12},{6,5},{2,2},{11,10},{4,3}, signed=true, shift=1} },
  exec  = function(f)
    if rd(f.xs1p) ~= 0 then set_pc(pc + f.imm) else set_pc(pc + 2) end
  end,
}

-- ==== RVC quadrant 2 =====================================================

insn{
  name  = "c.slli",
  match = 0x00000002, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{12,12},{6,2}} },
  exec  = function(f) wr(f.xd, LSHIFT(rd(f.xd), f.imm)) end,
}

insn{
  name  = "c.lwsp",
  match = 0x00004002, mask = 0x0000E003, len = 16,
  vars  = { xd = {11,7}, imm = {{3,2},{12,12},{6,4}} },
  exec  = function(f) wr(f.xd, Mem:read(4, rd(2) + LSHIFT(f.imm, 2))) end,
}

-- ==== RVC quadrant 2 / funct3=100（先具体后一般） ==========================

insn{
  name  = "c.jr",
  match = 0x00008002, mask = 0x0000F07F, len = 16, jumps = true,
  vars  = { xs1 = {11,7} },
  exec  = function(f) set_pc(BAND(rd(f.xs1), BNOT(1))) end,
}

insn{
  name  = "c.jalr",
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
  match = 0x00008002, mask = 0x0000F003, len = 16,
  vars  = { xd = {11,7}, xs2 = {6,2} },
  exec  = function(f) wr(f.xd, rd(f.xs2)) end,
}

insn{
  name  = "c.add",
  match = 0x00009002, mask = 0x0000F003, len = 16,
  vars  = { xd = {11,7}, xs2 = {6,2} },
  exec  = function(f) wr(f.xd, rd(f.xd) + rd(f.xs2)) end,
}

-- ==== RVC quadrant 2 / stack =============================================

insn{
  name  = "c.swsp",
  match = 0x0000C002, mask = 0x0000E003, len = 16,
  vars  = { xs2 = {6,2}, imm = {{8,7},{12,9}} },
  exec  = function(f) Mem:write(4, rd(2) + LSHIFT(f.imm, 2), rd(f.xs2)) end,
}

-- ============================================================================
-- 执行入口
-- ============================================================================

-- 取指：从 pc 读指令，按低位前缀判长（16 / 32 位）
-- 对齐：C 扩展下 IALIGN=16，指令仅需 2 字节对齐；32 位指令可落在任意
--       2 字节边界（可紧跟 16 位指令之后），PC 为奇数才 raise(0)
-- 访存故障由 Mem:read 抛出（宿主负责翻译成 instruction access fault）
local function fetch()
  if BAND(pc, 1) ~= 0 then raise(0) end
  local lo = BAND(Mem:read(2, pc), 0xFFFF)
  if BAND(lo, 3) ~= 3 then return lo, 2 end
  local hi = BAND(Mem:read(2, pc + 2), 0xFFFF)
  return BAND(BOR(lo, LSHIFT(hi, 16)), M32), 4
end

-- step()  取指 + 译码 + 执行 + 推进 PC（唯一入口，宿主循环调用）
function step()
  local word, len = fetch()

  local list, w
  if len == 2 then
    w = BAND(word, 0xFFFF)
    list = by16[BAND(w, 3) * 8 + BAND(RSHIFT(w, 13), 7)]
  else
    w = word
    list = by32[BAND(word, 0x7F)]
  end

  if list then
    for i = 1, #list do
      local ins = list[i]
      if BAND(w, ins.mask) == ins.value then
        ins.exec(decode(ins, w))
        if not ins.jumps then set_pc(pc + len) end
        return
      end
    end
  end

  raise(2)   -- illegal instruction
end
