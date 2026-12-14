-- ============================================================================
-- rv32imac kernel — instruction templates (RV32I/M/A/C + Zicsr + system)
--
-- One isa() call carrying the profile + insn{...} blocks only. Decode/execute
-- machinery and all helper bindings live in kernel/common.lua; architectural
-- state is injected by the Rust host (X / pc / Mem / Csr / raise / set_pc /
-- mret / wfi). xlen/abi are declared once in the profile below.
--
-- ==== 指令增删改指南 ====
--   增加：复制任一 insn{...} 块，改 name / match / mask / vars / exec 五项。
--         match/mask 由 UDB match 位串换算：0/1 位进 mask，1 位进 match。
--   删除：整块删掉，无其他引用。
--   修改：只改该块内字段；加载期自动校验重复名 / 重复编码 / 位越界。
--   复用：R/I/IL/S/B/J/U/CSR/CSRI 是 common.lua 预定义字段组。
--   组织：按扩展分区（ALU / M / A / load / store / branch / jump / Zicsr / system / RVC）。
-- ============================================================================

require("common").isa{
  name       = "rv32imac",
  xlen       = 32,
  nreg       = 32,
  nhart      = 1,
  priv       = "M",
  extensions = { "I", "M", "A", "C", "Zicsr", "Sm" },
  csr        = { "machine" },
  reset_pc   = 0x00000000,
}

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

insn{
  name  = "lr.w",
  match = 0x1000202F, mask = 0xF800707F,
  vars  = { xd = {11,7}, xs1 = {19,15} },
  exec  = function(f) lr(f) end,
}

insn{
  name  = "sc.w",
  match = 0x1800202F, mask = 0xF800707F,
  vars  = R,
  exec  = function(f) sc(f) end,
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

-- c.addi16sp shares funct3=011 with c.lui; when bits[11:7]=00010 it is the
-- stack-pointer adjustment, not LUI. The 10-bit immediate is a scrambled
-- 6-bit field in bits[12] and [6:2] (low four bits are implicitly zero).
insn{
  name  = "c.addi16sp",
  match = 0x00006101, mask = 0x0000EF83, len = 16,
  vars  = { b12={12,12}, b6={6,6}, b5={5,5}, b4={4,4}, b3={3,3}, b2={2,2} },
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
