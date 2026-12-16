# 内核 Lua 脚本

**一个内核 = 一个自包含 `.lua` 文件**（`rv32imac.lua` / `rv64imac.lua`）：声明 profile、指令表、以及单步函数 `step()`。没有共享模块；每条指令的行为辅助函数都写在同一个文件顶部，基于宿主提供的方法对象实现，方便直接理解、修改和校正。

```lua
profile{ ... }       -- 声明内核配置，直接调用宿主 profile(t)
insns = { insn{...}, ... }
step()               -- 取指 + 译码 + 执行 + 推进 PC（宿主循环调用）
isa_count()          -- 指令条数（宿主做一致性校验）
disasm(word[, len])  -- 反汇编，返回汇编字符串或 nil
```

取指、判长、译码、执行、PC 推进全在 Lua 内完成；脚本不持有架构状态，全部通过宿主注入的对象/全局访问。

## 1. profile（内核"是什么"）

每个内核文件用一次 `profile{...}` 声明配置，直接调用宿主的 `profile(t)`；宿主据此设置位宽与旧版 ABI（并暴露 `legacy` 给脚本）：

```lua
profile{
  name       = "rv32imac",
  xlen       = 32,                    -- 32 | 64（唯一来源）
  nreg       = 32,                    -- 16 (RV32E) | 32
  nhart      = 1,                     -- 核心数，mhartid = 0..nhart-1
  priv       = "M",                   -- M | MS | MSU
  abi        = "normal",              -- "angel" 启用旧版 32 位 PC 语义
  extensions = { "I", "M", "A", "C", "Zicsr", "Sm" },
  csr        = { "machine" },         -- 标准 CSR 集
  reset_pc   = 0x00000000,
}
```

| 字段 | 用途 |
|---|---|
| `xlen` / `nreg` | 位宽与寄存器数；`nreg=32` 表示 RV32I，`X[0..31]` 可用 |
| `abi` | `"angel"` 启用旧版 32 位 PC 语义（RV64 用），其它值用标准语义 |
| `nhart` | 每 hart 独立 `X`/`pc`/CSR |
| `extensions` | 声明实现的指令集（用于校验，缺实现即报错） |
| `csr` | 标准 CSR 集；**自定义 CSR 由芯片层注入** |

## 2. 宿主注入的对象与全局

| 名称 | 说明 |
|---|---|
| `X:read(i)` / `X:write(i, lo[, hi])` | 整数寄存器对象；`read` 返回 32 位半字 `(lo, hi)`，`write` 按半字写入；`i=0` 读恒零、写丢弃 |
| `FR:read(i)` / `FR:write(i, v)` | 浮点寄存器对象；值为 Lua double |
| `pc` | 当前 PC（脚本读，用于取指与相对寻址） |
| `set_pc(v)` | 写 PC（唯一出口） |
| `Mem:read(w, a)` / `Mem:write(w, a, v)` / `Mem:write64(a, lo, hi)` / `Mem:words64(a)` / `Mem:fetch(pc)` | 内存访问；小端；故障抛 trap |
| `Csr:read(n)` / `Csr:write(n, lo[, hi])` / `Csr:words64(n)` | CSR 访问；含权限检查；64 位值按半字传递 |
| `raise(cause)` | 抛异常并中止本指令 |
| `mret()` / `wfi()` | 特权切换 / 空闲提示 |
| `profile(t)` | 声明内核配置（脚本直接调用）；同时设置宿主侧 `legacy` 全局 |
| `legacy` | 由宿主根据 profile 的 `abi` 设置，脚本据此选择 32/64 位 PC 语义 |
| `run(n)` | 由宿主注入的批量循环，内部驱动 `step()` 并调用 `tick(pc)` |

## 3. 指令定义

每条指令自包含编码 + 字段 + 行为，无外部编码表：

```lua
insn{ name, asm, match, mask, len?, vars, exec }
```

```lua
insn{ name = "add", asm = "add %xd, %xs1, %xs2",
  match = 0x00000033, mask = 0xFE00707F,
  vars = { xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} },
  exec = function(f) wr(f.xd, rd(f.xs1) + rd(f.xs2)) end }
```

| 字段 | 说明 |
|---|---|
| `name` | 指令名（注册键） |
| `asm` | 反汇编模板；`%字段` 对应 `vars` 字段名，`x` 开头输出 `xN`，前置 `f` 输出 `fN`（浮点），其余输出数值；有符号字段按有符号输出 |
| `match` / `mask` | 32 位十六进制值；`word & mask == match` 即命中 |
| `len` | `16` 表示压缩指令，省略为 32 位 |
| `vars` | 每条指令显式内联的字段名 → 位段规格；名字即 `exec(f)` 里的 `f.<name>`，不引用共享字段组 |
| `exec` | 行为函数 |
| `jumps` | `true` 表示该指令自己 `set_pc`（分支/跳转/mret），`step` 不再推进

编码值由 UDB 的 `match` 位串换算而来（`1`/`0` 位进 `mask`，`1` 位进 `match`），手写时按 RISC-V 编码规范填即可。

反汇编入口：`disasm(word[, len])` 返回汇编字符串，未命中返回 `nil`；`len` 传 `2`/`16` 指定压缩指令，省略则按 `word` 低两位判断。

### 统一模板（增删改只需动一个块）

每条指令采用固定结构、字段对齐：

```lua
insn{
  name  = "add",                              -- 指令名（唯一）
  asm   = "add %xd, %xs1, %xs2",              -- 反汇编模板
  match = 0x00000033, mask = 0xFE00707F,      -- 编码（压缩指令加 len = 16）
  vars  = {                                   -- 显式内联，不引用共享组
    xs2  = {24,20},
    xs1  = {19,15},
    xd   = {11,7},
  },
  exec  = function(f) ... end,                -- 行为
}
```

- **增加**：复制任一 `insn{}` 块，改六项；`vars` 一律显式内联位段，便于单独修改与校正
- **删除**：整块删掉，无其他引用
- **修改**：只改块内字段
- **跳转类**：加 `jumps = true`，并确保 `exec` 内调用 `set_pc`（否则 PC 停住）

指令按扩展分区（`-- ==== 整数 ALU / M / A / load / store / branch / jump / Zicsr / system / RVC quadrant N`），定位快。

#### M 扩展（8 条）

`mul / mulh / mulhsu / mulhu / div / divu / rem / remu`，`funct7=0000001`，复用 `R` 字段组。

- 32×32→64 乘法用 16 位分块实现（`mulhu`），不依赖 64 位移位，兼容移位宽度各异的 Lua 实现
- 除法向零截断（Lua 的 `//` 是向下取整，已用 `idivq` 校正）
- 边界：`x/0 = -1`、`x%0 = x`、`INT_MIN / -1 = INT_MIN`、`INT_MIN % -1 = 0`
- M 算法经 BigInt 黄金参考逐项验证

#### A 扩展（11 条）

`lr.w / sc.w` + 9 条 `amo*.w`，`funct3=010`，复用 `R` 字段组。

- 单 hart 下 read-modify-write 天然原子，直接用 `Mem:read/write`
- `lr.w` 记录保留地址，`sc.w` 命中才写入（成功返回 0，失败返回 1）；任何 `amo` 写会使保留失效
- 多 hart 场景需宿主提供真正原子的 `Mem:amo`，届时替换 `amo()` 内部即可
- 编码经严格位域定义逐条核对

#### F/D 扩展（44 条，仅 RV64 内核）

`flw / fld / fsw / fsd`、`fadd / fsub / fmul / fdiv / fsqrt`（`.s` / `.d`）、`fsgnj / fsgnjn / fsgnjx`、`fmin / fmax`、`feq / flt / fle`、`fcvt.w / wu / l / lu .{s,d}`、`fcvt.s.d`、`fcvt.d.s`、`fmv.x.w / x.d`、`fmv.w.x / d.x`、`fclass`、`fmadd / fmsub / fnmsub / fnmadd`。

- 浮点寄存器放在全局 `_G.FR`（值就是 Lua number/double），与 `XLO`/`XHI` 一样由宿主可见，可参与快照
- 单精度指令按 `.s` 语义经 ffi `float` 回舍；`fld`/`fsd`/`fmv.*` 用 ffi union 做位级搬运，`fclass` 按原始位判断次正规/零/NaN
- 舍入固定 RNE；`fflags`/`frm`/`fcsr` 只保存数值，不产生异常标志
- 与 riscv-angel 参考实现不同：参考实现遇到浮点指令直接跳过（结果不确定），此处给出确定的软浮点结果，因此 busybox 的 `printf %f`、`fesetround` 等路径可正确执行

### 加载期自动校验

脚本加载时逐条检查，任何失败立即中止（拒绝启动）：

| 校验 | 捕获的错误 |
|---|---|
| 名字唯一 | 重复注册同一指令 |
| `match`/`mask` 范围 | 超出 `len` 位宽 |
| `match & ~mask == 0` | match 里有非编码位 |
| `len + match + mask` 唯一 | 两条指令编码完全相同 |
| 字段位范围 | `hi < lo` 或越界 |
| `exec` 是函数 | 漏写行为 |

另暴露 `isa_count()` / `isa_has(name)` 供宿主做 profile 一致性校验（如声明 `M` 但没注册 `mul`）。

### 字段规格

```lua
{24, 20}                                    -- 连续位段 hi, lo
{{31,31},{7,7},{30,25},{11,8}}              -- 多段拼接（高位在前）
{31, 20, signed=true}                       -- 有符号扩展
{{12,12},{6,2}, signed=true, shift=1}       -- 提取后左移（B/J 型 imm[0]=0）
{9, 7, add=8}                               -- 值 +8（压缩指令 x8..x15）
```

处理顺序：**拼接 → 符号扩展 → 左移 → 加偏移**。

### 译码机制

加载时按 opcode 建索引：

- 32 位：`word & 0x7F`
- 16 位：`(word & 3) * 8 + ((word >> 13) & 7)`

运行时该组内线性匹配（同组最多几条），未命中抛 `raise(2)`。

### 取指与 PC（都在脚本内）

宿主**不取指、不判断长度、不推进 PC**，只需循环：

```rust
while running { step(); }
```

`step()` 内部从 `pc` 取指（RISC-V 长度是低位前缀码，增量读取）：

1. `Mem:read(2, pc)` 读半字
2. 低 2 位 `!= 11` → 16 位，直接译码
3. 低 2 位 `== 11` → 再读 `Mem:read(2, pc + 2)`，拼成 32 位

对齐检查在取指时完成：PC 为奇数 → `raise(0)`；32 位指令 PC 非 4 字节对齐 → `raise(0)`。访存故障由 `Mem:read` 抛出，宿主负责翻译成 instruction access fault（cause 1）。

## 4. 契约

1. **脚本不持有状态**——`X`/`pc`/`CSR`/内存全在宿主，保证快照与回放。
2. **取指与 PC 完全由脚本维护**——`step()` 自己从 `pc` 取指、判长；对普通指令自动 `set_pc(pc + len)`，标记 `jumps = true` 的指令（分支/跳转/mret）自己 `set_pc`。**宿主只循环调用 `step()`，不碰内存取指、不碰 PC。**
3. **`x0` 永不写入**（`wr` 内保护）。
4. **特权副作用单点化**——`mret()` 由 Env 层实现，脚本只调用。
5. **同名指令禁止重复注册**。

## 5. 已验证行为

用 `fengari`（纯 JS 的 Lua VM）注入宿主桩执行，脚本在 `%TEMP%\luacheck\`。

| 验证项 | 内容 | 结果 |
|---|---|---|
| 基础行为（16 用例） | ALU / 分支 / 跳转 / 访存 / CSR / 压缩 / 异常 / PC 推进 | 全过 |
| 取指与 PC（边缘） | 16/32 位判长、零偏移跳转、对齐异常 | 全过 |
| M 算法 | 8 个算子 × 15 组数据，对照 BigInt 黄金参考 | 全过 |
| M/A 编码 | 19 条 M/A 指令对照标准位域定义 | 全过 |

**验证环境说明**：fengari 用 int32 语义（把 `0xFFFFFFFF` 当作 `-1`），无法可靠验证 32 位无符号的 M 运算。因此 M 算法用 Node.js 的 BigInt 黄金参考验证（`verify_m_algo.js`），编码用严格位域定义核对（`verify_encodings.py`）。目标运行环境（标准 Lua 5.3/5.4 + mlua）是 int64，无此限制。

## 6. 扩展注意

- Lua 每个 chunk 上限 **200 个 local**。指令一律用匿名函数直接传参，避免撞限。
- `>>` 是逻辑右移，算术右移需手工补符号位（见 `sra`）。
- 压缩指令的 3 位寄存器字段映射到 `x8..x15`，用 `add=8` 还原。
