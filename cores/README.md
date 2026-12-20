# 内核 Lua 脚本

**一个 ISA 文件 = ISA 声明 + 纯指令表**（`rv32imac.lua` / `rv64imac.lua`）：只有一次 `isa{...}` 和一串 `insn{...}` 块。其余全部在**一份**公用 Lua 模块 `cores/core.lua` 里：辅助函数对象 `core`、`insn` 校验器、以及整套取指/译码/步进/反汇编引擎。脚本用 `require("core")` 加载它；`isa{...}` 声明配置并装配 `core`，宿主在脚本执行后调用 `core.install()` 由指令表构建引擎并暴露 `step` 等全局函数（见 `sim/src/helpers.rs` / `machine.rs`）。指令脚本自身只写指令表，通过 `core.rd` / `core.wr` / `core.band` / `core.BADD` 等调用辅助函数。

```lua
-- ISA 文件全部内容：
require("core").isa{ ... }   -- 声明 ISA 配置（装配 core、提供全局 insn）
insn{ name = "add", ... }      -- 纯指令表（其余引擎行为都不在此文件）
insn{ ... }
```

`step()` / `isa_count()` / `disasm()` 由 `core.install()` 构建成全局函数，取指、判长、译码、执行、PC 推进全在 Lua 内完成。**指令脚本不直接访问宿主注入的寄存器/PC/CSR/内存等对象，一律通过 `core` 代理调用**（见 §2）；宿主对象只在 `core.lua` 内部使用、对指令脚本不可见。

## 1. isa（内核"是什么"）

每个内核文件用一次 `require("core").isa{...}` 声明配置；`core.isa` 调用宿主的 `profile(t)` 设置位宽与旧版 ABI（并暴露 `legacy`），再按 xlen 装配 `core` 对象：

```lua
require("core").isa{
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

## 2. `core` 对象（指令脚本唯一接口）

指令脚本**只通过 `core` 访问一切架构状态与动作**，不直接引用宿主注入的 `X` / `FR` / `pc` / `Mem` / `Csr` 等对象，也不直接调用 `set_pc` / `raise` / `mret` / `wfi`。这些宿主对象/全局只在 `core.lua` 内部使用，对指令脚本不可见。

| `core` 成员 | 说明 |
|---|---|
| `core.rd(i)` / `core.wr(i, v)` / `core.frd(i)` / `core.fwr(i, v)` | 整数 / 浮点寄存器读写（x0 保护在 `wr` 内） |
| `core.getpc()` / `core.setpc(v)` | 读 / 写 PC（`getpc` 供相对寻址，`setpc` 是写 PC 唯一出口） |
| `core.mem_read(w, a)` / `core.mem_write(w, a, v)` / `core.mem_write64(a, lo, hi)` / `core.mem_words64(a)` | 内存访问代理；小端；故障由底层 `Mem` 抛 trap |
| `core.csr_read(n)` / `core.csr_write(n, lo[, hi])` | CSR 访问代理（含权限检查） |
| `core.raise(cause)` / `core.mret()` / `core.wfi()` | 抛异常 / 特权切换 / 空闲提示 |
| `core.legacy` | 旧版 ABI 标志（由宿主按 `abi` 设置）；helper 与指令据此选择 32/64 位语义 |
| `core.band` / `core.BAND` / `core.mul*` / `core.BADD` / `core.sext` … | 算术 / 位运算辅助函数（见 §2.1） |
| `require("core")` | 加载公用模块 `cores/core.lua`（宿主编译期嵌入并注册到 `package.loaded`，不读文件） |
| `require("core").isa(t)` | 声明内核配置，替代旧的 `profile{...}`；内部调用宿主 `profile(t)` 设置 xlen/ABI、装配 `core`，并安装全局 `insn` 构造器 |
| `require("core").install()` | 宿主在 ISA 脚本执行后调用；按指令表构建译码索引与字段表，暴露 `step`/`isa_count`/`isa_has`/`disasm` 全局 |
| `insn{...}` | 全局构造器（由 `isa` 安装）；在指令表里逐条注册指令并做加载期校验， ISA 脚本只写这些块 |
| `profile(t)` | 宿主底层原语（由 `core.isa` 调用）；脚本不直接调用 |
| `run(n)` | 由宿主注入的批量循环，内部驱动 `step()` 并调用 `tick(pc)` |

### 2.1 辅助函数对象 `core`

`require("core").isa{...}` 被调用时，公用模块先调用宿主 `profile(t)` 应用 xlen/ABI，再按 xlen 装配 RV32 或 RV64 的 `core` 对象装到全局，并安装全局 `insn` 构造器。脚本执行完后宿主调用 `core.install()`，由同一模块按 xlen 构建译码索引与引擎并暴露 `step` 等全局。`core.lua` 编译期通过 `include_str!` 嵌入宿主并注册到 `package.loaded.core`（见 `sim/src/helpers.rs`），运行时不读文件，CLI 不依赖工作目录；源码作为独立 `.lua` 文件提交，可见、可改。模块内 RV32/RV64 各占一个分支（位宽算术差异大），共用同一份文件和 `core` 契约。指令脚本里**只通过 `core` 调用、不定义**这些辅助函数：

```lua
core.rd(i)            -- 读整数寄存器（x0 恒零）
core.wr(i, v)         -- 写整数寄存器
core.band(a, b)       -- 位与；大写别名 core.BAND / core.BOR / core.BXOR / core.BNOT / core.LSHIFT / core.RSHIFT
core.MASK             -- 常量（另见 core.SIGN / core.B / core.M32 / core.bits …）
```

成员都是**无 `self` 的 Lua 函数**，用点号访问（不同于 `Mem:read` 那种带 `self` 的 Rust 方法）。按类别：

| 类别 | `core` 的成员 |
|---|---|
| 位运算 | `band`/`bor`/`bxor`/`bnot`/`lshift`/`rshift` 及大写别名 `BAND`/`BOR`/`BXOR`/`BNOT`/`LSHIFT`/`RSHIFT`、常量 `MASK`/`SIGN`（RV32）；`bit_band`/`bit_bor`/`bit_bxor`/`bit_bnot`/`bit_lshift`/`bit_rshift`（RV64 引擎用） |
| 寄存器/CSR/访存 | `rd`/`wr`/`frd`/`fwr`；`csr_read`/`csr_write`/`store_mem`；`getpc`/`setpc`；`mem_read`/`mem_write`/`mem_write64`/`mem_words64` |
| 算术 | `sext`/`signed`/`sra`/`ult`/`mul32`/`mulhu`/`mulh`/`mulhsu`/`idiv*`/`irem*`（RV32）；`pack`/`words`/`lohi`/`BADD`/`BSUB`/`mul`/`mul128`/`SLT`/`ULT`/`SRA`/`SEXT`（RV64） |
| PC/分支 | `br`/`link_value`/`auipc_value`/`jal_target`/`jalr_target`/`next_pc` |
| 原子 | `amo`/`lr`/`sc`（保留集随 `core` 的闭包持有） |
| 浮点（RV64） | `f2bits`/`bits2f`/`d2bits`/`bits2d`/`f32`/`fsign`/`rne`/`cvt_*`/`fclass*`/`fmvx*`/`fmv*x` |

`core` 内部封装了对 `X`/`FR`/`Mem`/`Csr`/`pc`/`set_pc`/`raise`/`mret`/`wfi`/`legacy` 这些宿主对象/全局的访问，指令脚本**不直接引用它们**，一切经 `core`。因此算术语义与宿主访问的修正都集中在公用封装脚本 `cores/core.lua` 一处，指令脚本只负责调度指令行为。

## 3. 指令定义

ISA 文件本质就是一串 `insn{...}` 调用（构造器由 `isa` 安装，校验器在 `core.lua`）。每条指令自包含编码 + 字段 + 行为，无外部编码表：

```lua
insn{ name, asm, match, mask, len?, vars, exec }
```

```lua
insn{ name = "add", asm = "add %xd, %xs1, %xs2",
  match = 0x00000033, mask = 0xFE00707F,
  vars = { xs2 = {24,20}, xs1 = {19,15}, xd = {11,7} },
  exec = function(f) core.wr(f.xd, core.rd(f.xs1) + core.rd(f.xs2)) end }
```

> **exec 写法约定**：指令脚本面向用户、用于学习，`exec` 要能一眼看出指令语义。**不要用模式参数/编码字段把多条指令打包进一个 helper**——例如旧的 `ffma(f, false, true, true)` 看不出是 `fmsub.s`，`fsgn`/`fcmp` 靠 `f.rm` 在内部区分 fsgnj/fsgnjn/fsgnjx、feq/flt/fle（而这些分支多数是死代码，因为指令 `match` 已固定 `rm`）。这类指令现已在 `exec` 里直接写表达式（如 `core.fwr(f.xd, core.f32(a * b - c))`、`core.wr(f.xd, a <= b and 1 or 0)`）。`core.rd`/`core.wr`/`core.BAND`/`core.f32`/`core.fsign` 等是位宽正确性与符号判断的基础操作，保留函数调用；像 `amo(f, width, op)` 这样带语义参数的复用仍可接受。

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
- 多 hart 场景需宿主提供真正原子的 `Mem:amo`，届时替换 `core.amo` 内部即可
- 编码经严格位域定义逐条核对

#### F/D 扩展（44 条，仅 RV64 内核）

`flw / fld / fsw / fsd`、`fadd / fsub / fmul / fdiv / fsqrt`（`.s` / `.d`）、`fsgnj / fsgnjn / fsgnjx`、`fmin / fmax`、`feq / flt / fle`、`fcvt.w / wu / l / lu .{s,d}`、`fcvt.s.d`、`fcvt.d.s`、`fmv.x.w / x.d`、`fmv.w.x / d.x`、`fclass`、`fmadd / fmsub / fnmsub / fnmadd`。

- 浮点寄存器放在全局 `_G.FR`（值就是 Lua number/double），与 `XLO`/`XHI` 一样由宿主可见，可参与快照
- 单精度指令按 `.s` 语义经 ffi `float` 回舍；`fld`/`fsd`/`fmv.*` 用 ffi union 做位级搬运，`fclass` 按原始位判断次正规/零/NaN
- 舍入固定 RNE；`fflags`/`frm`/`fcsr` 只保存数值，不产生异常标志
- 与 riscv-angel 参考实现不同：参考实现遇到浮点指令直接跳过（结果不确定），此处给出确定的软浮点结果，因此 busybox 的 `printf %f`、`fesetround` 等路径可正确执行

### 加载期自动校验

ISA 脚本加载、每条 `insn{...}` 执行时由 `core.lua` 的校验器逐条检查，任何失败立即中止（拒绝启动）：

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

### 取指与 PC（在 core 引擎内）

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

1. **不持有状态**——`X`/`pc`/`CSR`/内存全在宿主，保证快照与回放；指令脚本只经 `core` 代理访问，不直接引用宿主对象。
2. **取指与 PC 完全由 Lua 引擎维护**——ISA 脚本只声明指令表，取指/判长/译码/推进 PC 由 `core.lua` 的 `step()` 完成：普通指令自动 `core.setpc(...)`，标记 `jumps = true` 的指令（分支/跳转/mret）自己写 PC。**宿主只循环调用 `step()`，不碰内存取指、不碰 PC。**
3. **`x0` 永不写入**（`core.wr` 内保护）。
4. **特权副作用单点化**——`core.raise` / `core.mret` / `core.wfi` 封装宿主动作，指令 `exec` 只经 `core` 调用。
5. **同名指令禁止重复注册**（`insn` 校验器保证）。
6. **ISA 脚本与引擎解耦**——引擎在 `core.lua`，ISA 脚本可增删指令而不碰引擎；`core` 与引擎的 RV32/RV64 差异都封装在 `core.lua`。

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
