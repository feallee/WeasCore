# 指令表行为格式规范 —— 效果列表语法 v0.1


| 项   | 内容                                                                                          |
| ------ | ----------------------------------------------------------------------------------------------- |
| 版本 | v0.1（草案，随实现验证修订）                                                                  |
| 日期 | 2026-12-04                                                                                    |
| 定位 | 定义指令表中"行为"字段的语法与执行语义，是生成器（lowering 目标）与内核（执行引擎）之间的契约 |
| 关联 | [`REQUIREMENTS.md`](./REQUIREMENTS.md) v2.2：D-11、FR-1.7 / FR-1.8、FR-2.4 / FR-2.5           |
| 上游 | riscv-unified-db（UDB）`operation()` IDL 的 lowering 目标格式                                 |

---

## 1. 概念模型

- 一条指令的行为 = **有序的效果列表**（Effect List）。执行引擎从第一条开始线性执行到末尾。
- 每条效果描述一次**状态读写**或**控制动作**。三条状态通路分离（D-11）：
  - **寄存器堆** `X`：32 个 32 位通用寄存器（RV32E 实际 16 个，x16–x31 判非法）
  - **总线内存** `Mem`：经总线访问，含 MMIO；可故障、可产生告警事件
  - **CSR 阵列** `Csr`：独立地址空间，读写带权限与副作用
- 外加两个控制动作：**PC 写回**（`SetPc`）与**异常引发**（`Raise`）。
- 顺序即语义：效果次序决定副作用次序（例：`lw` 的访存故障必须发生在写回之前）。

## 2. 槽（Slot）

效果之间的数据通过**槽**传递。槽引用在效果条目内编址：


| 类型       | 说明                                                            | 值域                                  |
| ------------ | ----------------------------------------------------------------- | --------------------------------------- |
| `Field(i)` | 译码期从指令编码提取的字段值（寄存器编号、立即数），第 i 个字段 | u64（立即数已按字段定义完成符号扩展） |
| `Temp(i)`  | 本指令的临时变量，先写后读                                      | u64                                   |
| `Pc`       | 当前指令 PC 值（只读）                                          | u32                                   |
| `Const`    | 常量，值存放在本条效果的 `aux` 字段                             | u64                                   |

规则：每条效果 ≤ 2 个源槽 + ≤ 1 个 `Const` 槽（`Const` 值占用 `aux`）；超出属格式错误（生成期报错）。

## 3. 效果条目：文本语法

文本形式用于生成器 IR、示例与对拍报告；表内为序列化二进制（§9）。

```ebnf
effect    := [ guard ] operation dst src0 [ src1 ] [ ";" note ]
guard     := "guard" "(" slot [ "!" ] ")"     ; 槽值为 1 执行；"!" 取反
operation := read_op | alu_op | cmp_op | cvt_op | write_op | "Raise" | "Env" | "Nop"
dst       := slot                              ; 仅写操作有
slot      := Field "(" i ")" | Temp "(" i ")" | "Pc" | Const "(" v ")"
```

## 4. 操作集

### 4.1 状态读


| 操作      | 签名                   | 语义                                                               |
| ----------- | ------------------------ | -------------------------------------------------------------------- |
| `ReadReg` | dst ← src0            | 读 X[src0 & 0x1F]，恒单周期、无异常                                |
| `ReadCsr` | dst ← src0            | 读 CSR[src0]；权限/存在性检查由 `Env(csr_sw_read)` 承载（§5）     |
| `ReadMem` | dst ← src0，aux=width | 经总线读 width∈{1,2,4} 字节；可故障（故障=Raise 语义，见 §6-R3） |
| `ReadPc`  | dst ← Pc              | 读当前 PC                                                          |

### 4.2 运算（32 位语义）


| 操作                                             | 语义                                                    |
| -------------------------------------------------- | --------------------------------------------------------- |
| `Add` / `Sub`                                    | src0 ± src1，结果截断 32 位                            |
| `And` / `Or` / `Xor`                             | 按位                                                    |
| `Sll` / `Srl` / `Sra`                            | 移位量 = src1 & 0x1F（引擎内定义，无需显式 And）        |
| `Slt` / `Sltu`                                   | 有符号 / 无符号小于，产出 0/1                           |
| `Mul` / `Mulh` / `Div` / `DivU` / `Rem` / `RemU` | **预留**（M 扩展，O-1 实测后启用），v0.1 不出现在产物中 |

### 4.3 比较（产出 0/1，供分支与守卫）

`CmpEq`、`CmpNe`、`CmpLt`、`CmpGe`（有符号）、`CmpLtu`、`CmpGeu`（无符号）——覆盖 beq/bne/blt/bge/bltu/bgeu 及全部守卫场景。

### 4.4 转换


| 操作     | 语义                                           |
| ---------- | ------------------------------------------------ |
| `Sext`   | 按 aux 位宽（8/16）符号扩展到 32 位（load 用） |
| `Trunc`  | 截断到 aux 位宽                                |
| `Concat` | **预留**（当前 90 条指令 IDL 未用到）          |

### 4.5 状态写


| 操作       | 签名                        | 语义                                        |
| ------------ | ----------------------------- | --------------------------------------------- |
| `WriteReg` | X[dst] ← src0              | 解析出的寄存器编号为 0（x0）时**丢弃**      |
| `WriteCsr` | CSR[dst] ← src0            | 写副作用（WARL）由 `Env(csr_sw_write)` 承载 |
| `WriteMem` | Mem[dst] ← src0，aux=width | width∈{1,2,4}；可故障                      |
| `SetPc`    | PC ← src0                  | PC 写回（分支/跳转/异常返回）               |

### 4.6 控制动作


| 操作    | 语义                                                                                |
| --------- | ------------------------------------------------------------------------------------- |
| `Raise` | 立即中止本指令剩余效果，进入 trap（aux=异常码；mcause/mepc 等由内核 trap 机制落账） |
| `Env`   | 调用内核环境函数（aux=函数号，§5），返回值写入 dst（可省略）                       |
| `Nop`   | 无操作（fence / fence.i 在单核顺序执行模型下；预留）                                |

## 5. 环境函数白名单

`Env` 只能调用白名单内的函数（生成期校验函数号）。内核提供实现（开源），是行为表与机器状态的边界：


| 函数号（名）           | 签名                        | 用途                                             |
| ------------------------ | ----------------------------- | -------------------------------------------------- |
| `csr_sw_read`          | (csr_handle) → value       | CSR 读语义（含读副作用）                         |
| `csr_sw_write`         | (csr_handle, value) → void | CSR 写语义（WARL 变换）                          |
| `direct_csr_lookup`    | (addr) → handle            | CSR 查找（valid/writable/mode 元数据）           |
| `compatible_mode?`     | (csr_mode, cur_mode) → 0/1 | 特权级兼容判定                                   |
| `mode`                 | () → mode                  | 当前特权级                                       |
| `implemented?`         | (ext_id) → 0/1             | 扩展可用性谓词                                   |
| `xlen`                 | () → 32                    | XLEN 参数                                        |
| `unimplemented_csr`    | (pc) → Raise 语义          | 非法 CSR 访问                                    |
| `reserved_instruction` | (pc) → Raise 语义          | 保留编码                                         |
| `wfi`                  | () → void                  | 等待中断（无挂起中断时引擎让出执行，有则继续）   |
| `mret`                 | () → void                  | M 态异常返回的 CSR 副作用（mstatus.MPP/MPIE 等） |
| `fence` 系列           | () → void                  | 单核模型下为无操作，占位保持行为完整             |

> 预留：`read_memory/write_memory` 不作为 Env 出现——访存走 `ReadMem/WriteMem` 操作（三通路分离）。
> `Mul/Div` 类启用时（O-1），直接落在 `Alu` 操作，不进 Env。

## 6. 执行语义规则


| #  | 规则                                                                           |
| ---- | -------------------------------------------------------------------------------- |
| R1 | 线性顺序执行；`guard` 不满足 → 跳过本条，继续                                 |
| R2 | `Raise` → 立即中止本指令剩余效果，进入内核 trap 流程                          |
| R3 | `ReadMem/WriteMem` 总线故障 → 等同 `Raise`（精确异常：故障点之后的写不发生）  |
| R4 | `WriteReg` 解析出 x0 → 丢弃写入                                               |
| R5 | 值域：所有槽 u64；`Alu` 按 32 位截断；移位量取低 5 位；`WriteReg` 截断 32 位   |
| R6 | 每条指令执行完毕 → 周期计数 += 表内 `cycles` 字段（不在行为列表内，O-7 分档） |
| R7 | 单条指令内效果无并发、无乱序——单核顺序模型（D-12）                           |

## 7. 字段提取（译码期约定）

- 字段定义携带 `segments`（可非连续，如 `12|6-2`）、`sign_extend`、`not` 约束
- `not` 约束在**译码期**判定（不满足 → 该编码点不命中本指令，继续查表）
- 符号扩展在提取期完成（如 `c.addi` 的 imm），效果列表中通常只剩 load 类 `Sext`
- 寄存器编号字段 → `Field` 槽；`WriteReg` 的 dst 引用寄存器编号字段实现动态写目标

## 8. lowering 约定（IDL → 效果列表）

生成器将 UDB `operation()` 翻译为效果列表的规则：

1. 表达式展平为 def-use 链，`Temp` 按出现顺序编号
2. `if/else-if/else` → 各分支语句效果附加守卫（条件取反链），不产生结构化控制流
3. `raise(...)` / `unimplemented_csr` / `reserved_instruction` → `Raise` 效果（次序保持在原语句位置）
4. `X[字段]` → 目标槽引用 `Field`（动态寄存器号）
5. 环境函数调用保持原语句次序
6. `read_memory` / CSR 查找等 → 对应 `ReadMem` / `Env` 效果
7. 无法 lowering 的构造 → 该指令整体标记 `override`（§9），**不扩格式**（R-7）

## 9. override 机制

- 表条目行为字段 = `Effects(列表)` 或 `Kernel`（override 标记）
- override 指令由内核手写实现；每条进入对拍报告，人工确认，目标计数趋零（FR-2.8）
- M0 预期 override：`wfi`（让出语义）、`mret`（CSR 副作用量大）、`fence` 系列（可用 Nop 则不 override）

## 10. 校验规则

**生成期**（udbgen，全部通过才出产物）：

- 编码唯一性：同配置下任意两条指令 match/mask 不得完全重叠
- 位段覆盖：所有变量位可提取；`not` 约束可静态判定
- 效果合法性：Temp 先写后读；Slot 类型与操作匹配（如 `ReadMem` src0 必须可求值为地址）；Env 函数号在白名单内；`Const` 槽 ≤1 且占用 aux；源槽数 ≤2
- `Raise` 异常码在异常码表内

**加载期**（内核，任一失败拒绝启动）：

- manifest 校验（版本 / 配置指纹 / 校验和，REQUIREMENTS FR-2.2）
- 格式版本兼容（内核声明支持的 format_version 范围）
- 逐条重做效果合法性检查（不信任产物来源）

## 11. 二进制序列化（v0.1 草案）

```
Effect: 定长 12 字节
  offset 0:  op     u8    操作码
  offset 1:  flags  u8    bit0 = 守卫极性（1=取反）；bit1 = 有守卫
  offset 2:  dst    u16   SlotRef
  offset 4:  src0   u16
  offset 6:  src1   u16
  offset 8:  aux    u32   按 op：Const 值 / 位宽 / Env 函数号 / 异常码 / 0

SlotRef: u16
  bit15-12: 类型（0=Field, 1=Temp, 2=Pc, 3=Const, 4=Invalid）
  bit11-0:  索引
```

- 行为段 = `n` 条 Effect 顺序排列；n 存于表段头
- 版本规则：**只增不删**——新增操作/槽类型递增 `format_version`；废弃项保留两个版本后移除；内核拒绝加载高于自身支持范围的版本

## 12. 完整示例

**add**

```
0: ReadReg    —              t0  F[rs1]
1: ReadReg    —              t1  F[rs2]
2: Alu.Add    —              t2  t0  t1
3: WriteReg   —              F[rd]  t2
```

**c.addi**（字段带非连续段与 not 约束，imm 译码期已符号扩展）

```
0: ReadReg    —              t0  F[xd]
1: Alu.Add    —              t1  t0  F[imm]
2: WriteReg   —              F[xd]  t1
```

**lw**

```
0: ReadReg    —              t0  F[rs1]
1: Alu.Add    —              t1  t0  F[imm]
2: ReadMem    aux=4          t2  t1          ; 故障在此中止（R3）
3: WriteReg   —              F[rd]  t2
```

**beq**（分支 = 互斥守卫）

```
0: ReadReg    —              t0  F[rs1]
1: ReadReg    —              t1  F[rs2]
2: CmpEq      —              t2  t0  t1
3: SetPc      guard(t2)      Pc+imm            ; 序列化为 Add(Pc, Const)→SetPc
4: SetPc      guard(!t2)     Pc+Const(4)
```

> 注：`Pc+imm` 在二进制中为两条效果（`Alu.Add(Pc, Const(imm))` → `SetPc`）；此处为可读缩写。

**jal**（写返回地址 + 跳转）

```
0: Alu.Add    —              t0  Pc  Const(4)
1: WriteReg   —              F[rd]  t0
2: Alu.Add    —              t1  Pc  F[imm]
3: SetPc      —              t1
```

**jalr**（目标地址清 bit0）

```
0: ReadReg    —              t0  F[rs1]
1: Alu.Add    —              t1  t0  F[imm]
2: Alu.And    —              t2  t1  Const(0xFFFFFFFE)
3: Alu.Add    —              t3  Pc  Const(4)
4: WriteReg   —              F[rd]  t3
5: SetPc      —              t2
```

**auipc / lui**（Const 槽）

```
auipc:  0: Alu.Add  —  t0  Pc  Const(imm<<12)   1: WriteReg — F[rd] t0
lui:    0: WriteReg —  F[rd]  Const(imm<<12)
```

**csrrw**（环境函数 + 守卫 + 异常）

```
0: Env(direct_csr_lookup)  —   t0  F[csr]
1: ReadReg                 —   t1  F[rs1]
2: Env(unimplemented_csr)  guard(!t0.valid)
3: Raise                   guard(!compatible_mode?(t0.mode))   aux=IllegalInstruction
4: Raise                   guard(t0.writable == 0)             aux=IllegalInstruction
5: WriteReg     guard(F[rd]≠0)  F[rd]  Env(csr_sw_read, t0)
6: Env(csr_sw_write, t0, t1)
```

> 注：条件 3/4 在二进制中为先 `Env(compatible_mode?)` 求布尔 → `Cmp` → 守卫的两条效果；此处为可读缩写。

**ecall / ebreak**

```
ecall:  0: Raise  —  aux=EnvironmentCallFromMMode
ebreak: 0: Raise  —  aux=Breakpoint
```

**mret / wfi（M0 预期 override）**

```
mret:  override Kernel     ；CSR 副作用量大，后续按 §8 规则表化
wfi:   0: Env(wfi)          ；或 override，视引擎让出语义实现进度
```

## 13. cfg 补充说明（行为格式的适用范围）

- `mret`/`wfi`/`ecall`/`ebreak` 文件位于 UDB `inst/I/` 目录，但 `definedBy` 含 **Sm** 扩展——**M 态内核的生成配置必须包含 Sm**，否则这四条进不了表
- M 扩展（O-1）若确认存在：cfg 加入 M，运算走 §4.2 预留操作码，格式不变
- Zcd（若配置含 F/D 浮点）暂不支持——浮点运算操作码 v0.1 不定义；通用 RV32 配置默认无浮点，不阻塞
