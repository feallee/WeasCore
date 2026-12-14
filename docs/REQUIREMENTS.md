# RISC-V 板级模拟器 —— 需求文档

| 项       | 内容                                                                                                                                         |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| 版本     | v4.1（阶段 5：LR/SC、timer 中断与 HTIF 枚举） |
| 日期     | 2026-12-11                                                                                                                                   |
| 状态     | 方向与范围已定；细粒度条目随实现演进                                                                                                         |
| 配套文档 | 架构模型图已并入本文档 §2（`INSN-BEHAVIOR-FORMAT.md` 为历史效果列表格式规范，仅作参考） |

---

## 1. 项目目标

> 实现一个**只支持 RISC-V** 的板级模拟器，能**在线仿真运行**。
> 运行宿主：**电脑端与浏览器**。
> **指令语义由内嵌 Lua 脚本实现（运行于 LuaJIT）**（`kernel/rv32imac.lua` 即取指/译码/执行引擎），Rust 宿主只提供机器状态与宿主动作。
> 将来提供**界面设计板级电路图**，生成文件加载到模拟器。
> 语言选 **Rust**（宿主）+ **LuaJIT**（内核脚本运行时）。

### 1.1 范围

- **只支持 RISC-V**（通用 RV32 模拟器；GPR 数量、指令扩展、内存映射由芯片级定义决定，不绑定具体型号）
- 双宿主形态：**电脑端（CLI）** 与 **浏览器（WASM）**，同一 Lua 内核脚本、同一快照格式
- **必须支持在开发环境通过调试口调试、下载**：IDE（OpenOCD/gdb 等）经调试口连接模拟器完成固件下载与在线调试。调试线协议编解码做成可插拔
- 指令语义集中在 Lua 脚本；芯片/板级差异来自各自的模型描述，不改动指令语义脚本
- 将来扩展：**图形化板级电路图编辑器**，绘制后生成描述文件加载进模拟器

### 1.2 非目标

| 项                                 | 原因                           |
| ------------------------------------ | -------------------------------- |
| 非 RISC-V 内核（ARM/8051 等）      | 只做 RISC-V                    |
| 模拟电路仿真（SPICE）、电压/电流级 | 只做逻辑电平层，教学场景够用   |
| 周期精确 / RTL 级 / 流水线建模     | 不建模硬件流水线，逐条顺序执行 |
| 多核 / SMP                         | MCU 场景不需要                 |

---

## 2. 总体模型

### 2.1 装配等式

```
芯片 = 内核 + 内存 + 片上外设        ← 芯片级装配
板   = 芯片 + 元件 + 连线            ← 板级装配
```

- **内核级**（换芯片零改动）：寄存器堆、PC、CSR 阵列、Lua 脚本取指/译码/执行引擎、trap/中断入口逻辑、总线接口
- **芯片级**：内存实体与区域表、片上外设（GPIO/USART/定时器/中断控制器）、厂商自定义 CSR、Flash 控制器、**调试模块**（调试口的语义，就是一个普通芯片级外设）
- **板级**：元件模型（LED/按键/串口终端）、引脚连线网络、逻辑电平传播

**图 2-1 三层装配模型**

```mermaid
flowchart TB
    subgraph BOARD["板（Board）"]
        subgraph MCU["芯片（Mcu 装配）"]
            subgraph KERNEL["内核级（Core）—— 换芯片零改动"]
                X["寄存器堆 x[32]"]
                PC["PC"]
                CSRF["CSR 阵列"]
                ENG["Lua 脚本引擎"]
            end
            MEM["内存实体<br/>SRAM / Flash / 区域表"]
            PERI["片上外设模型<br/>GPIO · USART · 定时器 · 中断控制器"]
            VCSR["厂商自定义 CSR"]
            DBG["调试模块<br/>调试口"]
            FLASH["Flash 控制器"]
        end
        LED["元件：LED"]
        BTN["元件：按键"]
        NET["引脚连线网络<br/>netlist（用户文件）"]
    end

    ENG -- "Bus trait：ReadMem / WriteMem" --> MEM
    ENG -- "Bus trait：外设寄存器访问" --> PERI
    PERI -- "中断线 int_level" --> ENG
    DBG -- "内核调试 API：halt/resume/读写" --> ENG
    FLASH -- "编程/擦除寄存器" --> DBG
    NET -- "调试口连线（探针）" --> DBG
    BTN -- "引脚电平 → 芯片引脚" --> PERI
    PERI -- "GPIO 翻转 → 板级电平" --> NET
    NET -- "电平到达" --> LED
```

### 2.2 三层定义（启动时加载）

| 层         | 内容                                                     | 来源                               | 更新驱动     |
| ------------ | ---------------------------------------------------------- | ------------------------------------ | -------------- |
| **内核级** | `kernel/rv32imac.lua`：取指/译码/执行、指令语义、CSR 行为 | 内嵌 Lua 脚本                      | 指令语义变更 |
| **芯片级** | 区域表、外设寄存器表 + 复位值 + 厂商定义/修正            | SVD + patches + 厂商资料           | 厂家资料更新 |
| **板级**   | netlist 描述（元件 + 连线，引脚用名字）                  | 用户编辑 / 将来 GUI 生成           | 用户编辑     |

约束：

1. 指令语义集中在 Lua 脚本中，Rust 宿主只提供机器状态与宿主动作，不内嵌指令语义
2. 芯片级/板级定义启动时加载并校验：缺失 / 校验失败 → 拒绝启动并明确报错

**图 2-2 定义归属：谁决定谁**

```mermaid
flowchart LR
    LUA["kernel/rv32imac.lua<br/>指令语义 + 译码 + 执行"] --> CORE["Core（内核级）"]
    CFG["芯片定义<br/>区域表 + 外设寄存器 + 复位值"] --> MCU["Mcu（芯片级）"]
    USER["用户编辑<br/>（将来 GUI 生成）"] --> T3["netlist<br/>元件 + 连线"]

    T3 --> BOARD["Board（板级）"]
    CORE -.- MCU -.- BOARD
```

> 换芯片 = 换芯片级定义；换板 = 换 netlist；Lua 内核脚本始终是同一个 `Core`。

### 2.3 运行一帧的时序（联合仿真循环）

**图 2-3 运行时序**

```mermaid
sequenceDiagram
    participant U as 用户
    participant B as 板级引擎
    participant C as Core（内核）
    participant BUS as 总线/外设

    U->>B: 按下按键
    B->>BUS: 元件电平 → 引脚采样
    BUS->>C: int_level 推入（中断线）
    C->>C: Lua 脚本取指 → 译码 → 执行
    C->>BUS: WriteMem（GPIO 寄存器）
    BUS->>B: GPIO 引脚翻转事件
    B->>U: LED 渲染（事件通道）
```

### 2.4 执行路径：Lua 脚本译码执行

**图 2-4 执行路径**

```mermaid
flowchart TB
    INSN["当前指令"] --> DEC["Lua 脚本译码<br/>16 位优先 → 32 位"]
    DEC --> EXEC["Lua 脚本执行<br/>指令语义 / CSR / trap"]
    EXEC -- "总线故障 / Raise" --> TRAP["trap 入口<br/>mcause/mepc 落账"]
    EXEC --> DONE["周期累加 → 中断边界检查"]
    TRAP --> MTVEC["mtvec 跳转"]
    DONE --> NEXT["下一条指令"]
    MTVEC --> NEXT
```

---

## 3. 功能需求

### FR-B 仿真内核

| ID     | 需求                                                                                                                                      |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| FR-B1  | RV32I 内核；GPR 数量与扩展（M/A/C/Zicsr 等）由芯片定义选择；M 态异常与中断                                                              |
| FR-B2  | **Lua 脚本执行引擎**：指令语义集中在 `kernel/rv32imac.lua`，Rust 宿主注入 `X / pc / Mem / Csr / raise / wfi` 并驱动 `step()`；逐条顺序执行 |
| FR-B3  | 压缩指令（16 位）与 32 位由 Lua 脚本统一译码，16 位优先命中                                                                              |
| FR-B4  | Lua 脚本启动时加载；缺失或语法错误 → 拒绝启动并明确报错                                                                                 |
| FR-B5  | 指令级执行 trace，供调试与对拍复用                                                                                                      |
| FR-B6  | CSR 行为由 Lua 脚本实现，Rust 宿主提供 CSR 读写闭包                                                                                     |
| FR-B7  | 虚拟时间：周期计数按指令类型分档                                                                                                          |
| FR-B8  | headless：无宿主依赖，I/O 全回调；换宿主内核零改动                                                                                        |
| FR-B9  | 状态快照 / 恢复（全 POD 字节拷贝，双宿主同格式）                                                                                          |
| FR-B10 | **内核调试 API**：halt/resume/单步/寄存器与 CSR 访问；halted 为内核状态并入快照。供调试模块与调试探针使用（断点比对在调试模块，不在内核） |

### FR-C 芯片与外设（M1 起）

| ID    | 需求                                                                                                    |
| ------- | --------------------------------------------------------------------------------------------------------- |
| FR-C1 | 芯片级定义：区域表（复位 PC、SRAM/Flash/MMIO 映射）、GPIO、USART、定时器、中断控制器                     |
| FR-C2 | 未建模外设优雅降级：复位值与访问权限正确，访问告警（附 PC），禁止静默返回 0                             |
| FR-C3 | 新增一颗 MCU = 描述输入 + 引脚表 + 行为模型，内核零改动                                                 |
| FR-C4 | **调试模块**（芯片级 Device）：DM/DMI 语义（halt/resume、抽象命令读写 GPR/CSR/内存），与 GPIO 同等待遇  |
| FR-C5 | **Flash 控制器建模**：擦除/编程寄存器与操作位序——IDE"下载" = 调试器经 DMI 写 Flash 寄存器，无魔法通道 |
| FR-C6 | **调试线协议编解码可插拔**：不同调试线协议（如 SWD）共用同一调试模块                                     |

### FR-D 宿主与固件装载

| ID    | 需求                                                                                                                                 |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| FR-D1 | CLI：加载固件、运行控制、dump 状态、回归                                                                                             |
| FR-D2 | 浏览器：加载固件交互运行，主线程不阻塞（Worker 分帧步进）                                                                            |
| FR-D3 | 固件装载：ELF32（主）/ Intel HEX / bin；解析 → 校验（地址/大小落在区域表内，越界明确报错）→ 段拷贝 → 复位（PC ← 区域表复位字段） |
| FR-D4 | 运行控制协议（双宿主同源）：load / reset / step / run / pause / break / snapshot；终止判定 = tohost / 断点 / 超时                    |
| FR-D5 | 两形态同固件 + 同输入行为一致                                                                                                        |

### FR-E 板级仿真（M2 起）

| ID    | 需求                                                     |
| ------- | ---------------------------------------------------------- |
| FR-E1 | netlist 描述格式（元件 + 连接，引脚用名字）              |
| FR-E2 | 元件模型：LED、按键、串口终端（平台内置，开源）          |
| FR-E3 | 逻辑电平传播；板级引脚 ↔ 芯片引脚双向                   |
| FR-E4 | 前端渲染：虚拟终端、LED、按键交互；波形/寄存器面板（M3） |

### FR-F 调试

| ID    | 需求                                                                                                                                                                                    |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| FR-F1 | 断点（地址）、单步、寄存器/内存/CSR 查看；指令译码信息（来自 Lua 脚本）                                                                                                                  |
| FR-F2 | 外设寄存器带名与字段解析显示（来自外设表）                                                                                                                                              |
| FR-F3 | 指令级单步调试（复用 FR-B5）                                                                                                                                                            |
| FR-F4 | 快照 / 恢复 / 回溯（CLI 与浏览器互通）                                                                                                                                                  |
| FR-F5 | **开发环境集成（必须）**：① GDB RSP 服务器（riscv-none-elf-gdb `target remote`、VS Code 可连）；② remote_bitbang 桥接 OpenOCD，使 OpenOCD 等开发环境**原样**完成下载与调试 |

### FR-G 后期扩展

| ID    | 需求                                                                                                               |
| ------- | -------------------------------------------------------------------------------------------------------------------- |
| FR-G1 | **GUI 板级电路图编辑器**：图形化绘制元件与连线 → 生成 netlist 文件 → 加载进模拟器（将来计划，格式与 FR-E1 一致） |
| FR-G2 | 云端编译、自动判分、I2C/SPI 板上从设备、第二颗芯片                                                                 |

---

## 4. 非功能需求

| ID    | 需求       | 标准                                                                                    |
| ------- | ------------ | ----------------------------------------------------------------------------------------- |
| NFR-1 | 确定性     | 同固件 + 同输入 + 同 Lua 内核脚本 → 轨迹与终态完全一致                                |
| NFR-2 | 时间可复现 | 一切时间从虚拟周期计数派生，禁用墙钟                                                    |
| NFR-3 | 性能       | ≥ 48 MIPS（通用 MCU 实时性）；M0 实测 spike；不达标逃生门 = Lua 脚本 AOT 编译为 Rust 源 |
| NFR-4 | 可移植     | 同一 Lua 内核脚本 + Rust 宿主产出 CLI / WASM；WASM core ≤ 500 KB（gzip 前）           |
| NFR-5 | 可维护     | 指令语义集中在 Lua 脚本；芯片变更不改指令语义脚本                                        |
| NFR-6 | 合规       | 产物开源分发，附来源与上游许可声明；厂商衍生数据再分发须确认，未确认标注"来源受限"      |

---

## 5. 验收标准

| 层级                | 能力              | 通过标准                                                                                           |
| --------------------- | ------------------- | ---------------------------------------------------------------------------------------------------- |
| **L1 指令正确**     | RV32/RV64 指令语义 | Rust 验证套件全绿（`l1.rs` 逐条点名 + `l2.rs` 边界/异常/随机差分 + `rv64.rs` 64 位基础设施，当前 75 passed / 0 failed（43 + 18 + 9 + 5））；RV32IMAC + Zicsr 完整，RV64IMAC + 旧版 CSR/MMU/HTIF 基础可用。 |
| **L2 芯片可用**     | MCU 级仿真        | 通用 UART 例程在 CLI 与浏览器均正确输出；未建模外设访问全告警                                      |
| **L3 双形态一致**   | 浏览器模拟        | 同固件、同快照在 CLI 与浏览器轨迹一致；主线程不阻塞                                                |
| **L4 复杂固件**     | 中断 + 时钟树     | 裸机与 RTOS 固件可运行                                                                             |
| **L5 板级**         | 板级仿真          | 浏览器按键 → 固件 → LED，与 CLI 行为一致                                                         |
| **L-D1 调试链路**   | gdb 直连          | riscv-none-elf-gdb `target remote`：断点/单步/读写寄存器与内存全部正确                             |
| **L-D2 IDE 原样**   | 开发环境下载仿真  | OpenOCD 经 remote_bitbang 完成"下载"（擦除→编程→校验→复位运行）与调试，与真板行为一致             |
| **L-D3 双链一致**   | 协议一致性        | 同一固件经 GDB RSP 与 remote_bitbang 两条链路执行轨迹一致                                          |
| **L6 GUI 编辑器**   | 将来计划          | 图形绘制 → 生成 netlist → 模拟器加载运行，与手写文件等价                                         |

全局硬性标准：

1. L1 必须最先独立验收——内核不正确，后续一切无意义
2. 语义链路可追溯：Lua 脚本指令语义 → 执行结果，验证报告随 CI 产出
3. 错误路径（表校验失败、非法指令、MMIO 告警、trap）必须有明确对外表现，禁止静默

---

## 6. 里程碑

| 里程碑               | 交付                                                                                                         | 验收                       |
| ---------------------- | -------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| **M0 MCU 内核**      | Lua 脚本内核 + Rust 宿主 CLI + 验证套件                                                                      | L1 + 性能 spike     |
| **M1 MCU 芯片**      | 芯片级定义 + 首个 MCU 模型                                                                                   | L2                         |
| **M2 板级 + 浏览器** | netlist + 元件模型 + WASM 宿主 + 前端渲染                                                                    | L3 + L5                    |
| **M3 调试完善**      | 快照/回溯、指令级单步、波形、外设面板 + 内核调试 API + 调试模块 + GDB RSP 服务器                             | FR-F 完成 + **L-D1**       |
| **M4 产品化**        | 调试线协议编解码 + remote_bitbang 桥 + Flash 控制器建模（**IDE 原样下载仿真**）+ 云端编译、自动判分、I2C/SPI | **L-D2 + L-D3** + 判分闭环 |
| **M5 编辑器与生态**  | GUI 板级电路图编辑器、第二颗芯片                                                                             | L6 + 内核零改动验证        |

---

## 7. 关键技术选型

| 主题        | 选型                                                                                                                                           |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| 语言 / 构建 | Rust + cargo（宿主）；内嵌 Lua 脚本（LuaJIT 运行时）；宿主 CLI / wasm32-unknown-unknown                                                     |
| 指令语义    | 内嵌 Lua 脚本（`kernel/rv32imac.lua`）：取指/译码/执行与指令语义；Rust 宿主提供机器状态与宿主动作                                            |
| 数据源      | 芯片级定义（SVD + patches）；用户 netlist                                                                                                    |
| 浏览器      | Worker 分帧步进；控制 / 事件 / 数据三通道；零拷贝内存视图                                                                                      |
| 板级描述    | JSON netlist（借鉴 Wokwi diagram.json 风格，引脚用名字）                                                                                       |
| 装载        | xmas-elf / ihex 解析，纯数据搬运零执行                                                                                                         |
| 快照        | 自定义 Snapshot trait（POD 拷贝），序列化外壳在宿主层                                                                                          |
| 调试集成    | 调试模块 = 芯片级 Device；宿主适配器双链路：GDB RSP 服务器（M3）+ remote_bitbang → OpenOCD（M4）；spike `--rbb-port` 为先例 |

---

## 8. 风险与资料

### 8.1 风险（按杀伤力排序）

| #   | 风险                                       | 对策                                                  |
| ----- | -------------------------------------------- | ------------------------------------------------------- |
| R-1 | 目标芯片自定义 CSR / 中断控制器未知        | 拿到芯片手册后再补，不阻塞内核开发                    |
| R-2 | 时钟树未建模                               | 列入 FR-C1（P0）                                      |
| R-3 | Lua 脚本语义与规范偏差                     | L1/L2 验证套件逐条 + 随机差分回归                     |
| R-4 | 新指令需扩展脚本                           | 在 Lua 脚本中新增译码分支并补对应测试                 |
| R-5 | 引擎性能不达标                             | M0 spike 提前验证；AOT 逃生门                         |
| R-6 | 双形态行为漂移                             | 同一快照格式交叉回归纳入 CI                           |
| R-7 | 调试线协议 / 调试模块细节缺手册            | 取对应协议手册；remote_bitbang 有 spike 先例可参考    |

### 8.2 开工资料

| # | 资料                                       | 状态               |
| --- | -------------------------------------------- | -------------------- |
| 1 | Lua 脚本内核（`kernel/rv32imac.lua`）      | ✅ 已就绪          |
| 2 | 规范参考模型（spike 等）                   | 待获取（对拍用）   |
| 3 | 目标芯片参考手册 + SVD                     | 待获取             |
| 4 | 目标芯片内核手册                           | 待获取（阻塞 M1）  |
| 5 | 开源 MCU 例程 / EVT 固件                   | 待获取（验收固件） |

---

## 9. 版本记录

| 版本       | 变更                                                                                                                                      |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| v1.0–v2.2 | C/Zig 方案、三层闭源、效果列表引入、全开源调整（已归档于 git 历史，编号 D-x/FR-x/O-x 全部作废）                                           |
| **v3.0**   | 按项目目标重新整理：只支持 RISC-V、在线仿真、双宿主、启动时加载表、GUI 编辑器列为将来计划、语言 Rust；旧定案条目删除，需求重新编号 FR-A~G |
| **v3.1**   | 新增必选需求：开发环境经 SWD（CH32V003 实为 WCH 单线 SDI）调试与下载——FR-B10、FR-C4~C6、FR-F5、验收 L-D1~L-D3、M3/M4 扩容               |
| **v3.2**   | FR-A 重构为"定义管理工具"：新增数据获取（FR-A0）与定义编辑（FR-A1），生成项顺延为 FR-A2~A7；M0 交付与选型表同步                        |
| **v3.3**   | 架构模型图（Mermaid 五图）并入 §2 总体模型，按 v3.2 术语更新（定义管理工具、调试模块、Flash 控制器）；原 ARCHITECTURE-MODEL.md 保留独立渲染版 |
| **v3.4**   | 采用 Lua 脚本内核方案：删除定义管理工具与表/生成器相关需求（FR-A、§2.2 生成管线、§2.4 表优先路径），内核语义统一由 `kernel/rv32imac.lua` 实现；同步更新选型、风险、里程碑与资料 |
| **v3.5**   | 移除 riscv-arch-test 对接：删除 CLI `--arch-test` 协议、DUT 配置与 runner 脚本；L1 验收完全以自研 Rust 测试套件为准，新增 CLI 集成测试 |
| **v3.6**   | 移除 CH32V003 等具体型号绑定，转为通用 RISC-V 模拟器：泛化外设、调试链、验收层级、风险与资料清单 |
| **v3.7**   | 内核脚本运行时由 Lua 5.4 切换为 LuaJIT：`mlua` feature 改为 `luajit`，内核脚本改写为 Lua 5.1 兼容语法（bit 库 + 16 位分块乘法）；同步更新目标、选型与版本 |
| **v3.8**   | 阶段 1+2：抽出 Lua 共用层 `kernel/common.lua`；新增 ELF64 加载器、XLEN 可配置宿主与 `kernel/rv64imac.lua` 基础子集，可加载并解码执行 riscv-angel `vmlinux` 早期启动代码 |
| **v3.9**   | 阶段 3：旧版 CSR/STATUS/PTBR、三级页表与 TLB、SRET、HTIF 控制台与 timer 中断；`vmlinux` 已输出 Linux 启动日志，仍停在 bootmem panic |
| **v4.0**   | 阶段 4：修复 AMO `.w/.d` 译码掩码、旧版陷阱返回的 32 位截断、HTIF 字符精度与 64 位内存/寄存器低位丢失；`vmlinux` 启动推进到 ramdisk 与 `alloc_bootmem_core`，仍停在对齐检查 BUG |
| **v4.1**   | 阶段 5：补齐 LR/SC 保留集，修正旧版 timer 中断投递（`CAUSE` 保留完整 64 位，供内核用移位清除中断标志），实现 HTIF `IDENTITY` 枚举响应（设备 1 为控制台 `bcd`，其余设备返回空串并置 `FROMHOST`）；用 `vmlinux` 复验已通过 `htif_bus_enumerate()`（日志出现 `htifcons: detected console with ID 1`、`console [htifcons0] enabled`），继续推进到 `devtmpfs`/clocksource/initramfs/init 阶段，随后因页缓存写覆盖 `kmalloc_caches` 导致 `kmem_cache_alloc` 取到非法 cache 指针而 panic；进一步定位为 `generic_perform_write` → `iov_iter_copy_from_user_atomic` 拿到的物理页 pfn=`0x151` 落在内核镜像末页（`_end` 的 `PFN_UP` 为 `0x153`）之前，属于内核页分配/bootmem 保留范围问题，模拟器侧的 `auipc`、`PFN_UP`、64 位加法均已复核正确（待继续排查） |
| **v4.2**   | 阶段 5 排障：用物理写 watchpoint 与 PC 追踪精确定位 vmlinux panic 的完整因果链——`iov_iter_copy_from_user_atomic+0x84` 调用 `memcpy`，dest = `page_address(mem_map[0x151])` = `0xffffffff802a2000`（`__va(pfn<<13)`），在 `+0xb0` 处把 cpio 数据写到 `kmalloc_caches[0]`，随后 `kmem_cache_alloc+0x1c` 用被污染的 cache 指针访问 `0x1005b01c` 触发缺页 panic；确认 8 KiB 页（`PAGE_SHIFT=13`，`max_low_pfn=0x500` = 10 MiB）、`min_low_pfn=0x153`、`init_bootmem` 参数均正确，pfn `0x151` 落在内核镜像保留区却被 buddy 分配，指向页缓存 page 来源/`mem_map` 索引层面的深层问题（继续排查）。同时修复两个模拟器 bug：`kernel/common.lua` 的 `irem()` 误用未定义全局 `BSUB`（应为 `B.sub`），导致内核早期约 18.8 万步处 `attempt to call global 'BSUB'` 中止；`Mem:words64` 宿主回调的参数类型由 `i64` 改为 `mlua::Value` 并经 Lua `tonumber` 归一，解决 16 MiB+ 内存中 LuaJIT ffi int64 cdata 无法转换为 i64 的执行错误。全量测试套件通过 |
| **v4.3**   | 阶段 6：`vmlinux` 完整引导至用户态——解压 initramfs、`Freeing unused kernel memory`、`init started: BusyBox v1.22.1`、按 `/etc/inittab` 拉起 `--install`/`mount` 并 spawn `-/bin/sh`，最终打印 `/ # ` 交互提示符。根因三处：① `bits64.pack()` 用 `tonumber(v)` 判断是否可退化为 double，当值恰为 `-2^53-1`（如 bootmem 位图字 `0xFFDFFFFFFFFFFFFF`）时 double 舍入到 `-2^53` 使判定通过，低 32 位被清零——`__free`/`test_and_set_bit` 的 64 位 AMO 读改写因此把 pfn `0x150-0x152` 误标为空闲而把 `0x153+` 误标为保留，页缓存拿到内核镜像末页覆盖 `kmalloc_caches`；改为按高 32 位判定精确可表示区间（\|v\| ≤ 2^53-2^32，另单列 2^53），超界保持 int64 cdata。② 缺少 `fflags/frm/fcsr`(0x001-0x003) CSR，busybox 的 `fesetround` 路径触发非预期非法指令陷阱 → 增加三个 FP CSR。③ 缺少 F/D 扩展，busybox 在执行 `fsd/fld/fadd.d` 时非法指令 → 在 `kernel/rv64imac.lua` 增加 44 条浮点指令（`flw/fld/fsw/fsd`、`fadd/fsub/fmul/fdiv/fsqrt`、`fsgnj*`、`fmin/fmax`、`feq/flt/fle`、`fcvt.*`、`fmv.*`、`fclass`、`fmadd/fmsub/fnmsub/fnmadd`），寄存器存于 `_G.FR`（Lua double），单精度经 ffi `float` 回舍，舍入固定 RNE。另新增可选调试开关 `WEAS_TRACE_PC`/`WEAS_TRACE_WRITE`/`WEAS_TRACE_RANGE`/`WEAS_TRACE_TRAP`/`WEAS_TRACE_HTIF`。全量测试套件通过 |
| **v4.4**   | 交互与性能：vmlinux 的 BusyBox shell 现在可从 stdin 接收命令（HTIF console idle 注入 + HOST 中断 + 应答清位；过滤 PowerShell 管道 BOM），`echo`/`cd` 等内建命令实测正常；修正 64 位精度丢失（`store_mem` 用低 32 位、CSR 按 lo/hi 精确传递），否则输入字节 `0x6C` 被 double 舍成 `0x70`（回显乱码）；交互运行默认不设 `--max-steps`（Ctrl-C 停止），避免执行命令后因步数到顶而退出。性能：取指合并为单次宿主调用、解码字段改用 32 位 `bit` 运算并复用字段表、CSR 存储改数组；`vmlinux` 引导 2400 万步由约 122 s 降至约 54 s（2.3x）。修复 COW 改 PTE 后 TLB 未刷新造成的死循环（权限失败时重新遍历页表）。新增 `--bench`、`WEAS_TRACE_PTE` 与 `scripts/findcsr.py` 诊断工具。外部命令 `ls` 的 `Bus error` 在 v4.5 修复。全量 79 项测试通过 |
| **v4.5**   | 修复外部命令（如 `ls`）的 `Bus error`：根因是 legacy TLB 只以低 32 位 VPN 作标签，而该 ABI 同时使用符号扩展的内核窗口（`0xFFFFFFFF8...`）与 42 位直接映射地址（`0x3FFF...`），两者低 32 位相同导致错误命中、把非法指针静默翻译成有效页并破坏内核内存。改为用完整 VPN 作 TLB 标签、按 PTE 物理地址精确失效对应表项（记录页表所在物理页，写入时只清相关项），并将过大的 TLB 从 2^19 缩到 2^10 项以避免失效扫描开销。另修正 `sync_from_lua` 遇到未初始化寄存器时为 nil 的健壮性问题。`ls` 已能正确输出 `bin dev etc init proc sbin usr`；2400 万步约 55s，全量 79 项测试通过 |
| **v4.6**   | 新增芯片级模拟：以 CH32V307VCT6 为首个目标（`--chip ch32v307`）。新增 `sim/src/chip.rs` 芯片模型：256K Flash @ `0x08000000`（含 `0x00000000` 别名）、64K SRAM @ `0x20000000`、GPIOA–E、8 路 USART、PFIC 中断控制器（ISER/ICER/IPR/VTFIDR 等）、SysTick 与系统计数器；未建模外设按 FR-C2 优雅降级（返回 0 并带 PC/instret 告警）。接线到 `mem_read_raw`/`mem_write_raw` 与 ELF/bin 加载路径，新增 `tick_chip()` 把 PFIC pending 转成带中断位的 `mcause` 陷阱并支持向量化 `mtvec`。CLI 新增 `--chip`；新增 `sim/tests/chip.rs` 4 项测试（GPIO OUTDR、USART TX、未知 MMIO、Flash 别名）。用手工编码固件端到端验证：GPIOA 写 `0xA5A5`、USART1 输出 `H`、PC 正确自循环。全量 85 项测试通过 |
| **v4.7**   | 用官方 `CH32V307EVT` 例程验证 CH32V307 芯片模拟，修正 7 处会让真实固件卡死/跑飞的问题：① `csr_write` 强制清掉 `mtvec` 低 2 位，破坏 QingKe 向量模式（base\|3），已放行；② `mepc` 强制 4 字节对齐，把 2 字节对齐的 `main`(0x74A) 改成 0x748 跳进半字中间，改为 `!1`；③ 放行 QingKe 私有 CSR `0x7C0/0x800/0x804/0xBC0`，否则启动即 HardFault；④ `c.addi16sp` 与 `c.lui` 编码重叠（funct3=011, rd=2），此前把栈调整误译成 LUI 破坏 SP，现按 RVC 立即数重排正确实现并优先匹配；⑤ 映射系统信息 ROM `0x1FFFF70C`(bit14=CH32V307) 与 EXTEN，否则 `RCC_GetClocksFreq` 取指fault；⑥ USART DATAR 支持半字写（WCH HAL 用 `sh` 发送）；⑦ 系统计数器 `SR` 改为写 0 清除、中断在 CMP 边沿触发一次；芯片模式禁用"PC 停滞"停机检测（裸机忙等是合法的）。向量模式 3 的表项按 QingKe 语义解释为 handler 地址而非跳转指令。实测 4 个官方例程全部跑通：`USART_Printf`(打印 SystemClk/ChipID 文本)、`GPIO_Toggle`(PA0 周期翻转)、`SYSTICK_Interrupt`(1 亿步中断计数=1)、`USART_Interrupt`(打印标题)。芯片测试扩到 8 项，全量 87 项通过 |
| **v4.8**   | 按 §2.1 装配等式重构：内存、片上外设、元件、连线全部改为**脚本定义**，用户改 Lua 脚本即可适配新芯片/新板，Rust 只保留按 `kind` 分派的行为模型。新增 `sim/src/defs.rs`（加载并校验 `chips/*.lua` / `boards/*.lua`，缺失或非法定义拒绝启动并报错）、`sim/src/board.rs`（元件 + netlist + 电平传播）；`chip.rs` 不再含硬编码地址/IRQ/端口，全部来自脚本的区域表与外设表，厂商私有 CSR 也由脚本登记。CLI 新增 `--board`，`--chip` 现在加载脚本，`--dump` 打印板级 LED 状态。脚本示例：`chips/ch32v307.lua`、`boards/ch32v307_eval.lua`。4 个官方例程在脚本化芯片+板级下全部继续跑通；新增定义加载与板级传播测试，芯片测试 10 项，全量 89 项通过 |
| **v4.9**   | 板级脚本成为**唯一入口**：`weas-sim --board <name>` 即可模拟，板脚本的 `chip` 字段自动加载芯片定义（支持板脚本同目录引用）；`--chip` 退为可选覆盖/校验。新增 `sim/src/script.rs`：持久 Lua VM 承载脚本中的 `behavior` 回调，外设可脚本实现 `read/write` 并用 `dev:irq/emit/console/log` 访问宿主机，元件可实现 `on_gpio/on_uart_tx/on_button` 并用 `comp:set/get/write` 维护状态；未定义行为的仍走通用 Rust 模型。示例脚本已落地：`boards/ch32v307_eval.lua` 的 LED/按键/串口终端行为、`chips/ch32v307.lua` 的 RCC 行为均由 Lua 实现。新增脚本行为单入口回归测试；全量 90 项通过，4 个官方例程在单 `--board` 入口下全部跑通 |
| **v4.10**  | vmlinux 也纳入单板脚本入口：新增 `boards/vmlinux.lua`，由板脚本声明 `kernel`/`elf`/`mem_size`/`max_steps`；CLI 从板脚本读取这些配置，`--kernel`/`--elf`/`--mem-size`/`--tohost`/`--max-steps` 仍可覆盖。`Machine::set_board` 允许无 `chip` 的 legacy Linux/HTIF 板。命令 `weas-sim --board vmlinux` 即从 Linux 版本行启动到 BusyBox `/ #` 提示符。新增 CLI 回归测试；全量 91 项通过 |
| **v4.11**  | vmlinux 统一到同一条装配等式：新增 `chips/riscv64_angel.lua`，由芯片脚本选择 `kernel`、RAM 大小与 Linux boot header；`boards/vmlinux.lua` 改为声明 `chip = "riscv64_angel"`，并加入 `TERM` 元件、`console` net 与 Lua `on_uart_tx` 行为。CLI 先由板脚本加载芯片定义，再构造 VM；HTIF 控制台字节不再由 Rust 直接打印，而是经板级元件行为输出。`weas-sim --board vmlinux` 一条命令启动到 BusyBox `/ #`；全量 91 项通过 |
| **v4.12**  | 修复统一装配模式下 BusyBox `ls` 的 `Bus error`：vmlinux 改为 chip 模式后，物理写走 `Chip::write`，绕过了平坦 RAM 路径中“PTE 写入后按物理页精确失效 TLB/ITLB”的逻辑，导致内核放宽 PTE 后仍命中旧翻译。把失效逻辑抽成 `Machine::invalidate_pte`，对 chip/flat 两条写路径统一生效；实测 `ls` 输出 `bin dev etc init proc sbin usr`，`help` 正常；全量 91 项通过 |
