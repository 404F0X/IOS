# M4 J717AP 启动主线与函数契约

目标为 M4/T8132、J717AP（iPad16,3）、iPadOS 17.6.1 / 21G101。现有证据已接通**明确软件输入下的物理入口、SPTM 内存初始化和部分跨世界调用**，并闭合 XNU 冷入口至 `FIXUPS_COMPLETE` 请求的局部链。连续 SPTM main 停在 GPU 运行态输入。构造器至 XNU 的后续链使用明确的函数 ABI 连接。TXM 已有启动输入消费、构造器及策略解析局部实现，原生入口和完整启动交接仍缺上游。

SPTM/TXM 名称后仅有地址的项目，按原固件偏移指代函数或代码段。中文名称描述观察到的职责。仓库内的 C 文件和头文件记录了项目重建的语义与接口。公开 XNU 和固定 m1n1 源码各有独立来源。

## 阅读口径与证据分级

| 标记 | 能支持的结论 | 阅读边界 |
|---|---|---|
| **源** | 公开 XNU 基线、固定社区源码的行为与接口 | 目标内核为 `10063.142.1~1`，公开基线为 `xnu-10063.141.1`。须由目标字节或执行证据连接 |
| **静** | 固定固件、设备树、原指令绑定、文件拓扑及数据布局 | 文件中存在某值或某调用，尚不计作运行覆盖 |
| **模** | 原指令与独立可读 C 在声明的软件输入、架构 provider 下的差分结果 | 覆盖由各检查记录决定。状态/内存投影检查与完整 CPU 检查分别注明 |
| **连** | 同一 Bus 的前驱输出被后继实际消费，或保存范围经完整输入读证明后接续 | 只在注明的入口、输入、终点内闭合。函数 ABI 连接须单列 |
| **备** | 代码已绑定、编译，执行为零 | 实现准备状态，不计作已闭合流程 |
| **缺** | 需要尚未取得的生产者、数据或原生硬件来源 | 不把声明的实验值、文件推导值或社区 shadow 当作设备运行态 |

图中实线表示对应软件范围内已有消费/接续证据。虚线表示显式 ABI 连接、独立分支或缺失前驱。标记不构成“已经实机启动”的等级。已存事实以 [STATE.md](../../STATE.md?plain=1#L5-L22) L5–22、L71–80 为准。本页只整理现有结果。

下文对地址采用三种记法。SPTM 短地址是镜像内偏移，历史链接基址为 `fffffff027000000`，保留重定位域常用 `S=fffffe0018684000`。TXM 短地址以 `fffffff017000000` 为基址。XNU `A8Cxxxx` 是目标 KC 的链接地址后缀，运行态由 slide 计算。不同实验中的具体 PA、VA 和表项数量只属于各自快照。

## 跨组件主线

```mermaid
flowchart TD
    N["缺：原生 BootArgs、运行态 ADT/blobs、M4 硬件初态"]
    W["明确的软件装载与 BootArgs/ADT ABI"]
    E["连：物理入口 → MMU → main 73638"]
    M["连：SPTM fixup、DT、布局、页表、CPU、I/O"]
    U["当前 main：UAT 缺 gfx-shared-region-base"]
    R["待接：UAT 完成与 I/O 原始退栈"]
    P["备：74FC4..75084 后继；CL4/TXM 入口生产"]
    K["模：75088..750D8 生产 BootKC 目标；独立 ABI"]
    G["缺：750DC..75D50 真实 caller 连接；含请求登记"]
    C["模：75E14 构造器与声明的计数器尾段"]
    X["连：构造器返回 → 原 source GEXIT → XNU 冷入口"]
    F["连：XNU 栈、slide、全部 fixup、collection 返回"]
    Q["连：FIXUPS_COMPLETE GENTER → SPTM 保存与分派"]
    D["当前请求权限为 0：实际拒绝，停于诊断 94A64"]
    N -.-> W
    W --> E --> M --> U
    U -.-> R -.-> P -.-> K
    K -.-> G -.-> C
    C --> X --> F --> Q --> D
```

职责分界是：装载侧提供镜像、内存图、BootArgs 与运行态 ADT。SPTM 产生内存库存、页表、元数据、共享 ABI 和受控请求路由。XNU 消费交接参数并完成自身早期重定位。TXM 消费版本化配置、DT、BootArgs 和启动记录，执行本地策略初始化/解析。TXM 的页面、记录请求仍需要真实 SPTM 服务闭环。以下表格区分每一处“输入来自谁”。

### 装载、入口和内存生产者

| 关键函数/功能 | 输入来源 → 状态或输出 | 安全/正确性不变量 | 尚缺的上游与证据定位 |
|---|---|---|---|
| `plan_loader`（社区 loader 数据语义，**源/模**） | 固定镜像、明确 heap/RAM、DT 容量和 runtime blobs → 顺序分配、已提交 memory-map 行、尚未发布的 entry/slide | 容量检查通过才提交完整行。保留已完成前缀。保留未知区域的未知状态 | 连续源前缀缺 `RTBuddySeg/SEPFW/preoslog` 等运行态输入。native admission 为 false。[loader plan](../vm_bootstrap/sptm_loader_plan.md?plain=1#L3-L64) L3–64。[当前来源](../../STATE.md?plain=1#L13-L14) L13–14 |
| `seed → tables → control → pauth → mmu`（**连**）。`sptm_entry_mmu.c` 的 `6B748..6B7A8` | 明确 loader/BootArgs、同 Bus 前驱 CPU/表/软件架构域 → 高 VA `73638` | 取指实际消费自产根表和物理镜像。CPU、社区 shadow、原生硬件来源分别标识 | Native BootArgs、RAM 库存和厂商硬件状态缺来源。[entry MMU](../vm_bootstrap/sptm_entry_mmu.md?plain=1#L3-L32) L3–32、L63–79 |
| main `73638` fixup（**连**） | 固件原始链编码、同域 MMU/PAuth 前驱 → 全部 438 槽实际写成，返回内部边界 `73670` | 每槽原始编码参与计算。254 次数据指针签名由保留软件 CPU 执行。独立 C 重算前驱及链结构 | 原生 Apple PAuth 语义未独立绑定。[main fixups](../vm_bootstrap/sptm_main_fixups.md?plain=1#L3-L21) L3–21 |
| `73670` BootArgs 复制、`72924` DT 初始化、`751F0` entropy（**连**） | 明确软件 BootArgs/ADT，及源侧生产的 top → DT wrapper、phase、复制后的 BootArgs、seed 消费/源清零 | 以实际字节范围为准。模板属性 length 的 bit31 与 runtime ADT 不能混用。entropy 复制和清零保留原顺序 | Native carrier/运行态 ADT 缺来源。源 top 已接，分析 BootArgs 和尾部仍属组件 ABI。[source top](../vm_bootstrap/sptm_main_source_top.md?plain=1#L3-L26) L3–26、L44–49。[状态](../../STATE.md?plain=1#L13-L22) L13–22 |
| main workspace、镜像描述符、`74EFC`、`883D4`、`74F8C → 88770`（**连**） | 源 top、BootKC-rs/镜像范围、BootArgs → 20 个初始描述符，再加 AVAILABLE/PHYS_SLIDE，进入布局 | `first_avail` 与实际布局参数消费同一自产 top。AVAILABLE 为半开区间。工作区来自原 BootKC-rs 范围 | 这段至 `88A78` 的软件链已闭合。原生 ABI 仍是外部边界。[source layout](../vm_bootstrap/sptm_main_source_layout.md?plain=1#L3-L7) L3–7、L42–66 |
| `88770` 布局、reserve/commit、页表及重定位（**连**） | 前述描述符、workspace、可用页 → dense/sparse 元数据、pool、映射、root 与区域表 | 页库存、映射和元数据各自由实际生产者产生。后继读取当前 recipient，不导入另一 actor 的终态 | 最新 lock-regs 分支有 13,287 个不同映射物理页。此数是分支快照。[region continuation](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L110-L129) L110–129。[STATE](../../STATE.md?plain=1#L71-L73) L71–73 |
| `87334` / `sptm_boot_allocate`（**模/连**） | pool 游标、kind/pages、边界、16B metadata、24B 转换表 → PA、已清零页和 kind，必要的映射维护 | 16 KiB 粒度。pool0/1 使用各自界限。kind 决定后续维护。Bus 失败保留已完成写入并停止 | 早期 21 页独立样本与后来 main 分支分别保留。不能混用地址。[allocator contract](allocator.h) L5–37、L40–62。[已执行循环](README.md?plain=1#L50-L78) L50–78 |
| `8789C` / `87A74`、`877A8`（**模/连**） | 分配/重分类请求、真实页表和页元数据 → 撤销或更新映射及引用信息、维护事件 | 元数据与 PTE 维护顺序随原指令。同步/失效在声明的执行域完成后才继续。局部失败不伪造完成 | 多 PE、DMA 与 native M4 完成仍需硬件来源。[内存维护](README.md?plain=1#L25-L48) L25–48。[区域后继](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L24-L39) L24–39 |
| CPU initializer `89D5C`、写者 `89E18`、消费者 `75E3C/75E50`（**模/连**） | `88770` 分配的 CPU arena、CPU index、当前 CPU 来源 → CPU+e38 与 Args+0 | CPU 字段来自实际 arena 的地址转换。CPU 选择、initializer 返回和构造器调用各有明确入口 | 历史局部例停 MPIDR/TXM-ro。较新 main 分支已过 CPU0 和十栈，不能把历史停点写成全局现状。[CPU 输入](cpu_constructor_input.md?plain=1#L4-L32) L4–32。[最新链](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L116-L129) L116–129 |
| `8A064` 范围链、`8829C/87DE4`、排序（**模/连**） | `/defaults/pmap-io-ranges` 的 88 条 24B 记录及页库存 → 复制、排序后的 I/O 表、映射与汇总记录 | 检查 16 KiB 对齐、加法溢出、DRAM 边界。原始 I/O 行数与汇总数意义不同 | 历史 pool0 不足例是已复现诊断。最新 main 分支已过 88 条范围、SART/NVMe。[范围输入](README.md?plain=1#L80-L105) L80–105、L124–137。[最新链](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L124-L129) L124–129 |
| UAT callback `7139C`（**连**） | 保留的 SGX 静态子树、I/O 表和 owner 调用 → 查询 GPU 运行态区域 | 属性须有真实生产者、范围和内容。缺少必需属性走实际诊断，保留 pending state | 首缺 `/arm-io/sgx:gfx-shared-region-base`。静态子树已完整保留。[最新 UAT](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L124-L129) L124–129。[运行态输入职责](../vm_bootstrap/sptm_uat_runtime_inputs.md?plain=1#L3-L40) L3–40 |

## 内存重分类与配置前提

下面是**在保留 UAT 状态上显式选择 `729F8` 的独立函数 ABI**。它保存活动 I/O frame，不代表 I/O 已返回 main。也不跨接上图的缺口。

```mermaid
flowchart LR
    A["独立 ABI：729F8；消费自产描述符和 phase"]
    B["884C8 名称匹配；得到 SPTM-ro 的 23 页"]
    C["87B68 扫描页元数据"]
    D["19 页 kind2 → kind3"]
    E["保留 1 个 root 页与 3 个 table 页"]
    F["各选中页完成映射维护与真实返回"]
    G["返回 72A1C → 72A4C 调用 788B4"]
    H["AMCC 解析：静态节点可查"]
    I["缺：运行态 aperture-count 等配置"]
    J["后续配置全部成功才发布 initialized"]
    A --> B --> C
    C --> D --> F --> G --> H --> I
    C --> E
    I -.-> J
```

| 关键函数/功能 | 输入来源 → 状态或输出 | 安全/正确性不变量 | 尚缺的上游与证据定位 |
|---|---|---|---|
| `729F8 → 884C8 → 87B68`（**模**） | 同一 recipient 的 phase、40B 描述符与页元数据 → SPTM-ro 23 页选择、19 页重分类 | 检查阶段条件、名称和既有 kind。四个 kind8/9 表页被实际比较跳过，保留身份 | 独立 ABI 已闭合至 helper 返回。进入该 ABI 的真实 main 前驱未接。[retype](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L3-L39) L3–39 |
| `877A8 → 87100 → 86C4C` 与 writer 返回（**模/连**） | 实际 root 元数据和保留 CPU → 维护事件、返回外层页循环 | 使用同 actor 根表、栈与返回状态。19 页均完成本域维护后逐层返回 | Native 多 PE/DMA 完成未知。[维护与返回](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L24-L39) L24–39、L136–146 |
| `788B4`、配置 wrapper/child parsers（**模/静**） | 原始 572B、六节点 lock-regs 子树，经真实 DT 发布/查询 → 节点可查。必需属性缺失诊断、可选属性缺失正常返回 | 节点存在与配置完整是两个条件。检查长度、计数和跨度。全部消费者成功才发布 initialized | 缺 AMCC 运行态标量/地址数组、各子节点参数。现有 parser/wrapper 合计执行 158/509 个不同指令地址，配置未发布。[静态实验](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L40-L109) L40–109。[完整前提](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L148-L180) L148–180 |
| `vm_sptm_dt_config_reference` 与 checked copy（**模**） | 已发布 DT、同 Bus 查询和格式化服务 → 同一缺属性诊断。8/128B 独立复制结果 | 服务须执行真实目标 callee 并传回完整结果。独立复制覆盖不计作配置调用覆盖 | main 的运行态配置生产者缺来源。[组合服务](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L100-L109) L100–109 |

## 交接参数、XNU 冷启动与请求闭环

| 关键函数/功能 | 输入来源 → 状态或输出 | 安全/正确性不变量 | 尚缺的上游与证据定位 |
|---|---|---|---|
| I/O epilogue `8AC2C/8AC3C/8AC44`。`vm_sptm_main_io_return_reference` 的 `74FC4..75084`（**静/备**） | 应由 I/O 自己恢复的外层 frame、DT 与地址转换服务 → BootArgs+1A8、CL4/TXM 目标全局 | 必须消费原退栈后的 caller 状态。必需 DT 查询检查存在性/16B 长度。服务失败传回真实停点 | UAT/GPU 尚未完成。49 词仅绑定/编译、零执行。[前驱缺口](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L130-L146) L130–146。[接口契约](../vm_bootstrap/sptm_main_io_return.h) L5–26 |
| BootKC target `75088..750D8`（**模**） | `BootKC-ro` 及其实际转换结果，明确的文件推导 `BootKC-entry/virt` → 交接目标 `FFFFFE003BF48000` | 目标由原查询/算术/存储产生。区分“文件可计算”与“loader 已发布”。实际 backing 对应 KC offset `38C0000` | 正例为组件 ABI。真实 main 尚需上游 runtime blobs。[target 与 backing](../vm_bootstrap/sptm_boot_args_state.md?plain=1#L112-L157) L112–157 |
| constructor `75E14`、共享 suffix `76024..760F0`、tail `76108`（**模**） | 当前 CPU、镜像属性、自产 root/dense/sparse/I/O 表 → Args。显式计数器输入后实际 RETAB | 表指针指向同一 SPTM 库存。保持未写字节。缺计数器 provider 停在实际读取点。按真实栈恢复 | `750DC..75D50` caller 路由待接。计数器为声明的外部软件输入。[constructor](../vm_bootstrap/sptm_boot_args_state.md?plain=1#L6-L51) L6–51。[共享内存所有权](shared_export.md?plain=1#L4-L35) L4–35 |
| constructor caller → `60E50` / GEXIT（**连**，前端为 ABI 连接） | 自产 Args、已生产 BootKC 目标、同 actor source context → XNU 世界的完整 frame | PC/SP/PSTATE 一起交接。保留 CPU keys/roots 和原 source 操作。不能将世界切换当作普通分支 | Native AP world transition 缺来源。[GEXIT 与组合](../vm_bootstrap/sptm_boot_args_state.md?plain=1#L83-L109) L83–109、L144–157 |
| XNU `_start`、冷栈 producer（**连**） | GEXIT frame、映射后的 KC → vector 状态、两栈、调用 `A8C8010` | 未被生产的初始值保持未知。实际使用值由目标指令定义。栈和 callee 保存均属同 actor | 已在保留软件域接至后续 slide。原生启动仍缺上游。[冷入口](../vm_bootstrap/sptm_xnu_startup.md?plain=1#L3-L58) L3–58 |
| slide `A8C8010`、collection `A8C8880`、slide epilogue（**连**） | 自身 load commands、链式 fixup 数据、运行态 slide、栈/架构域 → 全部 fixup 写入及真实返回 `A8C4074` | 516,710 个槽来自 368 条链。每个写入消费该 actor 的当前数据。静态槽库存与动态执行分记 | GENTER 前累计 24,972,906 次语义退休。完整链已在本域闭合。[fixup 与返回](../vm_bootstrap/sptm_xnu_startup.md?plain=1#L60-L97) L60–97 |
| XNU `A8C4084` GENTER、SPTM `603F8` 保存入口（**连**） | XNU 实际 `FIXUPS_COMPLETE` 请求及当前完整 frame → SPTM GPR、D8..D15 和系统状态保存、转 `8EE70` | 当前 SP banks 来自当前 phase。历史冷栈记录不替代当前值。被消费 SIMD lane 使用已有已知位 | 1 次 GENTER、5 次 source CPU 维护及后续 SPTM 保存/分派有比较。selected handler 尚未运行。[请求进入](../vm_bootstrap/sptm_xnu_startup.md?plain=1#L98-L127) L98–127 |
| dispatcher `8EE70`。登记 `750F8 → 8ED24`（**连/静**） | 实际 state5/event2、请求组表 → next-state9，当前 group0 mask0 触发拒绝，经 `8EC1C` 到 `94A64` | 路由实际检查当前许可表。缺登记不隐式允许。diagnostic callee 保留未执行状态 | 另一 caller scope 已执行 permission2 登记。其写者须经真实 `750DC..75D50` 在当前 Bus 接入。本链当前 133 个 SPTM 词已闭合到拒绝点。[分派与登记来源](../vm_bootstrap/sptm_xnu_startup.md?plain=1#L114-L137) L114–137。[dispatch 边界](../vm_bootstrap/sptm_fixups_dispatch.h) L5–38 |

### 共享 ABI 中不能混为同一对象的表

| 对象 | 生产/导出与消费 | 类型和数量口径 |
|---|---|---|
| 镜像描述符库存 | loader/main 发布命名范围，构造器/TXM 输入适配器查找 | 40B 行，按名称描述镜像和保留区。不是地址翻译表 |
| PA→VA 区域表 | SPTM 布局/重定位生产。Args+D8/E0 导出 count 地址/表地址 | 24B 行，含 PA、VA、page count。快照中的 11 行是地址翻译范围 |
| dense 页元数据 | `88770` 与 allocator 维护。Args+110 导出同一张表 | 每个 16 KiB 页对应 16B 行。仍由 SPTM 拥有，不是另造共享副本 |
| sparse/summary 表 | SPTM 实际生产者。Args+128/+130 导出 count/表 | 16B 行。构造器快照的 77 条汇总与 88 条 I/O 原始范围不同 |
| 原始 I/O 范围表 | DT `/defaults` 经 `8A064` 链生产。Args+138/+140 导出 | 24B 行。本设备模板 88 条 |
| CPU 预分配 slots 与 TXM 启动 list | Args+150/+158 导出 slots/常量10。TXM list 由 caller 另给 | slots=10 不生产 TXM list。0/1/10 条 TXM 输入分别是独立实验 |

定位：[shared export](shared_export.md?plain=1#L4-L35) L4–35。[完整共享字段](../vm_bootstrap/sptm_shared_args.md?plain=1#L18-L38) L18–38。[constructor 字段](../vm_bootstrap/sptm_boot_args_state.md?plain=1#L26-L40) L26–40。[TXM 输入来源](../txm_log/README.md?plain=1#L553-L579) L553–579。

## TXM · 共享配置消费与本地初始化

```mermaid
flowchart TD
    S["SPTM 自产 Args、命名库存、区域表、DeviceTree"]
    H["明确的输入转接 ABI；list、arena、命令载体连接由 caller 提供"]
    A["AP/XNU：复制共享配置 → libsptm 就绪状态"]
    T["TXM：版本/配置导入、DT 与 BootArgs 消费"]
    Z["空 list：启动片段到 20894"]
    L["非空 list：真实记录查询，到页面/记录服务请求"]
    O["缺：SPTM 服务副作用与返回闭环"]
    V["TrustCache 文件输入：目录格式不匹配，实际诊断"]
    C["独立 constructor ABI：1B214"]
    P["设备策略、UDID、内嵌 DER caller"]
    R["本地成功例：constructor 正常返回；DER status 40h"]
    N["缺：原生 TXM/CL4 入口、真实 handoff 与完整启动前驱"]
    S -.-> H
    H --> A
    H --> T
    T --> Z
    T --> L --> O
    T --> V
    H -.-> C --> P --> R
    N -.-> H
```

AP、TXM 两个消费者已有“同一 SPTM exit 快照”对照，复制相同的 124 个配置字节。AP 片段有各自入口，TXM 输入转接仍有显式 caller 选择。图中的 constructor 分支复用的是独立局部证据，未将非空记录请求、TrustCache 诊断或 `20894` 到 constructor 之间画成闭合执行。

| 关键函数/功能 | 输入来源 → 状态或输出 | 安全/正确性不变量 | 尚缺的上游与证据定位 |
|---|---|---|---|
| `txm_monitor_start` 与共享配置导入（**模**） | 只读物理 reader、SPTM base/Args、自产区域表/库存。caller 的 list/features 等 → TXM 软件输入与启动状态 | 只读快照不改 backing。版本/配置字段按真实 stores/reads 处理。十 slots 与 list 长度分开 | 命令载体连接、arena、list 和转接是声明的 ABI。非空 list 仍有服务缺口。[snapshot API](../txm_log/README.md?plain=1#L645-L676) L645–676。[fresh publication](../txm_log/README.md?plain=1#L685-L709) L685–709 |
| cold caller `2077C`、`41E30`、`42218`、`18B38`。启动记录 `20808` 后继（**模**） | 自产 11 行区域表、AVAILABLE 内的声明起点、caller list → 地址查询、分配请求、日志/数组。独立后服务片段初始化记录 | 页面请求仅记真实请求。没有 monitor 服务副作用的例子不声称完成分配。容量与零填充按目标语义 | 页面服务与记录服务真实执行/返回尚缺。post-service 片段单列。[cold/records](../txm_log/README.md?plain=1#L491-L545) L491–545 |
| DT publisher `20D74`、bootargs publisher `18438`（**模**） | handoff+10/+18 的 DT 与 +58 的 BootArgs 指针 → DT context/ready、BootArgs 全局 | DT 地址与范围按目标校验。非对齐输入在 context/ready 发布前诊断。helper 必须真实返回 | handoff 本体及原生 entry 前驱缺来源。logger 后续已接，历史 prefix 停点单独保留。[publishers](../txm_constructor/README.md?plain=1#L73-L99) L73–99 |
| constructor `1B214..1B4D0`、UDID `21380..2157C`（**模**） | 已发布 DT/bootargs、model、restore/平台字段、目标嵌入数据及显式架构域 → 设备策略、UDID、回调字段与开关。正常样本返回 | 检查字符串界限和字段。外部服务执行原目标 callee。按原顺序保留状态写入，故障保留已写前缀 | 完整 constructor-to-boot 与原生架构来源仍缺。可读 C 覆盖状态/调用/停止语义，CPU 保存由执行器负责。[constructor semantics](../txm_constructor/SEMANTICS.md?plain=1#L3-L43) L3–43。[实际 C 服务契约](../txm_constructor/constructor.h) L1–32 |
| DER caller `260AC..26194`、parser/evaluator（**模**） | constructor 的 owner、64B 输出、目标内嵌 DER `C6C4..C7EF` → context、输出和 status。成功例 `40h` | 清输出后检查参数。拒绝跨度溢出。两次调用后重读目标 sentinel。caller C 通过原 target parser/evaluator 服务执行 | 这是本地语义结果。runtime owner 的完整启动来源和原生 admission 缺前驱。[DER caller](../txm_context/README.md?plain=1#L3-L32) L3–32、L48–60 |
| TrustCache 启动范围消费（**模**） | SPTM 命名库存内 TrustCache pair、明确 standalone v2 文件 → 范围描述符及 `20BDC`、参数 `25h` 的实际诊断 | 文件模块与 iBoot 目录格式必须区分。62,976B 已知文件字节与 65,536B 分配范围分记，未知尾部保持未知 | Native runtime 目录内容缺失。当前是输入格式不匹配。[file boundary](../txm_log/README.md?plain=1#L553-L590) L553–590 |
| TXM pre-entry/异常环境保存与接收（**模**） | 声明的架构上下文与 SPTM 向量生产者 → 有限 SVC/向量分派。另有 pre-TXM 环境保存片段 | 异常上下文、进入 TXM 前环境保存、入口目标各有自己的生产者。缺绑定在真实依赖点停下 | 原生环境/入口未闭合。旧 fresh-loader 分支区域不覆盖其 LAB 布局，入口全局保持0。不等同于最新 main 已到 TXM。[TXM entry 证据](../txm_exception_entry/README.md?plain=1#L3-L22) L3–22、L56–102 |

## 当前真实卡点与证据使用边界

1. **原生装载与入口**　缺真实 Native BootArgs、resolved runtime ADT、运行态 blobs 与硬件初态。固定 m1n1 loader、文件输入和分析 carrier 有完整来源记录，但仍是软件 ABI。历史 r3 carrier 还存在 1,152B 源与 SPTM 请求 1,160B 的长度差，不能从样本推断实机内存容量。见 [STATE](../../STATE.md?plain=1#L13-L19) L13–19、[carrier 对照](../txm_log/README.md?plain=1#L622-L635) L622–635。
2. **连续 SPTM main**　静态 SGX/lock-regs 等子树已随主线保留。首缺 GPU 的 `gfx-shared-region-base` 及同类运行态区域生产者/内容。独立 AMCC 配置解析也缺必需运行态属性，完整初始化尚未发布。见 [最新主线与配置](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L116-L180) L116–180。
3. **main 到交接和请求登记**　需真实完成 UAT/I/O 返回，消费原退栈的外层 frame，再衔接 CL4/TXM/BootKC 目标和 `750DC..75D50`。已编译的 49 个指令字是准备项。独立目标/构造器正例是组件 ABI。XNU 的已闭合局部链发出请求后，当前权限表为 0，实际进入拒绝诊断。缺的登记上游已有真实写者定位。见 [main 后继](../vm_bootstrap/sptm_boot_region_transition.md?plain=1#L130-L146) L130–146、[XNU 当前请求](../vm_bootstrap/sptm_xnu_startup.md?plain=1#L114-L137) L114–137。
4. **TXM 原生启动与服务**　缺实际 entry/handoff、页面和记录服务闭环、native TrustCache 目录。constructor/DER 的本地成功例与声明的异常入口不能补齐这些来源。见 [TXM 输入/服务](../txm_log/README.md?plain=1#L553-L590) L553–590、[TXM entry](../txm_exception_entry/README.md?plain=1#L56-L86) L56–86。

可复核的主要留存位置：`Q/sptm-entry-mmu`、`Q/sptm-main-fixups`、`Q/sptm-boot-region-transition-live/lock-regs-*`、`Q/sptm-boot-entry-targets/new-source-abi/positive/handoff` 及其 `exit/xnu-entry` 后继、`runs/txm-constructor-readable`、`runs/txm-context-readable`。`Q` 按 [STATE](../../STATE.md) L6 定义。各相对文档链接给出具体检查文件及对应范围。局部闭合的验收以保存的输入、当前 CPU/Bus、顺序访存、原字绑定、已比较状态及终点为准。原生多核/DMA/厂商硬件保证仍需对应来源。
