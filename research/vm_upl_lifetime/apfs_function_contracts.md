# APFS 挂载、撤销与设备关闭 · 逐函数契约

本文说明 M4 iPad Pro（T8132／J717AP）、iPadOS 17.6.1 的近期 APFS 挂载过程，涵盖从设备路径打开、容器登记、取得卷，到资格检查拒绝、事务与缓存回收、设备关闭和 VFS 返回的各步。目标内核为 10063.142.1~1。公开 XNU 对照基线为 `xnu-10063.141.1`。文件系统数据取自 21G101 系统映像，21G93 与 21G101 的对应内核片段使用相同软件输入作过对照。[当前状态](../../STATE.md?plain=1#L75)、[详细执行记录](apfs_vnode_prepare.md?plain=1#L2335)记录了这些已确认事实。

阅读时要区分三层返回值。`nx_mount` 返回 0 并输出容器。`apfs_mount` 首次返回 0 并输出卷，独立的立即重入返回 16。外层 `apfs_vfsop_mount` 因媒体资格检查返回 1 而撤销，最终返回 1（`EPERM`）。真实驱动关闭片段停在 `A15AC44`，后文的关闭返回 0／6 是两份独立调用方对照。

## 如何阅读证据和图

地址均写成相对统一内核基址 `K` 的十六进制偏移，例如 `A7EB034` 表示 `K+0xA7EB034`。`A708EEC` 是实验入口保存的组件返回哨兵。只有地址而无已确认名称的函数保留地址。`path`、`detach`、`close` 等 Python 文件名是实验分段名称。

| 标记 | 含义与适用边界 |
|---|---|
| **目标片段** | 已有记录中执行了目标代码字，并与逐指令 C 的帧、声明内存、访问次序等作对照。具体覆盖到文内所列分支和停点。 |
| **XNU 源码** | 公开基线解释接口、计数、锁和错误语义。私有 APFS 的字段和分支仍以目标片段为依据。 |
| **软件条件** | 库存、注册表、时钟、路径解析结果等由实验提供。随后消费这些输入的代码可以是真实目标片段。 |
| **独立交接** | 两个已保存组件各有栈。只交接记录中明确列出的值或字段。图中虚线用于这类交接或尚未连接的来源。 |
| **调用方对照** | 在被调函数返回 ABI 外给结果，执行调用方余下路径。它与保留的驱动停点分开保存。 |
| **推断／未证** | 由接口解释得到的职责或仍待取得的运行态来源。没有对应的完整执行结论。 |

每份函数契约列出职责、前置条件及其提供者、输出与失败、相关保护与未证项。这里的“保护”指已见的引用、状态、边界检查、同步和数据校验。它们各自约束所在层的行为。

## 一、从路径到一个可关闭的设备 vnode

```mermaid
flowchart TD
    P["APFS 路径处理片段<br/>设备名拆为容器路径和卷槽"] --> O["vnode_open<br/>分配 nameidata 和属性对象，模式 0x13"]
    O --> V{"内部 vn_open<br/>路径解析与驱动打开是否成功？"}
    V -. "软件条件：现有块设备 vnode，返回 0" .-> G["vnode_getwithref<br/>取得一份 I/O 引用"]
    V -. "解析、授权、d_open 的实际过程待接" .-> VG["缺口：完整打开来源"]
    G --> R["vnode_ref_ext<br/>取得使用引用和写引用"]
    R -. "独立 helper 的内存结果回接打开返回段" .-> OR["vnode_open 返回段<br/>输出 vnode，归还临时对象"]
    SO["spec_open 块设备成功尾部<br/>独立片段写 si_opencount 为 1"] -. "只交接打开次数" .-> L["后续关闭的配对状态<br/>使用、I/O、写、打开次数分别记账"]
    OR --> M["后续容器登记成功<br/>调用 vnode_setmountedon"]
    M --> U["vnode_put<br/>归还打开阶段的 I/O 引用"]
    U --> L
```

路径片段在 `A7837E8` 实写槽号：`/dev/disk0s1s1` 得到容器路径 `/dev/disk0s1`、槽 0。`snapshot@/dev/disk0s1s12` 得到槽 11。设备表查找 `A71C278` 未命中后取得 96 字节表项，初始状态字为 `0x40000000`，设备计数由就绪时的 1 增为 2。路径输入来自缓存设备名和固件 `/dev/` 前缀，前面的 VFS 挂载表扫描未命中是软件条件。[路径与登记记录](apfs_vnode_prepare.md?plain=1#L2411)、[登记脚本](apfs_nx_volume_register_check.py#L1)。

### C01 · `apfs_vfsop_mount` · VFS 外层挂载与撤销的拥有者

**职责与前提。** 外层片段建立 VFS 调用栈和挂载请求，调用容器／卷逻辑，并在失败时撤销本次持有的资源。函数名称由实际日志中的 `apfs_vfsop_mount` 支持。实验从 `A77FF48` 等分段入口建立独立栈，324 字节请求由分配器提供 384 字节槽。模式 2 在分配后由软件写入，跳表产生 W26=1。挂载参数复制及入口以前的选择过程仍待接。

**输出、失败与保护。** `apfs_mount` 成功后，它继续要求媒体资格。收到 1 后保留该错误、撤销计数与请求、释放卷／容器及设备表引用。最终恢复 X19–X30 和 SP，返回保存的组件哨兵。空表路径与带登记项路径各自留存。后者有实际 `nx_unmount` 与关闭过程。VFS 安装挂载点的成功分支未证。见[入口与分派](apfs_nx_volume_enter_check.py#L91)、[错误撤销](apfs_nx_volume_unwind_check.py#L34)、[已登记设备路径](apfs_nx_volume_registered_check.py#L32)、[最终调用方返回](apfs_nx_volume_close_check.py#L177)。

### C02 · `vnode_open`（`81A9618`） · 打开路径的公共包装层

**职责与前提。** 接收路径、模式及输出地址，准备 `nameidata`，委托 `vn_open`。路径与模式 `0x13` 来自 APFS 登记调用方，分配器使用已声明的软件库存。目标现场中的 408 字节 `nameidata`、456 字节属性对象分别占用 416、464 字节槽。

**输出、失败与保护。** 目标成功返回段将 vnode 写入输出，两个临时槽清零归还。单独给定 `vn_open=16` 时，两版都先释放 464 字节的属性槽，跳过 `ni_vp`，清空 `*vpp`，再释放 416 字节的路径槽并原样返回 16。每组的 53 次有序访问与 [C 返回段](apfs_nx_vnode_open_reference.c#L164)一致。内部查找仍为外部条件。[失败返回对照](apfs_nx_vnode_decline_reference_check.py#L34)、[目标分配与内部边界](apfs_nx_volume_register_check.py#L84)、[成功返回与归还](apfs_nx_volume_lookup_check.py#L90)、[XNU `vnode_open`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L7698)。

### C03 · `vn_open` · 本次明确保留的内部打开边界

**职责与前提。** 在公开接口关系中承接名称解析及打开流程，成功时在 `nameidata` 中留下 vnode。目标到达内部入口 `81CB5AC` 后，软件条件提供既有块设备 vnode 和成功结果。辅助调用另行执行 `vnode_getwithref`、`vnode_ref_ext`，再接回 `81A96EC`。

**输出、失败与保护。** 成功对照输出 `ni_vp` 和 0。普通设备拒绝分支现已从 `d_open` 接到 `vn_open_auth`、清空 `ni_vp` 与包装层返回，见 C33 到 C37。完整路径解析、授权判定和其他重试条件仍待接。[交接实现与来源标注](apfs_nx_volume_lookup_check.py#L36)、[XNU 调用点](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L7731)。

### C04 · `vn_open_auth_finish` · 解释写引用来源的源码契约

**职责与前提。** XNU 中在打开完成阶段持有 I/O 引用时调用 `vnode_ref_ext(vp, fmode, 0)`，随后发出打开通知。前提由内部打开链提供。本次执行使用独立 `vnode_ref_ext` helper 重现所需的引用结果。

**输出、失败与保护。** `vnode_ref_ext` 失败时原样返回错误，成功后返回 0。源码中的 MAC／kauth 打开通知不能替代此前的打开授权。本函数的整段目标执行和通知回调尚未连接。见[XNU `vn_open_auth_finish`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_vnops.c#L185)、[修正打开模型的记录](apfs_vnode_prepare.md?plain=1#L2502)。

### C05 · `vnode_getwithref`（`81A50D4`） · 取得 I/O 生存期引用

**职责与前提。** 打开时，既有块设备 vnode 由软件路径解析结果提供。关闭前由仍保留的设备表提供。目标在 vnode 锁保护下以 `vid=0, vflags=0` 调用 `vnode_getiocount`，更新 `v_references` 并取得一份 I/O 引用。[XNU 入口](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6333-L6336)、[计数更新](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6730-L6738)。

**输出。** 打开与关闭前的调用均返回 0，I/O 引用各从 0 增到 1。打开样本的 `v_references` 从 0 增到 1。[打开时获取](apfs_nx_volume_lookup_check.py#L36)、[关闭前重新获取](apfs_vnode_prepare.md?plain=1#L2499)。

入口名称由 `vm_swap_put` 的调用点交叉定位。目标 `80B7704` 调用 `81A50D4`。公开 XNU 10063.141.1 在对应位置调用 `vnode_getwithref(swf->swp_vp)`，成功后调用 `vm_swapfile_io`。21G93 内核成员的 `LC_SYMTAB` 符号条目数为 0。[目标调用点](README.md?plain=1#L309)、[公开 XNU 调用点](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.c#L1832-L1836)。

### C06 · `vnode_ref_ext`（`81A4C3C`） · 保留使用和写引用

**职责与前提。** 接收刚取得 I/O 引用的 vnode，模式直接读自保留的打开栈，值为 `0x13`。目标执行后，使用／I/O／写计数从 `0/1/0` 变为 `1/1/1`。

**输出、失败与保护。** 样本返回 0。XNU 在锁内核对既有有效引用，对非拥有者访问 drain／terminate／dead 节点可返回 `ENOENT`，并对写计数异常作诊断。它是打开与关闭配对的关键前提：早期只给使用引用的模型在关闭时进入写计数诊断，现有结果已从正确打开状态重放。[目标 helper](apfs_nx_volume_lookup_check.py#L49)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L2332)。

### C07 · `vnode_put`（`81A1B24`） · 交还一份 I/O 引用

**职责与前提。** 登记路径在置位设备标记后归还暂用的 I/O 引用。`vnode_close` 最后也交还关闭入口持有的 I/O 引用。两份引用均由 `vnode_getwithref` 取得，关闭前的 vnode 来自设备表。

**输出、失败与保护。** 登记时返回 0，计数为 `1/0/1`。调用方关闭对照最后为 `0/0/0`。XNU 在 vnode 锁和临时 hold 下处理引用下降及后续 inactive／队列状态。是否进入这些动作由节点状态决定。它不承担模式中的写引用释放，该工作由 `vnode_rele_ext` 完成。[登记返回](apfs_nx_volume_lookup_check.py#L121)、[关闭计数断言](apfs_nx_volume_close_check.py#L185)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6436)。

### C08 · `spec_open` · 根据块设备打开结果决定是否增加计数

**职责与前提。** `si_opencount` 是 specfs 设备打开次数，与 vnode 的三种引用分开记账。独立片段沿用已保存打开帧，以软件 `d_open=0` 为前提，执行块设备成功尾部，在 `81E0DF8` 写出 1。

**输出、失败与保护。** 只把该字段从独立片段交接到关闭帧，供最后关闭判断和递减配对。新实验接收 C28 的结果。下层拒绝时，`81E0CE8` 选择解锁分支，不读写打开次数，原 I/O 引用仍为 1。调用方在解锁后取回错误 16。成功时增加打开次数，再与 `spec_close` 配对。C33 至 C35 把设备锁、错误清理和引用归还接回 C02，最终交还同一错误 16。[分支与错误保存](apfs_nx_media_lifecycle_check.py#L47)、[独立尾部与单字段交接](apfs_nx_volume_close_check.py#L43)、[XNU 成功尾部](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/miscfs/specfs/spec_vnops.c#L456)。

## 二、容器返回、卷返回与挂载资格是三个边界

```mermaid
flowchart TD
    N["nx_mount<br/>读 NXSB、选检查点、构造容器与事务"] --> NR["独立组件返回<br/>0，输出容器，事务为 424"]
    NR -. "保存的同档同执行侧结果<br/>接回实际 BL 后 A71C95C" .-> CB["A7831C0 回调<br/>检查槽号、数量和非空 OID"]
    CB --> CK{"槽与 OID 检查通过？"}
    CK -->|"本样本返回 0"| PUB["登记设备并置 SI_MOUNTEDON<br/>归还临时 I/O 引用"]
    CK -. "其他拒绝分支未执行" .-> CG["缺口：完整拒绝行为"]
    PUB --> A["apfs_mount<br/>按 OID 1026 取得缓存卷"]
    A --> Q{"已有挂载状态？"}
    Q -->|"首次：返回 0 并输出卷"| E["apfs_iokit_mount_eligibility<br/>从卷或容器设备寻找媒体"]
    Q -->|"独立立即重入：返回 16"| BUSY["清本次输出，归还重查引用"]
    E --> EQ{"匹配 IOMedia？"}
    EQ -->|"软件注册表未命中：返回 1"| RB["apfs_vfsop_mount<br/>保留 EPERM 并撤销"]
    EQ -. "匹配成功路径待接" .-> MG["缺口：实际媒体与成功安装"]
```

### C09 · `nx_mount`（`A7EB034`） · 容器级构造与输出

**职责与前提。** 以设备、挂载选项和输出槽为边界，读取 NXSB、选择检查点、建立对象缓存、卷对象和新事务。设备几何与回调、运行时分配库存、sysctl 描述符及镜像块由各自前置组件／软件条件提供。21G101 NXSB 为 4096 字节，容器容量 6,998,196,224 字节。选中 XID 423，卷 OID 1026，后建事务 424。

**输出与失败。** 已执行组件返回 0，输出容器，保留活动头 423 和事务 424。空 sysctl 树的另一分支在第二次查询后返回 2 并释放设备等资源。冻结／同步路径得到的 13 记录在该调用层，`nx_mount` 此分支随后仍返回 0。

**保护与边界。** 已有样本覆盖头长度、魔数、对象校验、设备容量比较、检查点选择、对象引用和缓存锁。真实磁盘控制器、成功写入与事务持久化仍待接。`A71C958` 是实际调用点，但其返回值与容器指针来自另一保存栈，交接核对同档、同执行侧容器地址及前 256 字节。组件哨兵不能直接当成 VFS 调用点。见[头与容量](apfs_vnode_prepare.md?plain=1#L1480)、[失败分支](apfs_vnode_prepare.md?plain=1#L1551)、[实际返回及三个调用点](apfs_vnode_prepare.md?plain=1#L2275)、[交接实现](apfs_nx_volume_lookup_check.py#L76)。

### C10 · `A7831C0` · 设备登记调用方提供的容器检查回调

**职责与前提。** 调用方将它作为函数指针传入，实参为容器和卷槽地址。它消费路径片段已生成的槽号及 `nx_mount` 已返回的 NXSB／容器状态，核对槽范围、NXSB 数量及非空 OID。

**输出、失败与保护。** 当前槽 0、OID 1026 的目标分支返回 0，允许登记继续。这里的保护是卷槽及对象选择的完整性检查。其他输入的拒绝行为尚未覆盖。名称未确认，保留地址。它是间接回调，执行记录同时检查实参和 LR。[回调及返回断言](apfs_nx_volume_lookup_check.py#L115)、[回调来源与路径](apfs_nx_volume_path_check.py#L1)。

### C11 · `vnode_setmountedon` · 发布设备已被挂载使用的标记

**职责与前提。** 容器检查回调成功后，调用方对仍持有 I/O 引用的块设备 vnode 设置 `SI_MOUNTEDON`，随后 `vnode_put`。设备表在 `A71CFBC` 写入容器和 vnode，状态字变为 `0x06000001`。

**输出、失败与保护。** XNU 的函数为 void，在 vnode 锁内置位标记。目标片段观察到标记后继续登记。它标识设备使用状态，VFS 最终是否安装挂载点还取决于资格检查。标记锁的无争用路径已执行，多线程竞态未证。[登记发布](apfs_nx_volume_lookup_check.py#L121)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/kpi_vfs.c#L2256)。

### C12 · `apfs_mount`（`A7C7E84`） · 取得卷并建立卷级挂载状态

**职责与前提。** 输入为容器、OID、选项和卷输出地址。实际调用链为 `A780BAC → A7C7E84 → A780BB0`。容器、槽号和登记表来自前述路径。缓存卷来自镜像构造。软件时钟提供 24 MHz、零历元和零校时，样本时间戳为 1,000,008,999 ns。

**输出、失败与保护。** 首次返回 0 并输出卷，卷取得引用与时间戳，标志成为 `0x20`。成功态的独立副本立即再调返回 16（`EBUSY`），本次输出清空，重查临时引用归还。主路径仍使用首次输出。缓存查找、引用和已有挂载状态判断是已见保护。未缓存卷、其他选项与首次调用的其他失败分支未证。[入口和结果](apfs_vnode_prepare.md?plain=1#L2344)、[独立可读 C 对照入口](apfs_nx_volume_enter_reference_check.py#L1)、[目标状态检查](apfs_nx_volume_enter_check.py#L139)。

### C13 · `apfs_iokit_mount_eligibility`（`A72E110`） · 检查媒体服务资格

**职责与前提。** 外层已有卷，但卷和容器的媒体节点均为空，于是从容器设备 vnode 重取设备号 `0x01000000`，查找 IOMedia。软件注册表缺少对应媒体服务。符号库存不足的停点先被保留，另一分支提供四个 32 字节槽后让查找实际执行。

**输出、失败与保护。** 查找仍为空，返回 1 至 `A7815A0`，外层据此拒绝挂载。这里是卷与设备服务之间的资格门槛。其通过条件和有实际媒体节点时的后续路径未证。前面的容器／卷返回 0 不能提供媒体资格。[目标分支和断言](apfs_nx_volume_unwind_check.py#L17)、[两次查找与日志](apfs_vnode_prepare.md?plain=1#L2337)。

## 三、失败回滚先处理卷，再处理容器和缓存

资格失败后，外层把卷标志从 `0x20` 改为 `0x800`，容器挂载计数从 1 减为 0，撤销 324 字节请求记账并归还整槽 384 字节。卷后续同步返回 `0xe00002cd`，转换为 13，清理仍继续。标志经 `0xa00` 到 `0x200`，时间戳与设备号清零，卷引用退回原有缓存状态。这些是目标片段观察到的卷清理动作。其中未确认名称的私有 helper 以调用地址 `A7C84D8 → A72DACC` 定位。[卷撤销](apfs_nx_volume_unwind_check.py#L75)、[释放与同步记录](apfs_vnode_prepare.md?plain=1#L2349)。

```mermaid
flowchart TD
    F["apfs_vfsop_mount 撤销<br/>卷计数、请求、时间戳与引用退回"] --> D{"设备表有本次登记项？"}
    D -->|"独立空表样本"| ER["释放表锁<br/>VFS 返回 1"]
    D -->|"本条登记主线：最后引用退出"| SD["is_system_shutting_down<br/>读取 I/O 与 BSD 状态"]
    SD -->|"软件普通运行态 0、0"| NX["nx_unmount<br/>释放事务 424、树及设备句柄"]
    SD -. "其他关机输入未覆盖" .-> SG["缺口：关机分支"]
    NX --> CC["A7F1064 缓存回收<br/>撤销预算，按类型归还对象"]
    CC --> Q{"4 KiB zone 需要空 magazine？"}
    Q -->|"无空组"| Z["80887C4 严格停点<br/>缺 zc_magazine_zone"]
    Q -->|"另一分支提供一组空 magazine"| RC["XNU 回收队列<br/>交出满组，接纳待释放页"]
    RC --> RET["回到 A71BDEC<br/>容器、对象缓存等已归还"]
    RET --> VM["vnode_clearmountedon<br/>再 vnode_getwithref 后进入关闭"]
```

### C14 · `is_system_shutting_down` · 容器最终释放前的运行态条件

**职责与前提。** 已登记设备的最后引用退出后，表项状态从 `0x06000001` 变为 `0x46000000`。调用方检查系统关机状态再走容器清理。目标先后缺 I/O 状态和 BSD 状态，各停点独立保留，再提供普通运行时的 `0,0`。

**输出、失败与保护。** 此条件允许走到 `nx_unmount`，当时设备仍有 `SI_MOUNTEDON`。它依赖系统运行态发布，非零输入的清理选择未证。[状态读取与到达清理入口](apfs_nx_volume_registered_check.py#L82)、[公开来源说明](apfs_vnode_prepare.md?plain=1#L2438)。

### C15 · `nx_unmount`（`A7EDB24`） · 拆除容器持有的事务和设备资源

**职责与前提。** 输入是仍在设备表登记的原容器，LR=`A71BDEC`。事务 424、四个事务节点、八个 4 KiB 缓冲区、树和设备句柄均来自前面实际构造状态。释放点的软件分配器视图借用分配点已发布的 zone／统计指针，匹配名称、类型签名的两项重定位目标、标志和长度。

**输出与失败。** 目标清零整理状态、解除 reaper 引用但留下缓存引用。设置事务关闭标志，`A80F014` 返回 0。随后归还节点、缓冲区、事务管理器、树以及两个 16 KiB 设备缓冲区、设备名和句柄。到设备释放时 APFS 累计减少 72,160 字节。它以尾调用进入 `A7F1064`，此时尚未完成缓存归还，也尚未关闭设备 vnode。

**保护与边界。** 已核对清零、逐个槽地址、锁计数、类型分派和引用下降。I/O 记账另有口径，不能与 APFS 减少量相加。其他事务关闭错误路径与真实运行态分配器库存未证。[清理入口和类型核对](apfs_nx_volume_detach_check.py#L1)、[逐阶段资源表](apfs_vnode_prepare.md?plain=1#L2450)。

### C16 · `A7F1064` · 容器缓存与对象的最终回收

**职责与前提。** 接受 `nx_unmount` 的原尾调用，继续处理缓存预算、对象分派及分配器回收。两档软件配置分别使用 8 KiB／32 KiB 指针表，按各自真实队列顺序归还 reaper、reap list、卷、OMAP 等对象。

**输出、失败与保护。** 三个全局计数最终均为零。SIMD 双路减法的两份 64 位结果和原子 `LDCLR` 均已在现有结果中对齐。无空组分支在 `80887C4` 首读 `zc_magazine_zone` 时停止。该运行态字段的来源是公开 XNU `zone_init`。另一个显式空 magazine 分支由 XNU 队列交出满组、接收新组，继续释放空闲区间缓存、spaceman、容器、辅助数组及对象缓存，回到 `A71BDEC`。

**库存边界。** 空组是软件条件：保留原八个地址的顺序，并为旧组另留 16 字节头。该分支没有覆盖默认分支的缺读记录。真实启动的 zone 来源和并发回收未证。函数名称未确认。见[预算与停点](apfs_vnode_prepare.md?plain=1#L2471)、[空组供给与队列断言](apfs_nx_volume_recirculate_check.py#L31)、[XNU 回收逻辑](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L5844)、[zone 初始化来源](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L10465)。

### C17 · `vnode_clearmountedon` · 解除设备占用标记

**职责与前提。** 容器／缓存回收成功返回后，调用方仍从设备表取得 vnode，在 vnode 锁内清除 `SI_MOUNTEDON`，然后经 `vnode_getwithref` 重新取得 I/O 引用，以模式 3 调用 `vnode_close`。

**输出、失败与保护。** 它为 void。目标关闭入口的标记已清除，三种引用为 `1/1/1`。锁保护的是标记修改，引用配对由相邻调用承担。真实媒体仍缺打开客户端。[已执行顺序](apfs_vnode_prepare.md?plain=1#L2498)、[关闭入口前提](apfs_nx_volume_close_check.py#L124)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/kpi_vfs.c#L2264)。

## 四、最后关闭设备 · 保留驱动停点，再看调用方

```mermaid
flowchart TD
    VC["vnode_close<br/>模式 3，持有 I/O 引用"] --> VN["vn_close<br/>识别块设备，先 vnode_rele_ext"]
    VN --> REF["使用与写引用归零<br/>I/O 引用仍为 1"]
    REF --> OP["VNOP_CLOSE 间接分派<br/>已初始化序号 9 选 spec_close"]
    OP --> SC["spec_close<br/>设备锁、同步、失效缓冲区"]
    SC --> LAST{"最后一个块设备打开？"}
    LAST -. "其他打开数路径未在本样本执行" .-> LG["缺口：多打开调用情形"]
    LAST -->|"本样本 1 降到 0"| DK["dkclose A15AA54<br/>沿已登记 IOMedia 设备表分派"]
    DK --> CL["保留驱动现场 A15AC44<br/>minor 加 8 缺 BSD 客户端"]
    DK -. "独立调用方对照<br/>在返回 ABI 给定 0 或 6" .-> RET["spec_close 释放设备锁<br/>vnode_close 再 vnode_put"]
    RET --> VRET["vnode_close 返回给定错误<br/>三种引用均为 0"]
    VRET --> OUT["APFS 解除链接并归还 96 字节表项<br/>外层保留原错误 1 返回"]
```

### C18 · `vnode_close`（`81A9740`） · 关闭并归还入口 I/O 引用

**职责与前提。** 设备表仍持有打开产生的使用／写引用。调用方在清标记后补回一份 I/O 引用，关闭模式为 3。XNU 包装层先 `vn_close`，再无条件 `vnode_put`，并返回前者的错误。

**输出、失败与保护。** 两个调用方对照中分别返回 0、6，三种计数均为 `0/0/0`。设备实际关闭结果未返回，驱动片段停点见 C24。此包装层对错误也归还 I/O 引用，防止调用方把关闭失败当成还需补一次 `vnode_put` 的条件。[目标与对照](apfs_nx_volume_close_check.py#L177)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L7744)。

### C19 · `vn_close` · 特殊设备先释放使用引用，再调关闭操作

**职责与前提。** 接收 `vnode_close` 的设备 vnode、模式和上下文。目标为块设备，所以在 `VNOP_CLOSE` 前调用 `vnode_rele_ext`，使 specfs 能按最后引用判断是否关闭驱动。

**输出、失败与保护。** 本路径把关闭操作的返回值交回包装层。公开源码对普通文件采用不同引用释放时机，并包含资源叉及 HFS 条件分支。本次块设备片段未覆盖那些分支。先释放使用／写引用而保留 I/O 引用，是本条设备生存期和最后关闭判断同时成立的条件。[进入 specfs 前的计数](apfs_nx_volume_close_check.py#L132)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_vnops.c#L795)。

### C20 · `vnode_rele_ext` · 释放与打开模式匹配的使用／写引用

**职责与前提。** 由 `vn_close` 传入带 `FWRITE` 的关闭模式，前提是 `vnode_ref_ext` 已建立匹配引用。目标在 `VNOP_CLOSE` 前由 `1/1/1` 变为 `0/1/0`。

**输出、失败与保护。** 源码包装层为 void，内部对使用、写和事件引用的负值／失衡作诊断，并按 I/O／使用计数决定 inactive 状态。本样本因还持 I/O 引用，设备保持可用于关闭调用。打开配对缺写引用时的诊断已在现有记录中发现并修正。其他状态组合未证。[已确认配对](apfs_vnode_prepare.md?plain=1#L2502)、[XNU 内部实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L2662)。

### C21 · `spec_close`（`81E0744`） · 最后关闭的 specfs 状态与间接驱动调用

**职责与前提。** `VNOP_CLOSE` 的已初始化序号为 9，从实际 specfs 向量选择本函数。`VNOP_INACTIVE` 的序号 41 也由已有初始化样本提供。输入是块设备，`si_opencount=1` 来自 C08 的独立成功尾部，`SI_MOUNTEDON` 已清除。

**输出与失败。** 本路径取得并释放设备锁，完成同步和缓冲区失效。再次持锁后打开次数从 1 降为 0，再按 `bdevsw` 的 `d_close` 槽调用驱动。XNU 对多打开情形提前返回，对同步／失效错误提前返回，对打开次数为负作诊断。当前样本走到驱动入口。调用方对照分别传播 0 和 6，归还设备锁对象。

**分派保护与边界。** 操作向量与设备表分别决定两个间接调用。主设备号 1 的固件初始关闭槽是通用占位入口，软件已登记设备沿用同一张 IOMedia 表中的 strategy、ioctl 与关闭项。关闭目标为 `A15AA54`。原生设备表登记来源和争用分支未证。[向量、同步和路由核对](apfs_nx_volume_close_check.py#L124)、[XNU 块设备分支](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/miscfs/specfs/spec_vnops.c#L2838)。

### C22 · `devsw_lock` · 按设备号和设备类型串行化关闭

**职责与前提。** specfs 提供设备号和 `S_IFBLK`（`0x6000`）。软件前提为无争用锁、编译期空 TAILQ，以及两次 40 字节申请各自可用的 48 字节槽。目标观察到锁项写入设备号、类型并加入链表。

**输出、失败与保护。** 它为 void。XNU 核对主设备号和类型，按设备／类型寻找既有锁。有拥有者时走带继承者等待路径。本次只执行空表取得路径，争用与等待唤醒未证。[库存与锁队列来源](apfs_nx_volume_close_check.py#L68)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/bsd_stubs.c#L349)。

### C23 · `devsw_unlock` · 释放设备锁或向等待者交接

**职责与前提。** 前提由同线程的 `devsw_lock` 提供。目标在第一次检查后释放锁，又为实际关闭取得第二项。调用方返回对照归还余下项，队列恢复为空。

**输出、失败与保护。** 它为 void。XNU 核对当前线程确为拥有者，无等待者时摘链并释放，有等待者时交接继承者。错误拥有关系触发诊断。本样本验证无等待者的摘链、槽归还以及两次分配／释放配对。[队列与归还断言](apfs_nx_volume_close_check.py#L149)、[关闭返回后的队列](apfs_nx_volume_close_check.py#L185)、[XNU 实现](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/bsd_stubs.c#L386)。

### C24 · `dkclose`（`A15AA54`） · 当前实际设备关闭的终点

**职责与前提。** 通过 IOMedia BSD 设备表进入，目标实参为设备号 `0x01000000`、模式 3、设备类型 `0x6000`，LR=`81E096C`。首读 `A15AA7C` 缺第一把运行时锁。独立执行 `A15FF80–A15FF94` 的两次 `IOLockAlloc` 后，将锁的内存发布接入驱动分支。设备 minor 0 记录继承自几何查询，已有媒体指针和扇区长 512。

**输出、失败与保护。** 两锁取得后，真实驱动分支保存在 `A15AC44`，下一步需要 minor 偏移 8 的 BSD 客户端，该字段为零。没有已观察到的驱动返回值。客户端、打开状态以及发布它们的真实前驱仍缺。媒体指针本身只足以支撑此前几何查询。

**独立关闭计算。** C27 产生的记录经 C28 成功分支送入[最后关闭模型](apfs_nx_dkclose_balance_reference.c#L53)。关闭时块设备打开次数从 1 减到 0，访问级别 7 清零，首选块大小回到 512。C30 给出后续动作，只有下游关闭完成的独立分支把 0 传回上层。

**独立调用方边界。** 在驱动入口副本的返回 ABI 给定 `d_close=0`／6，接回 `81E096C` 继续。原 `target.json.gz`／`C.json.gz` 仍保存驱动停点。两份 `ok-return-*`／`error-return-*` 只证明调用方在这些输入下的行为。[锁初始化及真实停点](apfs_nx_volume_close_check.py#L92)、[驱动实参与现场保存](apfs_nx_volume_close_check.py#L162)、[对照副本建立](apfs_nx_volume_close_check.py#L177)。

### C25 · `container_unload` · 关闭后的设备登记清理

**职责与名称依据。** 这一段从容器清理返回点 `A71BDEC` 接手，关闭块设备、撤下设备表首项并归还槽位。名称来自关闭后的原始诊断文字。此处覆盖的是一个函数的后半段，未恢复的内部路径保持未知。

**输入与交接。** [打开模型](apfs_nx_vnode_open_reference_check.py#L206)生成 256 字节 vnode 和 32 字节 specinfo。先前的路径解析结果和 `vn_open` 成功由实验提供。独立 `d_open` 成功尾段产生的打开次数占其中 4 字节。中间的卷与容器清理仍使用保存的独立现场。[连接程序](apfs_nx_mount_error_reference_check.py#L151)核对对象身份与共享字节，把打开模型生成的两个对象传给清理调用方。

```mermaid
flowchart TD
    A["打开后暂时归还 I/O 引用<br/>使用 1，I/O 0，写 1"] --> B["保留同一 vnode 和 specinfo"]
    C["独立的容器清理现场<br/>设备表、线程和外层栈"] -.-> D["清除挂载占用标志<br/>再次取得 I/O 引用"]
    B --> D
    D --> E["v_references 从 1 变为 2<br/>使用、I/O、写引用均为 1"]
    E --> F["vn_close 归还使用和写引用<br/>spec_close 调用驱动"]
    F --> G["保留驱动等待现场<br/>设备锁仍持有，I/O 引用仍为 1"]
    F -.-> H["调用方独立对照<br/>给定关闭结果 0 或 6"]
    H --> I["解除设备锁并归还 I/O 引用<br/>vnode_close 返回 0 或 6"]
    I --> J["计数减一，摘下表头<br/>归还 96 字节并释放表锁"]
    J --> K["恢复调用方栈，返回先前错误 1"]
```

**顺序与返回值。** [关闭前的重新取引用](apfs_nx_mount_error_reference.c#L76)使用登记时的同一个 `vnode_getwithref` 实现。[XNU 关闭模型](apfs_nx_spec_close_reference.c#L218)在没有驱动返回值时停在驱动调用边界。更深的 IOMedia 停点来自原指令记录。只有两组独立的调用方对照进入下一步。两组都先在计数锁内减一，再在设备表锁内解除首项。XNU 清零整个槽，更新释放统计和 CPU 缓存，再由 APFS 减记 96 字节并释放表锁。外层将原先保存在 `x27` 的错误交回，随后恢复上层寄存器。[移除和释放](apfs_nx_mount_error_reference.c#L100)与[栈恢复和错误返回](apfs_nx_mount_error_reference.c#L176)分别实现。

**保留的差异。** 设备表头已空，设备计数仍为 1。释放时 APFS 统计字从 432 变为 336，已保存的分配区间中未见对应加 96。模型按原来次序更新三个值。现有记录没有给出计数覆盖的全部对象或完整分配史，无法判定这是原实现缺陷还是统计范围差异。

## 五、一个块设备从登记到最后关闭

**原记录和独立实验用不同存储。** 原记录的客户端、名称存储和两个设备节点均为空，仍可读到媒体及首选块长。下图用独立标识补齐四个输入，跟踪同一条 80 字节记录。实线表示已经接入的状态交接，虚线标出需要另给输入的地方。图中的计数顺序为 XNU、BSD。

```mermaid
flowchart TD
    A["挂载源与块设备 vnode<br/>设备 1/0，块长 512"] --> B["原几何记录<br/>客户端为空，关闭停在 A15AC44"]
    A -.-> C["独立登记首个设备<br/>传入四个标识，计数 0 / 0"]
    C --> D["dkopen 请求 7<br/>先记 BSD 打开，计数 0 / 1"]
    D --> E["IOMedia 聚合为 7<br/>交给 provider 的级别为 3"]
    E -.-> F{"给定 provider 打开结果"}
    F -->|拒绝| G["撤销 BSD 计数，返回 16<br/>记录恢复，计数 0 / 0"]
    G --> H["spec_open 准备解锁<br/>仍持有一份 I/O 引用"]
    F -->|同意| I["客户端登记级别 7<br/>媒体存 3，spec_open 计数 1 / 1"]
    I -.-> J["沿用卷清理现场<br/>资格错误 1，最后关闭"]
    J --> K["spec_close 与 dkclose<br/>计数 0 / 0，恢复块长"]
    K -.-> L["给定下游关闭完成<br/>移除客户端，媒体存 0，待重新登记"]
    L --> M["设备槽与初始 80 字节一致<br/>外层 VFS 返回 1"]
```

### C26 · `IOMediaBSDClient::createNodes` · 决定设备名和登记参数

**职责与前提。** 公开实现以整盘媒体及其上级服务确定单元号，再沿注册树取分片路径。调用者持有表锁。当前样本只给出挂载源和设备路径。对这一组路径使用单元 0、分片 `s1`，客户端是独立标识。真实服务树、客户端分配和 `start` 仍待接。

**输出与交接。** 两版片段都把媒体、单元号、当前客户端和分片传给 C27。回到调用方可读出属性参数 `BSD Name=disk0s1`、`BSD Unit=0`、`BSD Major=1`、`BSD Minor=0`。止于属性方法的参数准备。[公开调用顺序](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L506-L600) · [原指令对照](apfs_nx_minor_reference_check.py#L69)

### C27 · `MinorTable::insert` · 把客户端和媒体写入同一个槽

**职责与前提。** 首次登记，空表，块节点与字符节点分配均成功。新桶为 64 × 80 字节，设备名为 `disk0s1` 与 `rdisk0s1`。原先仅有一个槽的几何样本留在原处。新桶第 0 槽设置 assigned，写入客户端、媒体、名称、块长和两个节点，打开次数及访问级别从零开始。

**核对方法。** 将向量写拆成八字节效果后，手写 C 与两版指令逐一比较 23 次写入和全部 80 字节。原槽排除四个标识位置后，剩下的 48 字节相同。引用保留、设备节点创建与对外发布仍需独立记录。[公开结构与插入](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L3513-L3640) · [C 实现](apfs_nx_minor_reference.c#L43) · [新旧记录](apfs_nx_minor_reference_check.py#L206)

### C28 · `dkopen` · 临时增加打开次数，按媒体结果保留或回退

**职责与前提。** 样本为首次打开可写块设备，槽已分配，无已有块设备或字符设备访问。模式 `0x13` 包含读、写与共享锁。访问值为读写 3 加共享锁位 4，合为 7。驱动先将块设备计数记为 1、级别记为 7，释放表锁后向媒体提交客户端、选项 0 和级别 7。

**输出与保护。** 若下层拒绝，重新取得表锁后撤销临时计数、恢复旧级别，返回 `EBUSY`（16）。同意则保留 1 和 7，返回 0。两条分支共享完全相同的调用前记录。客户端为空时，旧样本不能发起这次调用。[公开实现](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L939-L1089) · [申请](apfs_nx_dkopen_reference.c#L46) · [结果与回退](apfs_nx_dkopen_outcome_reference.c#L47)

### C29 · `IOMedia::handleOpen` · 区分客户端请求和下层访问级别

**职责与前提。** 活动、可写、原访问级别为 0、尚无已开客户端。请求 7 和空集合在 8 × 8 访问表中选择行 3、列 7。表项 3 解码成聚合值 7。与读写掩码 3 相与后，向下层申请 3。

**输出与保护。** 在已知有下层存储服务的分支，上级先等其打开结果。拒绝时客户端表仍为空。成功后设置 Open 属性，以 32 位数保存客户端请求 7，并在媒体 `+0xB0` 写入 3。旧写入实验在掩码前直接给定 3，能得到相同的字段值。两次输入来源分别保留。[公开处理顺序](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMedia.cpp#L231-L448) · [访问合并](apfs_nx_media_open_reference.c#L32) · [打开后状态](apfs_nx_media_balance_reference.c#L55)

### C30 · `IOMedia::handleClose` · 撤下最后一个客户端

**职责与前提。** C24 的独立关闭分支消耗 C28 的已开记录。块设备计数从 1 降到 0，级别从 7 降到 0，字符设备没有打开者。交给媒体的是同一客户端，仍需获取下层服务。

**输出与保护。** 给定下层服务存在且关闭完成，先关闭下层并置 Open 为假，再移除客户端、清零媒体访问级别。最后一个写客户端离开使待重新登记标志置 1。即使 80 字节设备槽恢复原样，媒体仍保留这项变化。随后外层沿用资格错误 1。[公开关闭逻辑](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMedia.cpp#L568-L640) · [最后一次块设备关闭](apfs_nx_dkclose_balance_reference.c#L53) · [媒体动作次序](apfs_nx_media_balance_reference.c#L82)

### C31 · `IOService::getProvider` · 检查当前对象的连接代数

**职责与前提。** 比较该对象注册表扩展区中的 `fRegistryEntryGenerationCount` 和缓存中的 provider 代数。有效缓存可直接返回。来自另一个实验的独立新 IOService 已有零化分配、扩展区和锁初始化记录，两个代数均为零，两版均读回空 provider。

**现场边界。** 原媒体在 `86021E0` 需要读取扩展区 `+0x10` 的四字节代数，四组均缺这一字段。其上级服务仍未知。[XNU 的读取逻辑](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOService.cpp#L1338-L1360) · [初始化与查询](apfs_nx_provider_identity_reference.c#L39) · [两类对象对照](apfs_nx_provider_identity_reference_check.py)

### C32 · `IOService::copyMatchingService` · 按设备身份匹配媒体服务

**职责与前提。** 从选中的块设备 vnode 取 `dev_t=0x01000000`，用高 8 位和低 24 位得到 1/0。独立读取匹配字典的类名、BSD 主次设备号、匹配状态和选项。这里查找的是登记服务，C31 查询的是现有对象的上级连接。

**输出与保护。** VFS、匹配字典和登记参数均为 1/0。保存的类目录容量为 48，条目数为 0，因此返回空服务，C13 随后返回 1。设备号一致没有补出注册实例。[字典与类目录](apfs_nx_service_identity_reference.c#L199) · [匹配与资格结果](apfs_nx_service_identity_reference_check.py#L116) · [整链复现方法](apfs_vnode_prepare.md#bsd-设备登记与打开关闭的状态交接)

## 六、媒体拒绝首次打开后，错误如何回到 APFS

这一支始于媒体提供者拒绝打开。另一条主线中的媒体资格错误 1 发生在卷已经打开之后。两个分支的登记记录和资源归还顺序各自独立。

```mermaid
flowchart TD
    A["查找提供块设备 vnode<br/>已取得一份 I/O 引用"] --> B["VNOP_OPEN 选择第 7 项<br/>spec_open 取得设备锁"]
    B -.-> C["给定 provider 拒绝<br/>dkopen 撤销计数，返回 16"]
    C --> D["spec_open 解锁并交回 16<br/>si_opencount 保持 0"]
    D --> E["vn_open_auth 清除 ni_vp<br/>不发起第二次打开"]
    E --> F["最后一次 vnode_put<br/>I/O 与 hold 归零，队列未改写"]
    F --> G["原记录停在读取回收策略<br/>尚未解锁"]
    G -.-> H["取同组旧声明的 4 字节策略值 0<br/>vnode_put 解锁，返回 0"]
    H --> I["vn_open_auth 保留原错误 16<br/>vnode_open 归还 464 字节"]
    I --> J["清空输出，再归还 416 字节<br/>APFS 收到 16"]
    J --> K["撤销临时登记并归还 96 字节<br/>诊断调用前保留 16"]
    K -.-> L["给定诊断完成<br/>扣除请求量 324，归还槽 384"]
    L --> M["挂载组件向测试调用方返回 16"]
```

### C33 · `VNOP_OPEN` · 选择块设备打开方法

**输入与交接。** 把操作描述符、vnode、模式及文件系统上下文装入 32 字节参数块。已保存的 XNU 操作序号与两版内核的 specfs 操作表给出序号 7，对应 `spec_open`（`81E0B38`）。两版指令生成的参数逐字节吻合。块设备分派仍以 IOMedia 设备表已登记为条件。

**串行化前提。** 从独立库存声明空设备锁队列及 48 字节锁槽。由同一线程持锁，驱动拒绝后先释放设备锁再返回原错误。两次队列、槽及 CPU 缓存状态都与同设备无争用片段一致。[XNU 包装层](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/kpi_vfs.c#L3619-L3636) · [参数及设备锁](apfs_nx_spec_close_reference.c#L318) · [原指令参数](apfs_nx_open_failure_check.py#L50)

### C34 · `vn_open_auth` · 清除路径结果并保存打开错误

**职责与前提。** 普通块设备，路径查找已经交付 vnode，未新建文件，模式 `0x13`。该模式已有读写位，首次 `VNOP_OPEN` 失败后不走仅执行模式的补读重试。设备未打开，没有配对的 `VNOP_CLOSE`，也未取得成功路径中的使用和写引用。

**输出。** 先将 `nameidata.ni_vp` 清零，再把仍持有 I/O 引用的 vnode 传给 C35。归还函数返回 0 后，`vn_open_auth` 保留原错误 16，既不重做查找，也不把 0 交给包装层。C02 据此先释放属性槽、清空输出指针、再释放路径槽。[XNU 普通失败分支](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_vnops.c#L661-L758) · [两阶段实现](apfs_nx_open_unwind_reference.c) · [跨层交接](apfs_nx_open_failure_check.py#L140)

### C35 · `vnode_put` · 失败打开后的最后一次 I/O 引用

**状态。** 进入时使用、I/O、写引用为 0、1、0，未设置需要 inactive 的标志。此路将自旋锁转换为普通锁，I/O 与临时 hold 均归零。记录中的 `v_freelist.tqe_prev` 为 0，按目标的链表判定直接返回，未向队列写入。

**停点。** 在 `819E1E8` 缺四字节 `vn_dealloc_level`，对象锁仍由当前线程持有。取同档同一侧已有的策略值 0 后完成解锁，返回 0。两版分别对上停点前的 10 次写入和带策略值时的 11 次写入。[XNU 最后一次归还](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6368-L6448) · [C 实现](apfs_nx_open_put_reference.c#L43) · [两种输入](apfs_nx_open_put_reference_check.py)

### C36 · `A71C608` · 撤销尚未完成的 APFS 设备登记

**输入与输出。** `vnode_open` 交回 16，输出指针为空。APFS 把错误写进外层结果槽，登记计数由 2 降到 1，清除临时登记标志，摘下唯一的 96 字节项并归还。此时表头为空、计数为 1，模型保留这个组合。两层返回后容器为空，诊断调用前的错误保存在 `W27` 与外层栈内。[回收实现](apfs_nx_vnode_open_error_result_reference.c#L98) · [内存与返回帧对照](apfs_nx_vnode_open_error_result_reference_check.py)

### C37 · `A780054` · 诊断前的停点与挂载参数回收

**输入与输出。** 缺少诊断完成信号时，原帧和内存原样保留。显式给定完成后，APFS 按请求量扣 324 字节，分配器清零并归还实际的 384 字节槽。恢复栈和保存寄存器，以 16 回到 `A708EEC`。该地址为实验设置的组件返回点，原生 VFS 上层调用帧仍缺。[分配与返回实现](apfs_nx_open_error_caller_reference.c#L95) · [完整错误链](apfs_nx_open_failure_check.py#L176)

## 已知返回、对象边界与后续缺口

| 函数／调用层 | 已观察结果 | 所需前提或独立性 |
|---|---|---|
| `nx_mount` | 返回 0，输出容器。活动 XID 423、事务 424 | 保存的独立组件栈。磁盘块和运行态库存为已有声明输入 |
| `A7831C0` | 槽 0 的检查返回 0 | 接收独立 `nx_mount` 输出后的真实回调 |
| `apfs_mount` | 首次 0 并输出卷。立即重入 16 并清本次输出 | 重入运行在成功态副本，首次主线单独继续 |
| `apfs_iokit_mount_eligibility` | 返回 1 | 当前软件注册表无对应媒体服务 |
| 首次打开被拒绝的独立分支 | `dkopen` 产生 16，挂载组件保留 16 | 已给定下层拒绝、旧回收策略值与诊断完成，未进入媒体资格检查 |
| 卷同步／冻结层 | 转换后的错误 13，清理继续 | 与媒体资格返回 1 分属不同调用层 |
| `nx_unmount` 与 `A7F1064` | 空 magazine 分支回到 `A71BDEC` | 无空组分支仍停在缺运行态 zone 的位置 |
| `dkclose` | 停在 `A15AC44` | 缺 BSD 客户端及打开状态前驱 |
| `vnode_close` 调用方对照 | 外给 0／6，分别返回 0／6 | 两份独立副本，驱动停点保留 |
| `apfs_vfsop_mount` 外层 | 两份对照均返回 1，恢复原栈和保存寄存器 | 原先资格错误保留，设备表项解除链接并归还 |

[原始计数与记账记录](apfs_vnode_prepare.md?plain=1#L2546-L2549)保留了表头、计数和实际归还的槽位。

优先补齐真实下层打开返回、BSD 客户端发布和路径查找来源。其次需确认真实 IOMedia、原生设备表来源和资格成功路径，并找回启动分配器库存与默认回收分支所需的 `zc_magazine_zone`。成功写入、事务持久化与最终安装挂载点也仍待取证。

本文共有 37 个条目，其中 4 个保留目标地址。C26 至 C37 对照公开 IOStorageFamily、XNU 及两版内核，分别标明可运行范围。`vn_open` 与 `vn_open_auth_finish` 仍有源码和软件交接边界。已有跨构建比较包含独立片段、软件条件和调用方对照，其汇总口径见[原记录](apfs_vnode_prepare.md?plain=1#L2551-L2555)。本轮对照使用留存的原指令和逐指令 C 记录。独立手写 C 的新结果见[实验说明](apfs_vnode_prepare.md#从打开到关闭的内核对象交接)。
