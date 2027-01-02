# VM / UPL 功能、函数契约与完成边界

本文说明可分页缓冲如何成为 I/O 内存描述符，如何取得、完成和释放 UPL，以及媒体拒绝请求后如何把错误交还缓冲层。主线止于完成回调、`buf_biodone` 和其直接的缓冲归还。挂载、事务冻结及 `dkclose` 的职责由其他文档说明。独立 C 实现已把未打开媒体的错误回调接到缓冲完成逻辑，保留日志服务返回前后的边界。

## 证据层次和阅读约定

| 层次 | 可以据此说明什么 | 本文的定位入口 |
|---|---|---|
| 公开源码 | 函数职责、参数含义、锁和引用的设计契约 | 本地 XNU `10063.141.1`，见各函数链接。与目标字段的绑定以原指令为准 |
| 目标原指令 | 已执行分支的调用地址、参数、字段写入、失败和停止位置 | [README](README.md)、[写回主线](apfs_vnode_prepare.md#同一笔写回从内存描述符到媒体入口)、各 `*_check.py` 中的目标区间及状态断言 |
| 独立 C 模型 | 在明确输入域内，独立计算持久状态并与目标结果比较 | [驻留获取模型](acquisition_readable.c#L1)、[范围模型](apfs_nx_map_range_reference.c)、[wire 模型](apfs_nx_wire_reference.c)、[映射模型](apfs_nx_upl_map_reference.c)、[IOPL 模型](apfs_nx_iopl_reference.c)、[complete 模型](apfs_nx_complete_reference.c)、[biodone 模型](apfs_nx_biodone_reference.c) |
| 外给状态 / 分段入口 | 为目标代码提供 map、驻留页、分配库存、线程、CPU 和打开访问值等前提 | 脚本的 `*_profile`、`*_input`、`inventory`、`backing`，以及 README 的 fixture/handoff 声明 |
| 真实设备 | 设备当时的状态或实际完成的硬件请求 | [既有文档的设备采集范围](apfs_vnode_prepare.md#4-kib-描述符和平台-mapper)。其中采集时 mapper 查询与启动期状态有时间差。下述两窗写回采用软件输入 |

Python 脚本是装载、分段执行和比较证据的工具，图中的节点均为有源码或目标地址依据的目标函数。未命名的 APFS / IOStorageFamily 函数以“职责 + 地址”标识。地址通常省略 `FFFFFE0000000000`，`K+` 表示补上该高位。

目标为 `10063.142.1~1`，公开解释基线为 `10063.141.1`。21G93 / 21G101 的留存重放在已覆盖地址及相同输入上得到一致结果，版本范围见[已有比较说明](apfs_vnode_prepare.md#对照范围与重放)。独立入口之间是否连续，分别按下面的具体链路说明。

## 功能细图一 · 描述符准备及 UPL 获取

实线展示本写回组件已执行的主分支。虚线表示源码契约分支或已保留的服务边界。边上的条件和结果属于调用或返回，图中的重复入口表示返回到调用者。

```mermaid
flowchart TD
    factory["IOMemoryDescriptor::withAddressRange<br/>866708C"]
    init["IOGeneralMemoryDescriptor::initWithOptions"]
    ranges["vm_map_range_physical_size<br/>80E2A64"]
    entries["IOGeneralMemoryDescriptor::initMemoryEntries<br/>866399C"]
    prep["IOGeneralMemoryDescriptor::prepare<br/>8661F90"]
    wire["IOGeneralMemoryDescriptor::wireVirtual<br/>8662170"]
    static["io_get_kernel_static_upl<br/>wireVirtual 内联路径"]
    phys["mmu_kvtop<br/>静态地址翻译"]
    map["vm_map_create_upl<br/>80FB0A4"]
    lookup["vm_map_lookup_entry<br/>80E5878"]
    iopl["vm_object_iopl_request<br/>80FBB78"]
    create["upl_create<br/>80FABB4"]
    abort["upl_abort / upl_abort_range"]
    drop["upl_deallocate<br/>80F96A8"]
    disk["dkreadwrite<br/>返回 A15CFDC 后继续"]
    media["IOMedia::write<br/>A158FA8"]
    factory --> init --> ranges
    ranges -->|4096 字节由一页 16384 字节覆盖| entries
    entries -->|头 48，容量 136| prep
    prep -->|方向 0 继承 Out 等于 2| wire
    wire -->|静态范围内的原缓冲| static --> phys
    phys -.->|DAIF 输入缺失，保留停点| phys
    wire -->|动态缓冲，外部页槽，flags 0x1401| map
    map --> lookup
    lookup -->|空树，返回 KERN_FAILURE 5| map
    map -->|失败清理后 CannotWire，wireCount 仍为 0| prep
    lookup -->|独立单页驻留输入命中| iopl
    iopl -->|覆盖一页，创建外部列表| create
    create -->|目标分配并初始化头及 bitmap| iopl
    iopl -->|填页号，置 busy 和 bitmap，活动引用增加| map
    map -->|成功返回，追加 40 字节 ioPLBlock| wire
    wire -->|成功| prep
    prep -->|wireCount 0 到 1| disk --> media
    wire -.->|源码：追加记录失败或部分获取失败| abort
    abort -.->|释放页使用状态后| drop
    drop -.->|清除部分记录并返回错误| prep
```

图中静态缓冲与动态缓冲是两个地址分类样本，空映射与驻留映射也是两种明确输入。动态样本从 `allocbuf` 原代码分配、复制数据、登记回调后重新执行工厂和 prepare。单节点映射及驻留页在后续独立样本中提供。定位见 [wire 输入和分类](apfs_nx_wire_layout_check.py#L42)、[驻留映射输入](apfs_nx_upl_resident_check.py#L29)、[IOPL 分配及发布](apfs_nx_iopl_check.py#L88)。

## 描述符及获取函数契约

### `IOMemoryDescriptor::withAddressRange` / `IOGeneralMemoryDescriptor::initWithOptions`

- **职责**　工厂创建 `IOGeneralMemoryDescriptor`，把地址、长度、方向、任务和 mapper 选择转换为描述符状态。初始化阶段计算页覆盖并准备管理存储。
- **前提来源**　`dkreadwrite` 的原调用者提供缓冲、4096、Out=2 和 `kernel_task`。类元数据来自已执行构造器的归档，176 字节对象体来自本次 192 字节桶分配。无系统 mapper 是已发布的软件配置。`task+0x28` 来自 `task_init` 的独立赋值块，上游临时 map 释放是该块的外给前提。
- **状态 / 结果**　一个地址范围，描述符 flags `0x112`。MixedData 的初始已用长度 48，容量 136。原地址 `K+1DBE0000` 与动态地址 `K+50000000` 都描述同一份 4096 字节 OMAP 内容。
- **完整性 / 生命周期不变量**　地址和长度属于同一任务 map。对象大小、分配桶及后续释放归属一致。工厂返回成功和页准备成功是两个调用阶段。源码有初始化失败释放对象并返回空的分支，当前成功样本没有据此扩展失败覆盖。
- **证据**　[工厂源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L1745)、[初始化源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L1978)、[已保存的对象和 mapper 结论](apfs_vnode_prepare.md#4-kib-描述符和平台-mapper)、[task map 与工厂交接](apfs_vnode_prepare.md#从临时映射到描述符)、[动态输入继承](apfs_nx_wire_layout_check.py#L57)。

### `vm_map_range_physical_size` / `IOGeneralMemoryDescriptor::initMemoryEntries`

- **职责**　前者按 map 页尺寸计算覆盖范围，后者建立 MixedData 的管理头并记录 mapper、页数、DMA 属性及未准备状态。
- **前提来源**　4096 字节范围、页移位 14 来自已接回的 map 和描述符参数。MixedData 的类元数据及有限分配库存是明确输入。
- **状态 / 结果**　有效请求为 4096，覆盖为 16384，页槽数 1。容量为 48 字节头 + 8 字节页信息 + 两个 40 字节 ioPLBlock，共 136。页槽和 ioPLBlock 的“可容纳数量”与实际已用数量分别记录。
- **不变量**　页覆盖按 map 页尺寸计算。追加页信息或 ioPLBlock 前具备足够容量。IOPL 部分获取失败时收回已发布条目并恢复基础长度。源码中的容量过大和分配失败返回 false / 错误属于设计分支。
- **证据**　[范围源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_map.c#L18929)、[管理头源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L4442)、[本例范围和初始化结果](apfs_vnode_prepare.md#从临时映射到描述符)、[范围模型](apfs_nx_map_range_reference.c)。

### `IOGeneralMemoryDescriptor::prepare` — `8661F90`

- **职责**　串行化准备操作，对虚拟内存调用 `wireVirtual`，成功后增加 `_wireCount`。物理类型的源码分支直接成功，remote 和节流分支有相应错误。
- **前提来源**　原设备调用传 `forDirection=0`，由描述符继承 Out。对象初始 `_wireCount=0`，管理头、task map 和 mapper 已就绪。可选 `_prepareLock` 按源码存在时加解锁。
- **状态 / 结果**　成功 `_wireCount: 0→1`。空映射失败为 `kIOReturnCannotWire=0xE00002DE`，`_wireCount=0`，回到 `A15CFDC`。
- **不变量**　只为成功准备增加计数。每次成功 prepare 需要配对 complete。重复准备的方向受原有只读准备状态约束，见下一函数。
- **证据**　[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L4665)、[实际入口参数](apfs_nx_descriptor_prepare_check.py#L73)、[成功返回断言](apfs_nx_iopl_return_check.py#L62)、[失败结论](apfs_vnode_prepare.md#同一组-upl-参数在两种映射下的结果)。

### `IOGeneralMemoryDescriptor::wireVirtual` — `8662170`

- **职责**　将方向变成 DMA 访问和 UPL 控制位，按范围获取页信息及 UPL，把每段的 UPL、偏移和页信息索引记入 ioPLBlock。
- **前提来源**　本例 Out 使 DMA 读取内存，使用 `COPYOUT_FROM | SET_LITE | SET_IO_WIRE=0x1401`。map 来自 task，静态范围来自留存 arm_vm 布局。动态样本的 VA 来自软件空闲槽。
- **状态 / 结果**　先追加页槽，长度 `48→56`。动态成功后追加一个 40 字节 ioPLBlock，长度 `56→96`，flags `0x112→0x8112`。空 map 失败清理到 48，容量保持 136。源码将 `KERN_FAILURE` 转成 CannotWire、`KERN_MEMORY_ERROR` 转成 NoResources。
- **不变量**　页信息索引、UPL 段长度和描述符范围一致。已准备只读的描述符不能再要求写入内存的访问。记录追加失败时对尚未保存的 UPL 和已保存的 UPL 分别 abort、deallocate，避免遗留使用权和引用。
- **证据**　[源码及 abortExit](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L4083)、[范围分类输入](apfs_nx_wire_layout_check.py#L29)、[成功字段](apfs_nx_iopl_return_check.py#L62)、[失败执行脚本](apfs_nx_upl_miss_check.py)。

### `io_get_kernel_static_upl` / `mmu_kvtop` 静态分支

- **职责**　静态内核地址采用静态物理页查询路径取得页信息，而动态映射路径调用 `vm_map_create_upl`。
- **前提来源**　软件布局中的静态半开区间 `[K+0700C000, K+42000000)`，原缓冲 `K+1DBE0000` 落在其中。目标从 `814519C` 转入 `mmu_kvtop`。
- **状态 / 结果**　范围扩大到 16384。原执行在 `7FC60F8` 首次读取缺失 DAIF 时停止，物理翻译结果仍待取。
- **不变量**　由实际地址分类决定选择哪个接口。此停点保留尚未产出的翻译结果。动态样本使用另一地址行，不能把两种分支的页身份混用。
- **证据**　[静态 helper 源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L4038)、[原执行结论](apfs_vnode_prepare.md#地址分类决定是否进入-upl-调用)、[静态调用帧](apfs_nx_wire_layout_check.py#L47)。

### `vm_map_create_upl` — `80FB0A4`

- **职责**　校验控制位和输出参数，在 map 读锁内查找覆盖地址的 entry，限缩长度，解析对象和对象偏移，建立所需共享 / 引用状态，再调用对象层 IOPL 接口。最终归还临时对象引用。
- **前提来源**　本例实参为 kernel_map、动态 VA、`*size=4096`、输出 UPL 槽、一个外部页信息槽、`*count=1`、`*flags=0x1401`、tag=3。空树沿用归档发布状态。命中样本另给单 entry、无 pager 对象和一页驻留元数据，映射插入及物理映射是外给前提。
- **状态 / 结果**　空树返回 5。锁读者 `0→1→0`，线程锁计数 `1→2→1`。命中样本把对象置 true_share，引用 `7→8`，在对象 / map 锁均已释放后进入 `80FBB78`。返回后临时引用 `8→7`。`*flags` 的对象类型输出为 0，传给 IOPL 的寄存器控制位仍为 `0x1401`。
- **不变量**　持锁查找并使用 entry 的对象身份。请求范围服从实际 entry 边界。内存写入方向需满足 map 保护条件。成功和失败都交还取得的锁 / 临时引用。未知标志、空 UPL 输出和保护不足的错误见源码，属于本例之外的源码分支。
- **证据**　[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L6642)、[空树样本](apfs_nx_upl_miss_check.py)、[命中与锁 / 引用结果](apfs_nx_upl_resident_check.py#L58)、[连续 swap 获取范围](README.md#continuous-real-map-acquisition-and-resident-upl-2026-12-09)。

### `vm_object_iopl_request` — `80FBB78`

- **职责**　按物理页覆盖范围处理对象页，创建 UPL，输出页号及页属性，并取得完成前所需的 busy、bitmap、对象 activity 状态。临时 delayed-work context 用于聚合页工作。
- **前提来源**　本例传对象、offset=0、size=4096、外部页列表和控制位 `0x1401`。页移位 14，软件首 PA `0x3040000000` 给出页号 `0xC10000`。对象 / 页形状、页数组、typed 库存、初始锁组和关闭的跟踪筛选器由明确软件输入提供。
- **状态 / 结果**　覆盖 16384，保留 `u_size=4096`。UPL flags `0x300→0x10300`。bitmap `0→1`，页 busy `0→1`，对象 activity `0→1`，外部页号和 highest_page 均为 `0xC10000`。528 字节工作区被清零归还。
- **不变量**　UPL 页信息、bitmap 和驻留页身份相互对应。对象 / 页锁保护状态变更。借用的工作区不能残留 owner 和旧工作。成功获取的页状态在完成路径收回。非驻留、fault、设备和争用分支的覆盖范围按原 README 分别保留。
- **证据**　[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L9150)、[库存和软件页号来源](apfs_nx_iopl_check.py#L36)、[实际填页、工作区回收](apfs_nx_iopl_return_check.py#L35)、[独立有限域模型](acquisition_readable.c#L1)。

### `upl_create` — `80FABB4`

- **职责**　分配 UPL 头。按 INTERNAL / LITE 类型决定内嵌页列表和 bitmap，初始化标志、引用数和锁。
- **前提来源**　IOKit 样本由对象层实际传 `(type=2, flags=0x200, size=0x4000)`。分配类型声明来自 KC，零化空闲元素和 magazine 库存是软件前提。
- **状态 / 结果**　生成外部列表 UPL，初始 flags `0x300`、refcount=1、清空 bitmap，随后由对象层写入对象、offset 和 size。该例最终归还的头桶为 192 字节、bitmap 桶为 16 字节。swap 的 INTERNAL 样本另外带一个 `+0x90` 的页信息项，不能套用该布局到外部列表。
- **不变量**　头与 bitmap 使用匹配的尺寸和分配归属。引用和锁在发布前初始化。外部列表的存储由描述符管理数据持有。
- **证据**　[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L5474)、[调用与创建结果](apfs_nx_iopl_check.py#L88)、[头和位图的实际归还](apfs_nx_iopl_complete_check.py#L72)、[swap 内部页表样本](README.md#continuous-real-map-acquisition-and-resident-upl-2026-12-09)。

## 功能细图二 · 媒体拒绝、complete 与 buf 错误回传

下图的 NotOpen 分支已在同一笔软件写回状态上执行。访问值 3 的 provider 分支是另一条件样本。它停在注册表代数字段读取。

```mermaid
flowchart TD
    media["IOMedia::write<br/>A158FA8"]
    provider["IOService::getProvider<br/>86021C8"]
    callback["IOStorageFamily 完成回调<br/>A160138"]
    complete["IOGeneralMemoryDescriptor::complete<br/>8661AE4"]
    commit["upl_commit_range<br/>80FE5B0，upl_commit 语义内联"]
    abort["upl_abort_range<br/>80FFD54，源码错误完成分支"]
    drop["upl_deallocate<br/>80F96A8"]
    destroy["upl_destroy<br/>80F9834"]
    free["IOGeneralMemoryDescriptor::free<br/>及原析构链"]
    done["buf_biodone<br/>81837A4"]
    apfs["APFS 完成回调<br/>A6F8FA8"]
    remove["APFS 在途区间移除<br/>A6F8EC4"]
    brelse["buf_brelse<br/>818418C"]
    disk["dkreadwrite<br/>返回点 A15D19C"]
    media -->|访问零，NotOpen，传输 0| callback
    media -->|外给聚合访问 3| provider
    provider -.->|86021E0 缺对象代数，保留停点| provider
    callback -->|描述符仍有一份 prepare；调用 complete 0| complete
    complete -->|最后一份准备，未设 CompletionError| commit
    complete -.->|源码：CompletionError 已累计| abort
    abort -.->|IO_WIRE 且无 DUMP，FREE_ABSENT| commit
    commit -->|busy、activity、bitmap 归零| complete
    complete -->|释放 UPL 引用| drop
    drop -->|refcount 1 到 0，本例无 swap 回调| destroy
    destroy -->|锁、bitmap、头释放完成| complete
    complete -->|已用 96 到 48，wireCount 0| callback
    callback --> free
    free -->|原状态仍为 NotOpen、已传输 0| callback
    callback -->|B_ERROR，b_error 13，b_resid 4096| done
    done -->|numoutput 1 到 0，取走一次性回调| apfs
    apfs -->|sector 换算成原块号| remove --> brelse
    brelse -->|数据槽清零归还，头回空队列| done
    done -->|异步提交返回 0| disk
```

## 完成、错误策略及生命周期函数契约

### `IOMedia::write` — `A158FA8`

- **职责**　在媒体格式、访问权限和容量等条件下接收范围写入，拒绝时调用完成函数，允许时查询 provider 并继续下发。
- **前提来源**　minor 表选择同一媒体。请求偏移 268492800、描述符长度 4096，方向 Out，回调 `A160138` 由上游实际构造。`IOMedia+0xB0` 初次读取缺失时先保存停点。零值由初始化原指令写出，旧样本给定掩码前的值 3，原指令随后发布 3。独立的[首次打开计算](apfs_nx_media_open_reference.c#L32)从模式 `0x13` 导出请求和聚合值 7，取读写位后同样发布 3。两组的前置条件和下层来源分开记录。
- **状态 / 结果**　零访问以 `0xE00002CD`、实际传输 0 调完成回调。值 3 到 `getProvider` 后在 `86021E0` 缺注册表对象 `+0x10` 的四字节代数。两条路径的原 4096 字节数据一致。
- **不变量**　媒体访问和边界检查先于 provider 下发。拒绝后的完成仍要收回已准备描述符。值 3 的样本仅提供访问发布条件，真实打开、provider 身份及硬件请求仍待接入。
- **证据**　[原始结论及 IOStorageFamily 源码入口](apfs_vnode_prepare.md#iomedia-写入与零字节回调)、[两个状态写入分支和精确停点](apfs_nx_media_write_check.py#L33)、[实际调用参数](apfs_nx_iopl_return_check.py#L73)。

### IOStorageFamily 完成回调 — `A160138`

- **职责**　完成和释放与 buf 关联的内存描述符，将媒体状态及实际字节数转换为 buf 的错误和残量，再调用 `buf_biodone`。
- **前提来源**　`IOMedia::write` 的原错误回调带入 buf、NotOpen 和 0。buf 的描述符槽 `+0xC0` 指向 wireCount=1 的对象。
- **状态 / 结果**　实际调用 `complete(0)`，随后走描述符原析构链和原日志代码。到 `81837A4` 时 `B_ERROR` 已置位、`b_error=13 (EACCES)`、`b_resid=4096`。
- **不变量**　保存的媒体错误和传输数跨描述符清理保持。先结束内存使用再释放描述符。残量取自 `b_bufsize` 减去实际传输数。本例中 `b_bcount` 也等于 4096，原始读取位置区分了这两个字段。
- **证据**　[回调到 complete 的参数](apfs_nx_media_write_check.py#L67)、[释放和错误保留](apfs_nx_descriptor_release_check.py#L92)、[写回结论](apfs_vnode_prepare.md#iomedia-写入与零字节回调)。

[错误转换](apfs_nx_media_result_reference.c#L79)分别读取 21G93、21G101 的 XNU 静态代码与表项，按记录的 `kIOReturnNotOpen` 路径算得 `EACCES`。程序先写残量，再取转换表项，写入错误号及 `B_ERROR`。完成回调的 `complete(0)`、释放与日志仍有独立服务边界。[下游交接](apfs_nx_media_result_reference_check.py#L140)沿用三次写入前的日志返回现场，把 C 生成的 336 字节缓冲头和原有 4096 字节内容交给 `buf_biodone`。异步提交返回 0，缓冲头上的错误为 13，随后到达第二块的分发入口。

### `IOGeneralMemoryDescriptor::complete` — `8661AE4`

- **职责**　与 prepare 配对，递减 wireCount。最后一份准备结束时处理 mapper、UPL 和管理记录。源码可累计 `CompleteWithError`，或在仍有准备引用时按 DataValid 更新页。
- **前提来源**　本次回调实参是 0，wireCount=1，描述符已准备只读，ioPLBlock 持有获取阶段生成的 UPL。分配器、页和对象状态由上游样本继承。
- **状态 / 结果**　进入 `upl_commit_range` 的前六参为 `(upl, 0, 4096, 0, 0, 0)`，这是源码 `upl_commit` 包装语义的内联调用。七参接口的 `empty` 输出见源码。wireCount、busy、activity、bitmap 均 `1→0`。UPL 头和 bitmap 随后被释放。MixedData `96→48`、flags `0x8112→0x112`，描述符返回 0。
- **不变量**　prepare / complete 成对。最后一次 complete 时 DMA 引用必须归零，源码对此有 panic。每个自建虚拟 UPL 在提交或中止后再 deallocate。此例媒体失败仍走 commit，因为回调传 0。commit 表示页使用完成，媒体结果仍是 NotOpen 和 0 字节。
- **证据**　[源码和配对说明](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L4715)、[commit 参数和逐阶段归还](apfs_nx_iopl_complete_check.py#L46)、[独立模型](apfs_nx_complete_reference.c)。

### `upl_commit` / `upl_commit_range` — 范围入口 `80FE5B0`

- **职责**　`upl_commit` 用 UPL 的整个 `u_size` 包装范围提交。`upl_commit_range` 在 UPL / 对象锁下完成所选范围的页状态、bitmap、队列和活动引用处理，并报告 empty。
- **前提来源**　合法 UPL、范围、输出指针和页 / 对象状态由调用者提供。本例 flags=0、page_list=NULL、count=0，UPL 自己的外部列表状态由先前获取产生。delayed-work 库存及相关冷初值是明确软件条件。
- **状态 / 结果**　本例清除 busy / activity / bitmap，归还临时工作区，对象引用保持 7。到 deallocate 前 UPL refcount 仍为 1。源码对空 UPL返回 invalid argument，对超出调整后范围的请求返回 failure，并处理向量 UPL 的子范围。
- **不变量**　只完成请求覆盖的有效范围。UPL / 对象的锁、页状态、bitmap 占用判断和 activity 结束相互一致。页处理完成与头引用释放分开。`count=0` 使传入 page_list 按空处理。
- **证据**　[包装源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L8750)、[范围源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L7562)、[提交后仍有一份头引用](apfs_nx_iopl_complete_check.py#L66)。

### `upl_abort` / `upl_abort_range` — 范围入口 `80FFD54`

- **职责**　`upl_abort` 包装整个 UPL 的中止。范围入口根据 restart / unavailable / error / dump 等策略处理页，解除使用状态并报告 empty。`error` 参数是 UPL 中止控制位，调用者先把实际 I/O errno 放到错误上下文或 buf。
- **前提来源**　源码调用者提供合法范围和 empty 存储。留存组件另给页、work、锁、owner 和保存栈等内部入口 ABI。错误完成组件先实际写出错误上下文，再在同一 Bus 接 abort。它与上面的 NotOpen→complete(0) 分支分别记录。
- **状态 / 结果**　IO_WIRE 且无 DUMP 时实际尾转 `upl_commit_range`，flags=`UPL_COMMIT_FREE_ABSENT=0x200`。其他已覆盖组件执行页错误位、work 入队、busy / bitmap / occupancy、empty 与 activity 收尾。各组件是否返回、停在下游还是缺输入，按其文档保留。
- **不变量**　缺少库存、查页结果、锁 owner 或保存线程时保留真实边界。中止也要结束页使用状态和临时工作区。empty 由实际占用判断产生，最后 activity / paging 与 waiter 的关系要在锁内处理。源码拒绝空 UPL 和越界范围。
- **证据**　[包装源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L8734)、[范围源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L8330)、[入口和页策略](abort_range.md)、[occupancy / activity](abort_finish.md)、[cleanup 与返回 ABI](abort_return.md)。

### `upl_deallocate` — `80F96A8` / `upl_destroy` — `80F9834`

- **职责**　deallocate 在 UPL 锁内减少头引用。只有引用减到零时才在解锁后调用已发布的 iodone，再销毁。destroy 按类型处理跟踪 / shadow、锁、bitmap 和头分配。
- **前提来源**　本例是在 commit 后仍有一份引用的外部列表 UPL。其 bitmap 已清零，ext_ref_count 无未结引用，分配归属来自创建时的库存。swap 回调样本另外有已发布的 `upl_iodone`，见下一节。
- **状态 / 结果**　IOKit 样本归还清零的 192 字节头和 16 字节 bitmap，锁组计数 `1→0`。swap 的普通 INTERNAL / LITE 样本也已留存解锁、锁销毁及分配器释放结果，路径和尺寸各按其自身输入。
- **不变量**　持锁更新引用。非最后引用只解锁返回。最后引用的 callback 在头释放前执行且调用时 UPL 锁已释放。destroy 要求外部引用为零。锁销毁、bitmap 尺寸、头是否含内部页表都由真实类型决定。
- **证据**　[deallocate 源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L5613)、[destroy 源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L5536)、[IOKit 释放结果](apfs_nx_iopl_complete_check.py#L72)、[锁及分配器续接](README.md#bitmap-and-header-allocator-lifecycle-completed)。

### `IOGeneralMemoryDescriptor::free` 及析构链

- **职责**　释放描述符的管理存储、Reserved 等附属对象和描述符本体，执行各级 OSObject / 类实例记账。
- **前提来源**　回调已经完成 prepare 的配对，wireCount=0，管理长度恢复 48。类型视图与最初分配使用同一软件 zone，类虚表修复来自 KC。
- **状态 / 结果**　按原链验证四个槽 192、48、192、96 字节的归属、清零及释放队列。实例记账减少 `176+40=216` 字节，根类实例减少 2。媒体错误仍为 NotOpen，字节数仍为 0。
- **不变量**　分配和释放的类型 / 尺寸 / zone 对应。完成持有的 UPL 后再释放其外部页信息所在管理存储。对象释放不覆盖 I/O 结果。
- **证据**　[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L2356)、[释放视图和四槽断言](apfs_nx_descriptor_release_check.py#L35)。

### `buf_biodone` — `81837A4`

- **职责**　登记一次缓冲 I/O 完成，归还 vnode 在途输出计数，处理一次性回调 / filter。普通异步请求归还 buf，同步请求唤醒等待者。
- **前提来源**　上层已写入 `B_ERROR`、error=13、resid=4096。vnode `v_numoutput=1`。一次性回调和参数由 APFS 发出前登记。计时模式采用留存冷初值。
- **状态 / 结果**　`v_numoutput: 1→0`，取出并清空回调和参数，调用 `A6F8FA8`。异步调用者收到的提交返回值为 0。buf 中的完成错误仍为 13。
- **不变量**　同一 buf 不能重复 biodone，源码检查 B_DONE。B_CALL / B_FILTER 为一次性，执行前清空槽。B_CALL 的回调接管 buf 归还责任，filter 则返回给 biodone 继续收尾。输出计数与释放责任只能各完成一次。
- **证据**　[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_bio.c#L4172)、[一次性字段和输出计数](apfs_nx_biodone_check.py#L63)、[独立模型](apfs_nx_biodone_reference.c)。

### APFS 完成回调 `A6F8FA8` / 在途区间移除 `A6F8EC4` / `buf_brelse`

- **职责**　回调按设备扇区单位还原 APFS 块号，删除已完成的在途区间，再交 `buf_brelse` 归还数据槽和缓冲头。
- **前提来源**　buf 的回调参数为原设备。扇区大小 512，APFS 块大小 4096。首窗区间有效计数为 1。4096 字节数据槽由本次 allocbuf 在已知 zone 分配。
- **状态 / 结果**　`524400×512÷4096=65550`，区间计数 `1→0`。旧条目在有效计数外仍保留原字节。数据指针断开后归还同一槽，数据清零，空闲归还数 `4→5`，头回 BQ_EMPTY / invalhash。error / resid 到下一轮重新挂头时清零。
- **不变量**　设备单位换算必须还原原提交块。区间成员资格由有效计数决定。归还实际取得的槽。缓冲头从原 vnode / 哈希解挂后进入空队列。槽复用需要继承分配器与缓冲头状态。
- **证据**　[buf_brelse 源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_bio.c#L2716)、[回调、移除、解挂及归还](apfs_nx_biodone_check.py#L63)、[第二窗清空旧错误](apfs_nx_second_window_check.py#L60)。

## swap 完成上下文 · 另一条 UPL 使用链

此链说明通用 UPL 的 `upl_iodone` 机制。它使用 SOC 和 INTERNAL 页列表。上文 IOMedia 回调使用 buf 及外部页列表。两套对象和入口条件分别记录。

```mermaid
flowchart TD
    producer["swapout 线程上下文写入<br/>80B8D48 内部入口"]
    put["vm_swap_put<br/>80B72C0"]
    io["vm_swapfile_io<br/>8500BD0"]
    map["vm_map_create_upl<br/>80FB0A4"]
    pageout["vnode_pageout<br/>84FBD4C"]
    fs["注册的 APFS pageout<br/>A74492C"]
    drop["upl_deallocate<br/>80F96A8"]
    done["vm_swapout_iodone<br/>80B9964"]
    unlock["lck_mtx_unlock_contended<br/>802CA00"]
    wake["thread_wakeup 对应服务<br/>8047C54 入口"]
    fatal["panic<br/>公开源码的 UPL 创建失败分支"]
    destroy["upl_destroy<br/>80F9834"]
    producer -->|写 context、签名 callback 和 error 零| put --> io --> map
    map -->|连续驻留获取成功| io
    io -->|实际存 UPL 加 0x50| pageout --> fs
    io -.->|源码：create 失败或长度不等于请求| fatal
    drop -->|最后引用且有 iodone| done
    done -->|running 等于 1| unlock --> destroy
    done -->|running 等于 0，仍持锁| wake
```

图中 `fs` 与 `drop` 之间保留 I/O 完成交接边界：获取链连续执行到了文件系统分派，早期 release 样本则从外给的“已完成 I/O”状态进入 deallocate。后续回调到销毁的连续性按 README 对应增量记录，不能把两个入口画成已经完成的设备 I/O。

| 关键函数 | 职责、前提、状态与安全不变量 | 证据 |
|---|---|---|
| swapout 线程内部 writer | SOC 是外给对象，原指令写入 `io_context=soc`、经 PACIA 的 `vm_swapout_iodone` 指针及 error=0，再实际调用 swap_put。保持上下文在最终回调前有效。软件 PAC keys 是执行 profile 输入 | [writer 与布局](README.md#public-source--actual-target) |
| `vm_swap_put` | 选择交换文件槽、记入 SOC 的文件 / 偏移 / c_seg，取得 vnode I/O 引用并调用 io。READY 文件、bitmap、容量是明确 fixture。连续样本选槽 2，used 和 outstanding 增加。源码 / 模型另有无槽等待和 vnode 错误分支，未执行部分按原说明保留 | [实际 caller 链及输入](README.md#real-swap-put-caller-connection-2026-12-09)、[可读模型](io_caller_readable.c) |
| `vm_swapfile_io` | 建内部页表 UPL，成功后将上下文发布到 UPL `+0x50`，再调用 vnode_pageout。公开源码对创建失败或返回长度不匹配执行 panic。发布必须使用取得的那个 UPL，SOC 生命周期覆盖 callback。早期 post-create 入口与后续连续 acquisition 样本各有独立范围 | [源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vm/vm_compressor_backing_file.c#L194)、[连续获取](README.md#continuous-real-map-acquisition-and-resident-upl-2026-12-09) |
| `vnode_pageout` | 在 vnode / UBC / context 条件下取得额外 vnode I/O 引用并经真实注册向量分派。保存的获取现场作为续跑入口。ordinal 47 的向量来自原注册输出。样本 iocount `3→4`，构造 64 字节 VNOP 参数，到 `A74492C`。文件系统结果由后续组件决定 | [分派参数及范围](README.md#resumed-vnode-pageout-and-actual-filesystem-dispatch-2026-12-09)、[模型域](pageout_readable.c) |
| `upl_set_iodone` / `upl_callout_iodone` | setter 绑定完成上下文。callout 消费 `io_context/io_done/io_error`。目标 setter 在 `vm_swapfile_io` 内联，callback 由最后引用释放调用。上下文内容和 callback token 由原存储产生，不能以无关 STR/RET 候选绑定符号 | [源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L10999)、[内联发布证据](README.md#public-source--actual-target) |
| `vm_swapout_iodone` | 在 c_list_lock 下发布 SOC.done=1、SOC.error 和全局 done 计数，按 running 决定唤醒，再解锁。SOC / 线程 / 计数初值属 fixture。连续解锁样本 owner 用 28 位 ctid。锁和抢占计数必须在返回时配对恢复 | [源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.c#L1372)、[回调与解锁续接](README.md#running1-continuation-actual-unlock--destroy--allocator-boundary) |

`upl_set_iodone_error` 是另一条错误发布接口：目标 `cluster_iodone` 内联读取 UPL `+0x50`，非空时把最新 32 位 errno 写入 context `+0x10`。空 context 跳过。该内部入口组件还根据操作类别选择 commit / abort，真实 buf 分支写 error / resid 后进入 biodone。上下文和调用栈是明确内部 ABI，见[错误策略文档](error_completion.md)及[源码](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_pageout.c#L11019)。

## 两个元数据窗口和结果的单位

两窗来自恢复映像预装的两个 16 KiB 软件缓存窗口，各有 4096 字节有效数据。输出取决于长度等输入条件。两个配置为 512 MiB 和 8 GiB。首窗跟踪结束后第二窗继承前窗的执行状态、buf、分配器队列和 map / 页使用结果。

| 量 | 窗口一 | 窗口二 |
|---|---:|---:|
| 物理块（4096 字节） | 65550 | 8874 |
| 对象号 / 页上 XID | 65550 / 419 | 41578 / 423 |
| 逻辑扇区（512 字节） | 524400 | 70992 |
| 设备字节偏移 | 268492800 | 36347904 |
| 请求 / 实际传输字节 | 4096 / 0 | 4096 / 0 |
| 媒体完成状态 | NotOpen `0xE00002CD` | NotOpen `0xE00002CD` |
| buf error / resid | 13 / 4096 | 13 / 4096 |
| 异步提交返回 | 0 | 0 |
| 描述符跟踪 ID | 1 | 2 |

同一个缓冲头和数据 VA 在第二窗复用，描述符是另一实例。重新接挂时旧 error / resid 清零。第二窗复制的数据逐字节匹配归档 `8874.block`。两窗完成后，计入之前读取的一轮，元数据分配和归还计数均为 12288 字节。在途区间和 vnode 输出计数均回零。定位见[两窗结论](apfs_vnode_prepare.md#两个异步窗口与最后一次同步)、[首窗回收](apfs_nx_biodone_check.py#L45)、[第二窗顺序及全部状态断言](apfs_nx_second_window_check.py#L43)。

错误有各自的接口单位：媒体层是 IOReturn，缓冲层是 errno 和剩余字节，异步提交层是请求受理返回。下一层同步请求的 NotOpen / 13 在原文另有记录。本节范围到两窗回调与排空。UPL commit 和分配归还完成后，实际传输值仍为 0。

## 已覆盖边界与仍待接入的前提

- 原静态缓冲在 `mmu_kvtop` 缺 DAIF 的位置保留，动态驻留样本另给一致的 map / 页 / 库存。真实启动线程状态、页表、硬件页号和完整 task / map 上游生产仍按[既有范围](apfs_vnode_prepare.md#地址分类决定是否进入-upl-调用)单列。
- 未打开样本从初始化零访问进入错误回调、complete、销毁、biodone 和 buf 归还。访问值 3 样本只到缺注册表代数。真实媒体打开序列、provider 请求和设备写出尚未接入，定位见 [media 脚本返回摘要](apfs_nx_media_write_check.py#L89)。
- abort 的页策略、活动引用和清理有多组内部入口证据。具体组合的停点及成功返回范围分别见 [abort_range](abort_range.md)、[abort_finish](abort_finish.md)、[abort_return](abort_return.md)。分段内部 ABI 和有限 C 模型的覆盖按各自输入域解释。
- swap 的获取、文件系统分派与外给完成后的 release 样本分别保留交接契约。回调认证、原子操作及锁 / 分配器结果以既有软件执行 profile 为范围，真实设备并发和原生认证环境需设备现场。

各阶段都依赖以下条件。地址和页身份一致，范围及方向合法，锁和引用配对，prepare 与 complete 配对，页使用状态与 bitmap / activity 一致，一次性完成回调和缓冲归还各执行一次，分配与释放归属匹配。每项的已观察状态和未接通输入均在对应函数处给出。
