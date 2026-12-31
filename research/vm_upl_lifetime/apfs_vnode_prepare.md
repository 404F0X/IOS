# APFS source inode → 新 fsnode 的实际准备路径

目标是 M4 iPadOS 17.6.1/21G93 的 `A709054`。实现使用同一个 PC-aware
`mapper_bus`，接在 `apfs_fsnode_initialize_reference` 实际产出的 fsnode 后面。
本轮新增 **408 条原指令**：首轮三个新 scope 共389条，随后两个真实 allocator
续段共19条。constructor 的145条原target通过相同入口CPU与有序read-proof复用，
C在每个新recipient Bus重新执行constructor；没有重跑旧guest。

## 已实现的连续路径

`A709054` 的实际函数序言、workspace清零和 `IOMalloc@85ED4C4`；后者沿真实
`85ED4F0 → kalloc_ext@8026C54` 进入已有 `iomalloc_allocator.c`。
原生scratch分配当前停在 **8026C78读取7AD5E74/2B**，缺实际heap hash/header。

另一个明确的raw scratch分配后component ABI从 `A7090B8` 开始，依次执行：

- 实际allocation accounting、参数区清零、created byte写零，读取constructor在SP+28发布的node。
- 两个真实volume/thread缓存选择器 `A738670` / `A738704`，通过真实
  `current_thread@815B5A0` 查询TPIDR；没有缓存时执行 `vnode_fsnode@81D10B0`。
- 实际从source inode读取并写入新node：objectid+8、mode+88、flags+7C、
  状态+70、+28、+68、+98、+74等。样例实际产出mode=`81A4`、
  +68=`2B008`、+98=`120001080000`。
- 真实credential比较。缺GOT输入的scope保留 **A7091F0读取7F64F38/8B**；
  明确声明相同software credential的scope走原代码的相等分支。
- `A709250 → lck_rw_lock_exclusive@802DC10` 直接复用现有C，在本Bus实际修改
  source inode锁及thread计数，不返回服务化的成功值。
- `A7092B0 → A79E658` 实际metadata helper序言、strlen、清空输出及按文件名
  长度计算variable key大小；沿 `85ED560` 的真实tag和tail-B进入已有kalloc。
  当前停在 **8026C88读取7F70F78/4B**，即descriptor `7F70F30` 的+48 flags。
  tail-B的PC=`85ED574`，继承返回地址=`A79E6DC`。

这些步骤已经更新constructor产生的新node。source inode/volume/thread仍是显式的
调用者软件输入；scratch分配后入口接收raw CC-filled 0x400 storage。
native分配前scope单独保留，分配后component ABI没有宣称allocator原生完成。

## 接口与输入

接口沿用 `apfs_vnode_prepare.h`，profile=7明确serialized LSE、PAuth inactive和
opaque return ABI。`params`记录实际workspace地址，分配与元数据前驱的`prepared`为0。

完整函数入口 `A709054`：X0=volume，X1=source vnode，X2=NUL文件名，
X3=fsnode指针槽，X4=empty vnode输出槽，X5=objectid，X6/X7=原参数；
入栈+0=flags，+8=credential/context，+10=created-byte指针。

内部入口 `A7090B8`：X0=raw scratch，X19=objectid，X20=volume，X21/X23=原flags，
X22=empty vnode输出槽，X25=source vnode，X26=SP+F0参数区，X27=constructor发布槽，
X28=created-byte指针，X29=原FP；SP+80是原文件名参数。栈workspace及上述carrier是
明确的函数component ABI，没有从外部Bus或旧完成对象移入状态。

GOT值及strlen mask table来自本KC的原数据；GOT所指的credential全局值是独立标记的
software caller dependency。未知policy predicate/共享volume锁路径保留真实callee边界。

## 验证与证据

`Q/apfs-vnode-prepare/checks.json` 保留最初389条指令的通过结果。
`Q/apfs-vnode-prepare/allocator-tail/checks.json` 是当前实现的两个实际allocator
continuation，通过19条新增原字，比较包含原先constructor与prepare的全部有序访问。
两条连续路径分别比较111/184个有序访问和12924/12972字节适用RAM，
包括逃逸的临时fsnode指针、整个参数workspace、source inode锁与thread状态。
strict、architecture事件、设备访问和pending ABI一起比较；callee-save/PAC栈槽为private。

原target均先于C执行保存。首轮扩展allocator时，组合比较漏加了继承的3个architecture事件，
修正的是harness的前缀事件组合；原target和C缓存保留，没有重跑guest。

当前入口：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/vm_upl_lifetime/apfs_vnode_prepare_check.py
```

已有检查通过且输入未变时直接使用保存结果。首次生成前缀receipt用`--targets-only`，
生成新allocator续段用`--allocator-tail-only --targets-only`。

## 从扩展字段到 XNU 普通文件 vnode

独立入口 `A70938C` 从元数据决策之后开始。此时 `A709190` 已将 X25 换成源 inode。
读取 +148 的 16 位计数，按 +150 指向的四字节描述符顺序找类型 4。每个前置字段的
长度分别向上取整至 8 字节，累加位置以 +158 指向的数据为基准。第一个类型 4
长度小于等于 1、字段表为空或遍历未找到时，直接选用 KC 的 `NO-NAME`。
五例共 150 条原指令、83 次有序访问，完整内存及调用参数一致。

下表按每个调用阶段列出动态原指令数。各侧从自己的上游记录取得内存及参数。
进入格式化器时保留 X0–2、X19–30 和 SP，易失临时寄存器、SIMD 与标志显式置零。
实际 `snprintf`、`_doprnt` 和 `putc` 返回到 `A709414`，长度按 UTF-8 字节计算，另写末尾 NUL。

| 名称 | 格式化 | 返回字节 | 参数写入与锁 | XNU 发布 |
| --- | ---: | ---: | ---: | ---: |
| `NO-NAME/..namedfork/rsrc` | 936 | 24 | 71 | 62 |
| `笔记.txt/..namedfork/rsrc` | 1020 | 27 | 71 | 62 |

参数写入复用各侧 `81D0458` 对 `AE14880` 的注册写入（descriptor `7F6A2A8`，
零起算索引 4）和 fsnode 构造器对锁的 16 字节初始化。挂载点、线程由软件提供。
`A709498` 以 flavor 0、size 0x58、参数区及输出槽调用 `vnode_initialize`。
在该函数 ABI 补入显式空 vnode 后，XNU 取走并清空槽，持锁清除 `VL_DEAD`，
解锁后在 `81A3F8C/94/9C` 依次写入 +D0 的 v_op、+70 的 VREG、+E0 的 v_data。
两例各有 33 次参数阶段和 20 次发布阶段可见访问，比较排除被调用者的私有保存栈。
参照 xnu-10063.141.1 `bsd/vfs/vfs_subr.c:6981,7318` 与 `bsd/sys/vnode.h:239`。

按顺序运行 `apfs_name_select_check.py`、`apfs_name_handoff_check.py`、
`apfs_vnode_publish_check.py`。原码及 C 结果在
`Q/sptm-boot-region-transition-live/{apfs-name-select,apfs-name-handoff,apfs-vnode-publish}`。
独立格式化器用例见 [apfs_resource_name.md](apfs_resource_name.md)。

原生前驱仍缺 scratch、key 分配、`A79E7B8` 的 zone `AE14D28`、查询上下文、
B-tree 元数据及 `vnode_create_empty` 的产物。下文给出从显式空 vnode 到
`A709690` 写回 fsnode+20 的执行结果。

## 从 VREG 到 UBC 和命名 VM 对象

`vnode_ubc_initialize_check.py` 从上述两侧的 `81A3FA0` 现场开始。显式空 vnode 的
`v_ubcinfo` 置空。原码和 C 都在下列三个位置读取尚未发布的 zone 指针。
每个分配后入口使用各侧上一段生成的内存和独立声明的原始存储。

| 阶段 | 下一次读取 | 原指令 | 可见访问 |
| --- | --- | ---: | ---: |
| 普通文件分支 | 84AED38 读 7A852A8 | 32 | 7 |
| 84AED48 开始，UBC 零填充 | 84AED80 读 79D6500 | 14 | 4 |
| 84AED90 开始，pager 原始存储 | 80EEF6C 读 79D68A0 | 39 | 10 |
| 80EEF7C 开始，VM 对象原始存储 | 81A4014 读 mount+928 | 746 | 196 |

内联初始化器按目标顺序复制 232 字节模板、构造队列和锁。分页器的两个操作入口
取自目标 KC 的 format 8 重定位。引用数从 1 到 2 再回 1，控制指针指向本侧新建
的对象，UBC 标志按 2、3、7 更新，vnode 最后设置 VNAMED_UBC。
两份 APFS 输入长度均为 0。独立样例把 `vnfs_filesize` 设为 `0x5234`，验证创建
对象时使用旧 `ui_size=0`，随后在 `84AEE64` 才将文件长度写到 UBC+20。

对照使用单执行单元、PAuth inactive 软件 ABI，VM 页数组边界由软件声明，
锁组和属性按首次使用输入。比较包含局部控制指针、属性、栈保护值和所有公开写入；
寄存器私有保存槽排除在外。证据在 `Q/sptm-boot-region-transition-live/vnode-ubc-initialize`。
源码参照 xnu-10063.141.1 的 `bsd/kern/ubc_subr.c:1104`、
`osfmk/vm/bsd_vm.c:874`、`osfmk/vm/vm_object.c:4168,5465`。

## 挂载队列与名称交接

`vnode_mount_handoff_check.py` 从中文名的格式化返回现场开始。沿用普通 VFS
线程的 CPU 和锁所有者输入，首次获取 fsnode 锁之前声明。空 vnode 的空闲链
标志按 `vfs_subr.c:327` 的 VLISTNONE 设置，其挂载、成员关系与 hold 计数初始为空。

在两侧各自的内存中，`81A222C` 接收原始挂载存储，执行 353 条指令、116 次
可见访问。`81A2254` 写入默认 I/O 标志，三个队列由构造器初始化。该组件
停在标签分配前的 `81A2370`。从 `81A4014` 恢复的普通文件分支写回 vnode
输出槽，实际调用 `insmntque`，再读取 componentname。续段共 138 条指令、
45 次可见访问。队列首元素是此 vnode，尾指针指向它的 next，挂载计数和 hold
计数各为 1。挂载锁已释放，线程抢占计数恢复。

末尾 `81A472C` 调用 `vfs_addname`，参数为本侧名称指针、长度 27、hash 0、
flags 0。对应 `vfs_subr.c:7122–7163`。证据在
`Q/sptm-boot-region-transition-live/vnode-mount-handoff`。

### VFS 字符串表与名称写回

`vfs_crc_table_check.py` 从 `818D464` 执行 64 轮 SIMD 初始化。两侧各自把
256 项写入交给 `vfs_string_cache_check.py`。另用逐位多项式计算核对表和名称哈希。
源码对应 XNU 10063.141.1 的 `bsd/vfs/vfs_cache.c:2990–3044,3393–3486`。

启动记录 `AC72158/AC72160` 绑定锁初始化函数与描述符。`818D598` 发布
2,048 个桶并初始化 1,024 把互斥锁。表、记录、字符串的原生分配分别在
`8026C88`、`8189CAC`、`8026C78` 缺少运行时输入。每侧保留各自首缺现场，
单独提供 16,384、32、28 字节的分配后存储，再执行填充和链接。

挂载队列交来的 `笔记.txt/..namedfork/rsrc` 按 27 字节计算得 `0xf44c60e4`。
首插落在桶 228，写入终止符，设置长度 28 与引用 1。`81A4730` 把返回的
指针写到 vnode 的 `v_name`。从写回后的内存独立再查同名，返回原指针，
引用为 2，占用桶仍为 1，锁及线程计数恢复。命中时序列化 CPU 的 CASL
比较失败也记录同值写回。目标与 C 的有序访问、架构事件、私有栈外内存和
停点一致。证据在 `vfs-crc-table` 和 `vfs-string-cache` 下各侧的输入与输出。
后续 vnode 创建流程从 `vnode-publication` 接续，保留首次查找的单个引用。

### XNU 返回与 APFS 双向关联

`vnode_ubc_complete_check.py` 在 `8090AF4` 引入既有的 thread_ro 软件输入，
把其线程指针指向同侧的 VFS 调用线程。进程与线程的快速老化标志是显式输入。
普通、进程置位、线程置位三条路径分别执行 202、201、205 条原指令，比较
35、36、37 次有序访问。后两条都置 vnode 标志 0x10，进程已置位时跳过
线程标志读取。三条路径均恢复 SP 并以 X0=0 返回 `A70949C`。

镜像中 `secluded_for_filecache` 初值为 2。VREG 从本侧 vnode→UBC→control
取得之前创建的 VM 对象，持锁将 +AC 从 0xC0080 改为 0x20C0080。
新增对象驻留页数为 0，累计值写回 0。参照 `bsd/vfs/vfs_subr.c:7176–7233`
及 `osfmk/vm/memory_object.c:1707–1738`。

`apfs_vnode_link_check.py` 从普通返回现场接续。此前选名入口只保留了格式化
所需寄存器，因此按 `A709084` 的 X4→X22 约定显式提供外层槽，初值来自本侧
空 vnode。X26、X28 取自同侧参数阶段。fsnode+20 的初始八字节由构造器
`A708E50/54` 的两次跨字段写入组成。返回后读取 SP+A0，清空该槽及外层槽，
由 `81D1CC4` 写入标签 25（`bsd/sys/vnode.h:118` 的 VT_APFS），最后
`A709690` 写 fsnode+20。vnode+E0 与 fsnode+20 已互指。共 12 条原指令、
6 次可见访问，停在 `A709694`。后继分支还需要 APFS 元数据查询结果和标志。
证据位于 `vnode-ubc-complete`、`apfs-vnode-link`。

### 从查询键到资源叉大小

`apfs_resource_data_check.py` 从各侧保存的元数据调用帧在 `A79E6DC` 接受
31 字节原始键空间。键中类型为 4，对象 ID 为 0x12345，名称为原调用者的
`sample`（含 NUL 共 7 字节）。这与 vnode 中显示的 27 字节名称分属两个字段。
构造与分派执行 163 条指令，首缺为 `A79E804` 读取的查询上下文 zone `AE14D28`。

`A79E76C` 单独接收查询成功后的记录指针。三个样本使用本侧生成的键头和名称。
原码恢复自己的保存栈，C 从同侧调用输入和早期访问恢复调用者寄存器。读取
`FP-0x68` 得到 X27，写入 SP+3C。后续接入此前已关联的普通 vnode，按字段接回
本侧 fsnode 和栈槽。监听列表按无监听者声明。仍需真实 B-tree 查询及贯通的外层调用栈。

| 查询样本 | 大小来源 | UBC 写入字节数 | 读取通知列表 |
| --- | --- | ---: | --- |
| 内嵌空值 | 记录 +16 的 16 位长度 | 0 | 否 |
| 内嵌数据 | 记录 +16 的 16 位长度 | 11 | 是 |
| 独立数据流 | 流头后第一个 64 位字段 | 65,539 | 是 |

上表的字段偏移使用十六进制。内嵌分支在 fsnode+98 设置位 37。
`apfs_xfield_append_check.py` 处理独立流的 48 字节记录，前 8 字节是流 ID，
其余 40 字节追加为类型 8、标志 0x20 的扩展字段。两次 IOMalloc 均在
`8026C78` 首缺 `7AD5E74`。分别给出 16 字节描述符区与 40 字节数据区后，
容量为 4、已用描述符为 1，记账增加 56。流大小同时写入 fsnode+E0、+F8 和
UBC+20。三例在 `A79BE74` 等待已初始化的 fsnode 哈希掩码。
证据位于 `apfs-resource-data`、`apfs-xfield-append`。

### fsnode 表、登记与外层输出

`apfs_hash_setup_check.py` 执行 `A715F7C` 的表初始化。GOT 的 `7F64F40` 经
固件重定位指向 `ABA0E84`。使用项目 `research/apfs_pageout/spec_check.py:61`
的 100 个 vnode 测试容量。四分之一为 25，固件选择不超过它的最大二次幂 16，
初始化 16 个空桶并发布掩码 15。显式的 `hw.ncpu` 成功返回值来自实机
`device-readonly-21G93-20261210T213116Z/device-tree-topology.json` 的
cpu0 至 cpu8 共 9 个节点。此案例建立了 18 把读写锁。实机运行时表容量与
sysctl 调用仍需独立接入。

桶数组和锁指针数组都执行到 `8026C88`，每把锁的分配前驱到 `802760C`。
在原始存储上，`802D2BC` 写入锁类型、属性并更新锁组计数，`A71608C`
逐个发布指针。登记查找只接入本侧生成的桶和锁，线程及记账沿用当前资源叉现场。

| 重放入口 | 动态原指令 | 有序可见访问 | 结果 |
| --- | ---: | ---: | --- |
| `apfs_hash_setup_check.py` | 1,067 | 287 | 发布桶、掩码及锁向量 |
| `apfs_hash_lookup_check.py` | 89 | 19 | 取得第 13 把锁，桶 13 为空，分配首缺 `802711C` 读取 `7F6D970` |
| `apfs_hash_publish_check.py` | 333 | 68 | 32 字节原始存储接续，桶头与 fsnode+18 互指，临时持有者清零，+2C 从 0xA 到 8 |
| `apfs_vnode_output_check.py` | 169 | 43 | 解除 fsnode 独占锁、输出 vnode、清空临时槽并读回 v_data |

外层函数在 `A708CCC` 清空 X2 指向的结果槽。该地址经 X19、X6、X23 传递，
由 `A7090C4` 写入 SP+68。`A7099C8` 将普通文件 vnode 交还该槽，
`A7099D0` 清空原 fsnode 构造器的发布槽。二者及此前的空 vnode 槽地址各异。
原始选名和构造器组件的栈基址不同，按各侧 SP+68 的相对偏移接续。源 inode
到源 vnode 的回指作为软件输入。末尾在 `A709528` 进入跟踪标志判断。

各检查使用当前仓库的 WSL Python 环境，按上文顺序执行。结果在
`Q/sptm-boot-region-transition-live` 下同名连字符目录，逐段保留
两侧独立输入、输出、缺失读取和有序访问。

### 独立数据流的源锁、回收与两层返回

沿用上面的 65,539 字节独立数据流。以下数字来自 21G93 kernelcache 的
原指令执行和同侧 C 实现的配对输出。相邻公开源码
`xnu-10063.141.1/osfmk/kern/kalloc.c:2737`、`zalloc.c:6048` 用于核对
`kfree_ext` 到 `zfree_ext` 的职责，私有 APFS 字段按此镜像的访问记录命名。

| 重放入口 | 动态原指令 | 有序可见访问 | 结果 |
| --- | ---: | ---: | --- |
| `apfs_source_release_check.py` | 144 | 31 | 源锁初始化、取得与释放，进入 A70980C |
| `apfs_release_check.py` 原现场 | 48 | 3 | 808C2EC 首缺 79D3AB0 的 8 字节区间下限 |
| 同一入口，显式双 zone 输入 | 582 | 997 | 两块归还缓存，进入 A709840 |
| `apfs_vnode_return_check.py` 保存两层栈帧 | 55 | 45 | 两侧各自保存寄存器对和内层 LR |
| 同上，两层返回 | 28 | 27 | 内层返回 A708DE4，外层返回 0 |

源 inode 和新 fsnode 各有自己的 +A0 锁。原准备样本与当前输出样本的
线程标识不同。在输出快照上单独执行 `802D334`、`A709248`，当前线程
0x1234 写入持有者，SP+70 记录源锁。冷启动跟踪标志来自 7F64F90 的
format-8 指针和 ABA4430。A709584 将源 inode+144 的 32 位值加一，
A709588 解锁，线程锁深度 1 → 2 → 1，挂载共享锁仍在。此前选名到
登记期间的连续持锁历史待接入。

原现场在缺失读取之前已经扣去 APFS 的 1024 字节。双 zone 样本从
扣减前的独立输入开始，复用当前线程、CPU 指针和 slab 元数据根。
原查询样本的记录归调用者所有，长度字段为零。堆记录样本把头、名称及
数据的 24 + 7 + 48 字节计入 AE14DE0 并写入记录 +2。7014838 的
大小表给出 80 字节分配档。独立声明 zone、缓存、统计及 IO 计费初值。
软件 CPU 的 DCZID_EL0 为 4，原码执行 14 次 DC ZVA。1024 和 80 字节
均清零，两个缓存各收回一个指针，APFS 计费从 1615 降到 512 字节。

返回检查在构造器栈位置接回两侧各自生成的保存区，SP+27 取外层标志，
SP+28 沿用已清空的发布槽，SP+38 接 A709680 清空的空 vnode 槽。
两次返回均逐项比对 X0、X19–X30 和 SP。X2 所指槽仍持有同一 vnode，
其 v_data 仍指向登记的 fsnode。最外层 LR 使用检查器的返回哨兵。
这组返回样本的外层前驱采用显式输入。下面的入口实验接入了实际查桶路径。

### 从外层入口到资源叉查询键

旧准备样本从内层函数开始，源 inode+68 是 `0x3f008`。将它带入外层后，
`A708D64` 检查 +69 的最高位，直接返回 `ENOATTR`（93），输出槽仍为空。
即使该位清零，旧属性名 `sample` 也会在 `A79BB94` 跳过哈希查找。
先前使用该样本的登记、释放和返回记录适用于各自的内部入口。

普通文件样本使用 +68 为 `0x37008`、对象号 `0x12345`、卷标识
`0x12345678`，显式给定挂载的私有数据指针。源 vnode 经 `v_mount`
和 `mnt_data` 取得卷，两处线程缓存未命中后从 `v_data` 取到源 inode。
属性名取自镜像 `799BA38`，包含结尾零共 23 字节。查询在共享锁下读取
第 13 号空桶，解锁后按外层 SP+38 的值决定申请空 vnode 或进入内层。

| 按顺序运行的检查器 | 动态原指令 | 可见访问 | 观察结果 |
| --- | ---: | ---: | --- |
| `apfs_outer_lookup_check.py` | 510 | 78 | 原标志、普通名称和资源叉名称分支均匹配 |
| `apfs_empty_vnode_check.py` | 377 | 71 | 空池低于容量，计数增加、列表锁解除，显式无缓存 zone 到 8089564 |
| `apfs_outer_name_check.py` | 702 | 202 | 新 fsnode 写入名称，第二次查桶到 A708DB0，内层取回三个槽地址 |
| `apfs_outer_key_check.py` | 451 | 121 | 同一构造器栈到 A79E804，首缺 AE14D28 |

空 vnode 分配停在补充路径时 SP+38 仍是零。名称实验在 A708E00 接入此前
`vnode_initialize` 的显式空 vnode。fsnode 及两次名称分配分别保留
AE14D20 和 7AD5E74 的缺失读取，再接原始存储。名称字段为 type 4、
flags 2、长度 23、占用 24 字节，描述符区 16 字节。第二次查询复用同一桶
和同一把锁。内层栈上 SP+70 保存源锁，持有者 0x1234，线程深度为 1。
查询键为 24 字节头加 23 字节属性名。计费为 424 + 16 + 24 + 1024 + 47
= 1535 字节，含临时缓冲区和键。

7F64F38 在文件中保存 format-8 编码，解析后指向 AB8D200。这里的上下文值
来自显式软件调用者。内层工作区复用了先前查桶的私有栈位置，逐段记录
两侧输入已不同且双方全程未访问的残留字节。任何读写都纳入对应比较。
后续查询与已有名称字段的追加见下节。

相邻公开源码 `xnu-10063.141.1/bsd` 中，`vfs/kpi_vfs.c:790,1756,1821`
分别对应上述三个访问器，`vfs/vfs_subr.c:6912,7311` 对应 vnode 创建，
`sys/errno.h:239` 定义 ENOATTR。私有分支和数值来自目标镜像执行记录。

### ResourceFork 查询工作区、变长键根叶与返回

按顺序运行 `apfs_query_check.py`、`apfs_query_leaf_check.py`、
`apfs_query_return_check.py`。每段分别读取上段机器码和 C 自己的输出，
以原始指令访问、架构事件、可见内存及指定栈参数作对照。根叶为显式构造的
4 KiB 页，卷缓存、zone 库存和软件栈保护值也由输入提供。

| 入口与停止位置 | 已运行的行为 | 现场目录 |
|---|---|---|
| A79E804 → A79E8A0 | 从 AE14D28 指向的句柄取 4640 字节，执行 71 次 DC ZVA，记账 1535 → 6175。47 字节内存键压成 8 字节类型与对象号、2 字节名称长度和含终止符的 23 字节名称。键区容量 832，值区 3808。空返回走错误 12，未缓存的树在 A7CC660 请求 7F64EF8。 | apfs-query |
| A79E8A0 → A7E13A4 | 取得根共享锁及第二份引用，执行树上比较器 A7A3C40。空叶返回索引 0，缺失与命中都返回索引 2，匹配位分别为 0、1。 | apfs-query-leaf |
| A7E13A4 → A7E1014 | 索引 2 从目录读键偏移和长度，值从节点尾部反向取。样本值为 4 字节头和 48 字节流描述。工作区得到 33 字节键和 52 字节值。另将值容量设为 19，复制 19 字节后报告完整长度 52，返回 34。 | apfs-query-leaf |
| A7E1014 → A79E8CC | 成功时将叶 +0x70 和树指针写入 inode 提示，错误时跳过。两条路径均释放叶共享锁，线程持锁数 2 → 1，树高位引用 2 → 1，外层仍持有一份。 | apfs-query-return |

`apfs_zone_cache_check.py` 单独对照本地取槽、两组分配标志、空闲与分配
magazine 互换、末字节非零时停止于 8732C68。取槽覆盖显式库存的快速路径。
`apfs_named_stream_check.py` 从已有 type 4 名称表和同侧调用参数进入，
按请求将 24 字节扩到 64，旧区按 32 字节清零并释放，保留名称及对齐字节，
偏移 24 起写入 40 字节 type 8 数据。字段数 2，使用量和容量均为 64，
记账 464 → 504，停在 A709750。扩容存储由输入提供。

### 从叶页记录返回到同一空 vnode

以下各段按表中顺序读取同侧上游现场，目录在
`Q/sptm-boot-region-transition-live` 下。目标执行用配对镜像中的原始指令，
C 侧用自己的返回值、可见内存和调用者保存的寄存器。脚本名由目录名改用
下划线并加 `_check.py` 得到。

| 现场目录 | 原指令数 | 对照结果 |
|---|---:|---|
| apfs-query-drop | 350 | A79E8CC 归还最后一份树引用。原输入根类型与 owner 均为零，802DCD0 在 owner+0xfa 首缺 2 字节。给根 +0x24 显式类型 13 后，引用字依次为 1<<40、线程 ID 0x1234、0。成功进入 A79E914，错误 34 进入 A79E8DC。 |
| apfs-query-decode | 604 | A79F53C 按键、值长度校验，分派到 type 4。初始缺 7F71298，使用镜像 __kalloc_var 视图和 data heap 标识后，8026C54 选择起始 zone + 4，8088EB0 取出 96 字节槽。解码器写 95 字节记录，A79E928 发布给查询调用者。 |
| apfs-workspace-release | 1169 | 错误路径原输入缺 79D3B18。补显式 zone map、页元数据及缓存库存后，普通归还与 magazine 交换均执行 71 次 DC ZVA，工作区清零，记账 6175 → 1535。 |
| apfs-query-publish | 921 | 成功路径 6175 + 95 − 4640 − 47 = 1583。错误路径清理后为 1488，A79E768 跳过记录发布。两者的键槽按 48 字节清零。成功时 A79E770 把同一记录交给构造器，A70938C 保留源锁。 |
| apfs-query-vnode | 1087 | 样本源 inode 的名称表为空，格式化出 24 字节的 `NO-NAME/..namedfork/rsrc`。复用同侧 APFS 注册写入和原有空 vnode，81A3FA0 时 v_op、VREG、v_data 已写入，线程仍持源与新 fsnode 两把锁。 |

**内存记录布局**。+0、+1 两个字节分别为 4 和 1，+2 的 16 位长度为 95。
+8 为 60 位对象号，+16 为扩展到 32 位的标志，+20 和 +22 为两个 16 位长度。
+24 起放含 NUL 的 23 字节名称，+47 起紧接 48 字节流描述。分配请求的长度、
zone 槽大小和磁盘值长分别为 95、96、52。格式化时 8036188 会重用旧的
QUERY_SP+8 槽，之后从构造器 FP−0x68 取记录指针并逐字节核对内容。

### 同一次 ResourceFork 查询从 81A3FA0 到调用方返回

从 `apfs-query-vnode/vnode` 接续，按下表顺序运行同名的 `*_check.py`。
每段沿用机器码侧和 C 侧各自产生的内存。按函数 ABI 衔接的地方，从同侧之前
保存的调用现场恢复寄存器。逐项比较可见读写的 PC、地址、宽度、内容和架构
事件。栈下方的被调函数私有区除外。旧工作区中有差异的字节，只有两侧本段
均未访问时才从末态比较中排除。返回帧直接取自这次调用的栈。

| 现场目录 | 目标指令 / 对照访问 | 状态变化 |
|---|---:|---|
| apfs-query-mount | 969 / 262 | 空 vnode 获得 UBC、pager 和 VM object，pager 引用 2 → 1。投影同侧已初始化的 mount，保留 +0x8f8 的卷指针。insmntque 将 vnode 挂入空队列，队列计数和 vnode hold 均为 1。 |
| apfs-query-cache | 1027 / 241 | 使用同侧初始化的字符串表。24 字节名另加 NUL，逐位 CRC 得 0x7313b4c9，在桶 1225 首插。表项和字符串各消耗一个 32 字节槽，名称引用为 1。 |
| apfs-query-stream | 911 / 198 | XNU 在 A70949C 返回 0，vnode 和 fsnode 双向关联。取记录 +47 的 48 字节描述，前 8 字节为流 ID 0x13579，其余 40 字节追加到偏移 24。保留名称，归还旧 32 字节槽。UBC +0x20 与 fsnode +0xe0、+0xf8 均为 65539。 |
| apfs-query-register | 807 / 166 | A79BE7C 沿用查询的第 13 桶。类型视图未填时停 802711C。提供缓存后取出 32 字节 gate，登记标志 10 → 8，gate owner 清零。输出原 vnode 并清空临时槽。桶锁和两把 fsnode 锁依次释放，线程持锁数 3 → 2 → 1 → 0。 |
| apfs-query-unwind | 616 / 1026 | A70980C 释放 1024 字节临时区和 type 4 记录。原 96 字节槽的分配、释放统计各为 96，按记录长度 95 扣账。两次返回均恢复 X19–X30，最终 SP 为 0x9603ea0，errno 为 0，输出和长度仍有效。 |

APFS 从 1583 加上扩容净增 40 和 gate 32，再减 1024 和 95，余 536。
IO 计数的显式初值是 1024 + 16 + 24，扩容净增 40 后释放 1024，余 80。
独立的 `apfs_stream_growth_check.py` 另覆盖三个扩容样本（1251 条指令、
252 次对照访问），其中包含已使用的释放队列。上述计数包括缺输入停止的分段。

根叶、根类型 13、data heap 起始编号 100、zone 库存和页元数据、空 vnode、
UBC/pager/object 存储及空监听列表由输入提供。输出阶段从栈 +0x58 取源
vnode，确认其 v_data 指向源 inode 后，显式补入 inode +0x20 的反向指针。
外层 X30 是测试入口指定的返回哨兵。内部节点、非缓存取树、真实卷页、
原生对象分配和挂载初始化的调用来源仍待接入。

### 再次读取同一 ResourceFork 与非空桶

`apfs_query_hit_check.py` 从 `apfs-query-unwind/outer` 的返回现场再次进入
A708C8C。A79B9E4 用对象号低 32 位与卷号求和定位桶，遍历时比较完整
64 位对象号、类型和卷号。对这里的 type 3、W5=0 调用，节点标志位 3
还必须与 X4 是否带名称相符。进入该函数之前，A79BB58 已完成
`com.apple.ResourceFork` 的 23 字节比较。对象号不超过 0x190 时还存在
挂载点检查；当前完整查询的对象号为 0x12345。

| 同一节点上的执行位置 | 对照结果 |
|---|---|
| A79B8F8 → A79B91C | 从 fsnode +0x20 取 vnode，读取 +0x74 的 VID，+0xb4 的 hold 从 1 增到 2，再释放桶共享锁。 |
| 81A6320 → 819DF64 → 802CA00 | 取得 vnode 自旋锁，核对 VID，+0x5b 的访问计数和 +0x64 的 iocount 各加一，退锁后线程抢占深度恢复。 |
| 81A1B18 → 819E1B4 | hold 回到 1。随后复查挂载点和 v_data 中的对象号。 |
| A708F4C → A709008 | 输出槽取得原 vnode。两处临时槽为空，返回 0，恢复 X19–X30 与 SP。APFS 记账仍为 536。 |

同桶对照将对象号第 32 位翻转，A79BAC0 读到空后继，走 A708DF4。
独立调用中，重复登记返回 17，过期 VID 返回 2 且 iocount 保持 1。访问
计数在普通第 25 次、脏 vnode 第 6 次归零，两个样本的链表哨兵均为
0xdeadb。已入队节点的摘链、等待 gate 和 vnode 回收竞争仍是停止点。

`apfs_query_chain_check.py` 另起三个同桶样本。新节点分别使用不同的
对象号高位、不同卷号或相同对象号的无名分支。A79BE30 对显式候选对象
各消耗一份补入的 gate 库存，A79BF88 把旧头挂在新节点 +0x10，
A79BF8C 把旧头 +0x18 指回新节点的链接槽。A79C0D8 完成发布。三次查询
都越过新头，取得链尾的原 vnode，iocount 从 2 增至 3，APFS 记账为 568。
两个脚本分别在 `apfs-query-hit` 和 `apfs-query-chain` 保存 11 段和
18 段对照，共 5520 条目标指令、1078 次可见访问，包含缺输入停止。

### 从库存取出空 vnode

`apfs_empty_stock_check.py` 从无缓存实验的调用输入开始，向 200 号
zone 提供 256 字节空槽。8090AF4 取上下文，列表准入完成后 8088EB0
取走该槽。81A3DD4 初始化互斥锁、名称子链和监听表。81A3E48 读取
`CNTVCTSS_EL0`，前后读取 CPU +0x50 的偏移，取整秒内的纳秒数写到
vnode +0x74。两组软件时钟输入均用 24 MHz 和 24 tick 偏移。

| 计数器值 | 独立按总纳秒数取模 | 原码与 C 的 v_id |
|---:|---:|---:|
| 23999975 | 999999958 | 999999958 |
| 24000001 | 1041 | 1041 |

81A3EEC 将 iocount 初始化成 1。81A3F10 清空挂载和 v_data，写入
dead 操作向量、VBAD 和 VL_DEAD，解锁后在 81A3F4C 发布到外层 SP+0x38。
同侧缓存库存、锁组、dead 操作向量指针和时钟参数均为显式输入。
无缓存补充入口 8089564 仍待接入。

对照本地公开基线 `xnu-10063.141.1/bsd/vfs/vfs_subr.c` 的 5754–5791 行
（新 vnode）、6068 和 6129 行（hold/drop）、6316 和 6628–6738 行
（VID、访问计数及 iocount），以及 `kpi_vfs.c` 第 1750 行。目标内核
版本为 10063.142.1，指令地址和对象字段依据目标镜像的读写轨迹。

`apfs_stock_replay_check.py` 从 `apfs-empty-stock/after` 逐侧接入整个
256 字节 vnode 和释放策略字。衔接点是 `apfs-query-vnode/vnode` 已保存的
81A9158 调用输入。沿原参数执行 vnode_initialize、UBC、挂载、名称、
流追加、登记及返回，再从 A708C8C 发起第二次查询。这里的 VID、iocount、
访问计数、UBC 空指针和监听表均来自已分配对象。卷 +0x370 的挂载回链、
源 inode +0x20 的反向指针仍在相应接口显式补入。

| 字段 | 空 vnode | 首次返回 | 再次返回 |
|---|---:|---:|---:|
| v_id | 1041 | 1041 | 1041 |
| v_iocount | 1 | 1 | 2 |
| v_references | 0 | 0 | 1 |

`apfs-stock-replay` 共 33 段，含分支对照，执行 5920 条目标指令、
2180 次可见访问。上述四组共 64 段，12124 条目标指令和 3496 次可见访问。
计数包含不同输入下重复执行的地址。每段保存输入、目标执行和 C 结果；
按目录名将连字符换成下划线并加 `_check.py` 可定位入口脚本。

## 容器设备、卷挂载和源 inode 回链

目标为 T8132 / 21G101。回放使用已对齐的 21G93 kernelcache 执行字，
比对依据见 `research/recovery/build_compare.py` 和 `rebind_21g93.py`。
下表的 PC 省去基址 `0xfffffe0000000000`。XNU 公开基线为
`10063.141.1`，目标内核为 `10063.142.1~1`。

| 生产位置 | 可见状态 | 后续使用 |
| --- | --- | --- |
| A780E94–A780EA8 | 已找到的容器写到 SP+60，由容器 +C8 间接取得设备，写 SP+350 | A781014 读该槽，调用 vnode_ref |
| 81A4CE8 | 容器设备 v_usecount 从 0 到 1，v_iocount 为 1 | 两次查询返回后仍持有该引用 |
| A78101C–A781060 | 从两份类型库存取出卷和附属对象，按请求记账 8936 + 336 字节 | 第一份槽为 8944 字节，库存统计按槽大小 |
| A781180、81CFF90 | 卷 +370 指向 mount，mount +8F8 指向卷 | 第二次查询在 A79B944 读卷 +370 |
| A781184–A781194 | X22 非零时从该设备取 rdev，否则用 SP+350 | 卷 +3A8 和挂载统计字段收到相同设备号 |
| 81AD13C、81A4698–81A46A8 | mount 设置 MNTK_LOCK_LOCAL，入队时 vnode 的 v_flag 从 0x800 变成 0x80800 | 两次返回均带 VLOCKLOCAL |
| 81D1CC4、A742D54 | 普通源 vnode 的 tag 置 25，源 inode +20 指回该 vnode | 首次输出在 A709510 读源 inode +20 |

设备号是可区分的实验输入。直传设备为 `0x12345678`，回退设备为
`0x22446688`。两例的引用都落在回退设备上，直传设备 usecount 为 0。
对应公开源码见 `bsd/vfs/vfs_subr.c` 的 2322、2332、7135 和 11128 行，
标志见 `bsd/sys/mount_internal.h:265` 与 `bsd/sys/vnode_internal.h:304`。

按顺序运行 `apfs_volume_mount_check.py` 和 `apfs_bound_replay_check.py`。
前者从已有容器查找返回处执行到 A7811D0，后者将直传例的卷和挂载对象
接到 `apfs-stock-replay/mount/object` 入队前的同侧快照，保留已查得的
树指针和查询线程。目标与 C 各执行自己的源 inode 回链、入队、登记、
首次返回和再次查询。也可用 `apfs_source_link_check.py` 单独检查源回链。

三个输出目录 `apfs-container-mount`、`apfs-source-link` 和
`apfs-container-replay` 共 32 段，含分支对照和重复地址，执行 8830 条目标指令，
对照 4667 次可见访问。两次返回 errno 均为 0，VID 为 1041，大小为 65539，
v_iocount 依次为 1、2。卷与文件路径合计记账 9272 + 536 = 9808 字节。

本次入口显式提供容器、两台设备、挂载参数和类型库存，使用单 CPU 串行模型。
覆盖 W21 低位为 1、SP+300 为空、四个可选描述符为空、挂载队列为空的分支。
源 vnode 已有 v_data，调用者持有 inode 锁，普通文件链接数小于 2。
容器查找、源 vnode 的创建、非空挂载队列遍历和挂载后续逻辑仍待接入。

## 普通源文件的首次创建和再次查找

本节补上上一节使用的普通源 vnode 创建路径。样本为 `ordinary-file.txt`，
对象号 `0x12345`，设备号 `0x12345678`，无父 vnode 和扩展字段。调用者传入
空 vnode 和 componentname。普通文件使用注册表 `AE14DD8`，命名流使用
`AE14880`。前者的向量来自 `vfs-vnode-pageout-registered` 的注册快照。

| 阶段 | 对照到的状态变化 |
| --- | --- |
| A7425CC → A79D774 | 创建 0x1e0 字节栈帧，FP=SP+1D0。在 13 号桶未命中后，SP+68 临时节点入桶，标志为 0x22，当前线程持有 32 字节 gate。 |
| A742774 → A7429BC | 取回 inode 后检查类型和链接数。原样本的链接数 0 进入 A79DAB8 清理调用。单链接样本经过卷的互斥锁和空扩展字段查询，继续准备参数。 |
| A7429BC → 81A9158 | 从卷取 mount，从模式跳表得到 VREG，写 0x58 字节参数块，取得 inode 锁。FP+10 指向空 vnode，X24 指向独立的调用方输出槽。 |
| 81A3544 → 81A3F9C | 先清空 FP+10 的临时槽，再将操作向量、类型和 inode 写入 vnode。此时 v_data 已经指向 inode，inode+20 仍为空。 |
| 81A3FA0 → A742C64 | UBC 关联 pager 和 VM object，读取已挂载卷的 I/O 标志，81A4678 恢复临时槽，入队并登记名称。文件的 v_flag 为 0x84800。 |
| A742C64 → A742D58 | 返回码写入 FP−E4，A742C6C 发布到调用方输出槽，写入 tag 25 和 inode+20 的回链。 |
| A742D58 → 返回 | 持桶锁用 inode 换掉临时节点，清空临时链指针，将 gate 交给 inode 并清除所有者，释放桶锁和 inode 锁。 |
| 再入 A7425CC | 调用者传空的第九参数，直接命中同一 vnode。VID 为 999999958，iocount 从 1 到 2，挂载队列中仍有 1 个节点。 |

XNU 对应公开代码为 `bsd/vfs/vfs_subr.c:6912` 的 vnode_create_internal、
6993–6995 行的字段写入和 7318 行的 vnode_initialize。APFS 路径依据目标
指令。两次返回的 APFS 计数器均为 9304 字节，包含 9272 字节卷对象及
32 字节 gate。该计数器的口径只覆盖接入的 APFS 分配。

按顺序运行 `apfs_source_params_check.py`、`apfs_source_create_check.py`。
独立对照 `apfs_source_link_check.py --finish` 还覆盖 A742D04 直接创建后的
返回、临时名称恢复和 errno 5 的错误分支入口。三组输出分别在
`apfs-source-params`、`apfs-source-vnode`、`apfs-source-finish`，
合计 25 段、4168 条目标指令、1072 次可见访问，含分支对照和重复地址。
其中 65539 字节的缓存大小只在参数测试中使用，串联查询使用零长度普通文件。

**回放输入与断点**。A79D774 的 inode 读取仍用已有记录，从 A742774 恢复。
原查询快照提供已释放的 inode，显式清空旧回链、设置普通节点首字及单链接数。
挂载线程的初始读写锁深度设为 0。空 vnode 取自 `apfs-empty-stock/before`，
重定位对象内的自指针。UBC、pager、VM object 各自从显式存储继续。
零链接分支停于 A79DAB8，错误码 5 停于 A742C80。

### 同卷普通文件与 ResourceFork

在仓库根目录运行 `python -B research/vm_upl_lifetime/apfs_shared_replay_check.py`。
每侧从 `apfs-source-vnode/replace` 第一次普通文件返回继续，输出在
`apfs-shared-replay`。两条路径使用相同对象号 0x12345 和设备号 0x12345678。
首次查询 com.apple.ResourceFork 时，A79BA20 读到普通 inode，命名位不符，
A79BAC0 读到链尾 0。源 inode 加锁后，A70938C 从无名称扩展字段的记录选取
默认名，格式化得到 `NO-NAME/..namedfork/rsrc`。这一选择与普通 vnode
在 VFS 名称缓存中已有名称可以同时成立。

| 状态 | 普通文件 | ResourceFork |
|---|---:|---:|
| 13 号桶中的顺序 | 第二项，标志 0 | 首项，标志 8 |
| VID | 999999958 | 1041 |
| UBC 字节数 | 0 | 65539 |
| 分叉创建返回 → 分叉复查 → 普通复查的 iocount | 1 → 1 → 2 | 1 → 2 → 2 |

挂载队列从分叉指向源文件，尾指针仍指向普通 vnode 的下一项槽。两套
UBC、pager、VM object、缓存名和 gate 均独立。普通复查在 A79BA20 读到
分叉，再从 A79BAC0 读到普通 inode。两次复查 errno 均为 0，线程锁计数
归零，APFS 记账为 9304 + 536 = 9840 字节。共 33 段，6586 条动态指令，
2458 次对照访问。名称格式化输出与既有参数入口逐侧匹配，包括寄存器和
101952 字节内存，归档中 params 及后续快照沿用该入口。

**输入边界**。首次未命中后接 A709248 取锁。A70938C 接
`apfs-query-vnode/name` 的调用帧、已解码 95 字节记录及查询临时存储，
保留挂载、线程、源对象和桶链，将两条 zone 元数据按现有基址重定位。
第二个空 vnode 取自 `apfs-empty-stock/after`，UBC、pager、VM object
及第二组名称和 gate 的库存显式提供。

### 同卷未命中到记录解码、创建与复查（0f559af）

从仓库根目录运行 `python -B research/vm_upl_lifetime/apfs_shared_lookup_check.py`。
在 `apfs-shared-replay/first/miss` 继续 A708DF4，输出在
`apfs-shared-lookup`。本次回放沿用已与 21G101 对齐的 21G93 执行字。
两个执行端各自消费上一步的内存。C 侧没有模拟的私有寄存器溢出槽，
从本次调用的同侧入口恢复相应的被调用者保存寄存器。

| 现场 | 实际执行和输入 |
|---|---|
| empty | 从普通文件首次分配后的库存取计数和空 magazine。容量显式设为 2，补一个 256 字节槽。挂载线程的 CPU 偏移为 0，显式时钟为 24 MHz、24000025 ticks，算得 VID 1041。取出后 vnode 数为 2，已挂载数仍为 1。 |
| name | A708E00 经 808DE30、8088EB0 消耗显式 432 字节槽，返回指针直接进入 A708E0C。构造器记账 424 字节。16 字节描述符用显式分配返回，24 字节名称用同卷 32 字节 zone，IOMalloc 记账 24。二次查桶先读到普通 inode，再读到空后继。 |
| key | A7090B4 进入内层，A709248 获取源锁。1024 字节临时区和 47 字节键用显式分配返回。键含对象号 0x12345 及带终止符的 23 字节属性名。APFS 记账从 9304 到 10839。 |
| query、leaf、return | 取出 4640 字节工作区，压缩为 33 字节键。显式 4 KiB 根叶包含同对象的其他属性及相邻对象。两次比较命中索引 2，拷回 52 字节值，再归还根锁及引用。 |
| drop、decode、publish | 释放树引用，选择 96 字节槽并写出 95 字节记录。工作区及键归还后记账为 10887。A70938C 从本轮查询栈取得记录，源锁深度为 1。 |
| resource | 顺着新记录到 vnode 创建、流大小发布、两层返回和两次命中。普通文件与资源分叉的 UBC 大小分别为 0 和 65539，线程锁归零。APFS 最终为 9840 字节、I/O 为 80 字节。 |

名称缓存条目累计分配 64 字节。32 字节数据 zone 依次供普通 vnode 名称、
分叉的 type 4 数据和分叉 vnode 名称使用，累计分配 96 字节，扩展流数据
时归还其中 32 字节。计数分别来自 zone、I/O 和 APFS 的独立计数器。

从未命中现场起共 55 段、12158 条动态指令、13163 次对照访问，
含 DC ZVA 展开的清零访问。前 26 段到达 A70938C，后 29 段完成创建和复查。
本例的根叶、zone 库存和时钟来自软件输入。实际磁盘读取、A79D774 普通
inode 读取、描述符及临时区和键的分配返回仍是边界。

### 从缓存分配查询数据与 ResourceFork 的三个 VM 对象

从仓库根目录续接同一个空 vnode，省略 `--empty` 可从首次未命中起跑。
默认输出目录为 `apfs-shared-stock-replay`。

```sh
python -B research/vm_upl_lifetime/apfs_shared_lookup_check.py \
  --empty ../../sptm-boot-region-transition-live/apfs-shared-lookup/empty
```

目标指令和 C 实现各自消费同侧的缓存。六次调用都经过 8088EB0，
后续代码直接使用各自的分配返回值。下表的槽容量来自回放输入。

| 对象 | 分配与消费 | 观察结果 |
|---|---|---|
| 名称描述符 | zone 100，16 字节 | I/O 先记 16，再为 24 字节名称增至 40。名称使用 zone 101 的 32 字节槽。 |
| 查询临时区 | zone 111，1024 字节 | A7090B4 经 IOMallocZero 返回 A7090B8，I/O 增至 1064。退出时原槽清零，分配和释放各 1024。 |
| 属性键 | zone 102，请求 47 字节，槽长 48 | 读取目标映像中的类型信息，分配返回 A79E6DC。按键长计 APFS，原 zone 分配和释放各 48，归还时整个槽为零。 |
| UBC | 独立 256 字节槽 | 新 vnode 关联自己的 UBC，初始大小 0，发布后为 65539。 |
| vnode pager | 独立 32 字节槽 | 引用计数写入顺序为 2、1，反向指针指向新 vnode。 |
| VM object | 独立 256 字节槽 | 关联 pager 与 UBC，引用计数为 2。普通文件的三个旧对象在本段逐字节相等。 |

后三项在 profile 15 下从 81A3FA0 连续执行至 81A4054，共 1130 条指令、
349 次对照访问。三个缓存各消耗一个槽，取出后计数和槽指针为零。
profile 7 沿用分段入口，四次 C 回放的状态、停点、访问和内存均与原现场一致。

本轮取 `apfs-shared-stock` 至 `resource/vnode`，随后取
`apfs-shared-ubc/mount` 及其后续回放，共 51 段、12631 条动态指令、
13378 次对照访问（含 DC ZVA 展开）。旧的分段挂载结果也保存在恢复包中，
计数只取一条路径。最终挂载数 2，普通文件和分叉的 iocount 依次为
1→1→2、1→2→2，APFS 9840 字节、I/O 80 字节，线程锁归零。

相邻公开源码 xnu-10063.141.1 的 `iokit/Kernel/IOLib.cpp:293–365`
对照 I/O 请求量，`osfmk/kern/kalloc.c:2390–2431` 对照类型与大小分级，
`osfmk/kern/zalloc.c:6899` 和 `:6048–6080` 对照缓存取出与归还。
目标版本为 10063.142.1~1，执行结果取自已对齐的 21G93 指令。
根叶内容、时间、zone 库存以及三个 VM 对象的槽容量仍由软件给定。
普通 inode 的 A79D774 读取、容器查找和实际磁盘读取待接。

## 普通 inode 从叶页读取到 vnode 命中

在仓库根目录运行 `python -B research/vm_upl_lifetime/apfs_inode_read_check.py`。
默认接 `apfs-source-vnode/reserve` 的原始指令和 C 两侧现场，分别移除原
424 字节 inode 副本，只沿用调用方对象号、空 vnode、已挂载卷和桶中的临时节点。
恢复包保存了 `apfs-inode-read/request` 与 `apfs-inode-stock`，从前者继续可加
`--request ../../sptm-boot-region-transition-live/apfs-inode-read/request`。

| 指令入口 | 两侧对照结果 |
|---|---|
| A79D774 | 按对象号低 60 位构造 8 字节下界键，设置 0x200 迭代标志。卷的缓存树引用由 0 增至 1。 |
| A79E074 | 可变长度键的 4096 字节根页请求 ((4096 − 160) / 4) − 72 = 912 字节。IOMallocZero 计 912 字节，zone 111 实际取 1024 字节槽。 |
| A7D9C88 → A7E13A4 | mode 3 在 0x12344、0x12345、0x12346 三条记录中得到位置 1，精确匹配位为 0。下界键的类型为 0，同对象的 inode 键类型为 3，排序在其后。迭代器取该位置的键和值再比较对象号。 |
| A7A0C78 → A79F53C | 回调核对对象号及类型，表项从目标映像读取。92 字节值没有扩展字段。808DE20 取出 432 字节缓存槽，APFS 记入 424 字节；写入对象号、链接数 1、模式 0x81a4 等。 |
| A79E47C → A79D804 | 下一对象号结束扫描。释放叶页锁、两次树引用和临时区。I/O 回到 0，原 zone 统计分配和归还各 1024 字节。 |
| A79D804 → A742774 | 复制查询提示和设备号，初始化三把读写锁及一把互斥锁。VREG 初始化完成，回到持有临时节点的原调用方。 |
| A742774 → 外层返回及复查 | 依次建立普通 vnode、UBC、pager 和 VM object，发布名称与双向回链，替换临时节点。VID 999999958，挂载数 1，iocount 1→2，锁归零。APFS 余额 9272 + 32 + 424 = 9728 字节。 |

**缺失对象对照**。在首次读取键之前，将后两条记录的对象号及其值中的 ID
改为 0x12346、0x12347。下界仍为位置 1，A7A0B98 发现不同对象，跳过解码。
临时区已归还，引用归零，APFS 余额 9304。A79D804 返回空指针并在调用方
错误槽写入 2（ENOENT）。A742CB8 将空 vnode 交给 81A1B24，持有数增至 1；
当前停在 819E554，iocount 仍为 1、临时节点仍在桶内。锁、持有与内部调用顺序
对应相邻公开基线 xnu-10063.141.1 的 `bsd/vfs/vfs_subr.c:6436`。

**计数和输入**。成功主路径 23 段、6027 条动态指令、2514 次对照访问；
名称表缺项对照另计 246 条、62 次。缺失对象从首次键比较开始另计 7 段、
1355 条、1119 次。合计 31 段，7628 条、3695 次。21G93 的执行字已按仓库
版本对照绑定到 21G101。执行使用软件 CPU、显式的缓存根叶和 zone、空闲锁组，
普通文件记录的内部标志取 0x8000。分段调用按 ABI 交接寄存器和局部栈数据。
磁盘与容器查找、跨叶续读、有扩展字段的 inode 仍待接入。
上一节的 9840 字节来自沿用旧普通文件现场的独立 ResourceFork 回放。

### 普通文件查找失败后的回收和返回

`apfs_inode_miss_check.py` 从 `apfs-inode-stock/absent/put` 的两份现场分别续跑。
目标指令回放与 C 各自沿用上一段内存。新段共 688 条动态指令和 185 次对照访问，
合并上节缺失分支后，从首次键比较至调用方共 2043 条、1304 次。

| 起点 → 终点 | 指令 / 访问 | 到达终点时的状态 |
| --- | ---: | --- |
| 819E554 → A742CBC | 257 / 61 | 空 vnode 的 iocount 与 hold 归零，加入失效队列头，队列长度由 0 变 1。临时节点仍在桶内。 |
| A742CBC → 85ECED0 | 184 / 60 | 桶 13 摘链，临时节点清除反向链接和 gate 指针，桶锁仍持有。 |
| 85ECED0 → A79C2D4 | 145 / 33 | 原有 32 字节 gate 清零，进入 CPU 0 的空闲槽，zone 累计分配及归还各 32 字节。APFS 仍为 9304。 |
| A79C2D4 → A708EEC | 102 / 31 | APFS 扣除 32 字节，余 9272，释放桶锁。调用方输出槽为空，X0 为 2，SP 和保存寄存器恢复。 |

公开参照为 xnu-10063.141.1 的 `bsd/vfs/vfs_subr.c:6378` 和 `:2537`，
分别对照最后一次 put 与失效队列头插。目标是 10063.142.1~1。
回放复用空 vnode 分配现场的队列和线程数据，补入空队列尾指针、释放描述符、
zone 203 页元数据与空闲槽。分配和释放描述符共用同一份统计。
本例为软件 CPU、单节点哈希桶、无等待者、无延迟工作。并发唤醒和后续复用待接。
运行 `python -B research/vm_upl_lifetime/apfs_inode_miss_check.py`，
分段输入、目标输出、C 输出与对照结果保存在 `apfs-inode-miss/`。

### 同一根叶上的普通 inode 与 ResourceFork

`apfs_mixed_leaf_check.py` 从普通扫描已取得的 1024 字节槽续跑。4 KiB 缓存根叶中，
对象号 0x12345 的普通记录位于索引 1，紧随其后是同一对象的命名流记录。
左右各有一个不同对象号的普通记录。两侧分别用目标指令与 C 执行查找、解码和返回。

扫描的下界键不带类型，落在索引 1，精确位为 0。解码 92 字节的 type 3 值后，
迭代器取出索引 2。第二次回调在 A7A0CF4 将上下文 +0x1c 写为 1，返回 2。
迭代器把这次返回转为成功，保留已分配的 inode。A79D80C 检查到该标记后跳过
A79D81C。对照没有同对象扩展属性的根叶，inode+0x98 从 0x100200000000
变为 0x100000000000，差值为第 33 位。

外层是否查询命名流还取决于普通记录 +0x30 的内部标志。两组输入在该字段
首次被 A79FD24 读取前分开，均经过同一解码、挂载、发布及普通查桶过程。

| 记录内标志 | 目标执行与 C 对照结果 |
| --- | --- |
| 0x8000 | 非创建请求在 A708D64 提前结束。外层返回 93（ENOATTR），输出槽为空，APFS 仍为 9728。直接从搜索入口查询同一页可读到命名流记录。 |
| 0x4000 | 外层查桶，申请第二个空 vnode，完成名称构造并再次查桶。沿用挂载时的树与页，实际比较两次，索引 2 精确命中。33 字节键对应 52 字节值。 |

第二个 vnode 的 VID 为 1041，两个 fsnode 的 zone 分配累计 864 字节。
普通扫描归还的 1024 字节槽在 8088FD0 交换两个本地缓存后再次分配，
累计分配 2048、已归还 1024。查树结束时读锁和根引用归零，源 inode 锁仍持有。
解码器将记录写入 96 字节槽，实际长度 95 字节。查询工作区和键已归还，
A70938C 收到记录指针，此时 APFS 记账为 11311 字节。

运行 `python -B research/vm_upl_lifetime/apfs_mixed_leaf_check.py`。
现场位于 `apfs-mixed-leaf/`。其中 `named/` 为独立搜索入口对照，
`first/absent-return/` 为 0x8000 的外层返回，`present/stream/` 为 0x4000 的命名流路径。
合计 78 段、18438 条动态指令、15792 次对照访问，含两种标志和独立对照。
缓存页、分配库存、补入的第二个 fsnode 槽和时间基准为显式软件输入。

### 混合根叶续接命名流挂载、返回和回查

从 A70938C 的两侧现场继续，命名流使用普通文件扫描归还后重新取得的 1024 字节槽。
格式化结果为 `NO-NAME/..namedfork/rsrc`。挂载队列和字符串缓存读取的正是该槽。
UBC、pager 和 VM object 分别沿用普通文件的分配器，显式为每组空缓存补入第二项，
由目标代码取出并记账。两个 vnode 有各自的 UBC、名称与 gate，共用卷和第 13 号桶。
旧现场中的两份 AB4D000 同值字在接入时合并；新建普通 vnode 时直接沿用已有字。

| 对象 | VID | UBC 大小 | 初次返回 → 查命名流 → 查普通文件时的 iocount |
| --- | ---: | ---: | --- |
| 普通文件 | 999999958 | 0 | 1 → 1 → 2 |
| ResourceFork | 1041 | 65539 | 1 → 2 → 2 |

两个调用帧都恢复了 X19–X30 与 SP，外层 errno 为 0。1024 字节槽累计分配和归还
各 2048 字节，指针归入交换后的空闲侧。95 字节记录所在的 96 字节槽也已清零归还。
APFS 记账为 10264 字节，其中普通文件挂载现场 9728，命名流新增 536。
从格式化参数选择到两次回查合计 26 段、6457 条动态指令、2510 次对照访问。

完整入口 `apfs_mixed_leaf_check.py` 会在 0x4000 分支继续构造命名流。
从上一恢复点开始可直接执行以下命令，输出位于 `apfs-mixed-resource/resource/`。

```sh
python -B research/vm_upl_lifetime/apfs_mixed_leaf_check.py \
    --resume-stream ../../sptm-boot-region-transition-live/apfs-mixed-leaf/present/stream \
    --output ../../sptm-boot-region-transition-live/apfs-mixed-resource
```

### 归还挂载中 vnode 的 I/O 引用

`apfs_mounted_put_check.py` 从上节 `ordinary/` 回查结束处开始，显式发起四次
`vnode_put`。使用同一挂载的两个 vnode 和现有线程，按相邻公开基线
`bsd/vfs/vfs_subr.c:410` 的初始化方式补入空闲队列、两个零计数与低水位。
软件池的 desiredvnodes 为 2，deadvnodes_low 为 0。

| 归还的引用 | 普通文件 iocount | 命名流 iocount | 空闲队列，从头到尾 |
| --- | ---: | ---: | --- |
| 普通文件回查 | 1 | 2 | 空 |
| 命名流回查 | 1 | 1 | 空 |
| 命名流首次取得 | 1 | 0 | 命名流 |
| 普通文件首次取得 | 0 | 0 | 命名流、普通文件 |

前两次从 819E678 扣减 iocount 后释放锁。最后一次引用走 819F45C 尾插，
freevnodes 与 reusablevnodes 都升到 2，deadvnodes 为 0。两者各保留 1 个 hold，
挂载队列、哈希、VID、UBC 与 APFS 余额仍可从原对象读取。
对照源位置为 `vfs_subr.c:2563`、`:5570`、`:6432`，目标回放为
`apfs-mounted-put/` 的 8 段、918 条动态指令与 204 次对照访问。

### 再次引用与空闲队列顺序

`apfs_vnode_reuse_check.py` 从上节 `ordinary-last/` 继续，使用挂载时取得的
VID 1041 和已有的 v_references=1，显式调用 24 轮 `vnode_getwithvid` 与
`vnode_put`。每侧从自己的上一轮输出继续，循环中由目标指令与对应 C 操作更新计数。

前 23 轮 v_references 递增至 24。每次取得时 iocount 由 0 升为 1，空闲队列长度
仍为 2，随后归还时已有的反向链接避免了重复插入。第 24 轮累计至第 25 次引用，
819E104 将 v_references 清零，819E840 持列表锁从队首摘除命名流，更新普通文件的
反向链接。freevnodes 和 reusablevnodes 各从 2 降到 1。随后的 put 将命名流插到队尾，
两项计数均回到 2，顺序改为普通文件、命名流。两项 iocount 都归零。

公开对照见 `vfs_subr.c:6733`、`:2586`。无竞争、未置脏标志、命名流位于队首
的现场 `apfs-vnode-reuse/` 共 72 段、8029 条
动态指令和 1544 次对照访问，最后一轮位于 `24-get/`、`24-put-lock/`、`24-put/`。

`--dirty-tail` 从同一初始队列给普通文件显式设置 VISDIRTY，依据
`bsd/sys/vnode_internal.h:311`。第 5 轮新增引用达到累计第 6 次，目标代码从
819EA2C 修正尾指针，摘除队尾的普通文件，随后 put 再将其加回队尾。
这两个阈值与相邻基线 `vfs_subr.c:6628` 一致。该对照使用显式标志，实际数据页
变脏、回写、等待者唤醒及回收仍待接入。`dirty-tail/` 另计 15 段、1811 条、
364 次对照访问。本节与前两节总计 121 段、17215 条动态指令、4622 次访问。

从上节命名流恢复点继续的命令如下。

```sh
python -B research/vm_upl_lifetime/apfs_mounted_put_check.py
python -B research/vm_upl_lifetime/apfs_vnode_reuse_check.py
python -B research/vm_upl_lifetime/apfs_vnode_reuse_check.py --dirty-tail
```

### 已达目标数量时，XNU 怎样处理两个已挂载节点

从 `apfs-vnode-reuse/24-put` 继续，普通文件在队首，命名流在队尾。
两个节点的挂载、UBC、哈希关系和各 1 个 hold 都来自前序结果。
本次显式发起下一次 A708DF4 请求。软件池的目标数量和当前数量均为 2，
RAGE 和异步队列初始为空。依据相邻公开版 xnu-10063.141.1 的
`bsd/vfs/vfs_subr.c` 第 2406、5353、5689、5894、5953 行对照实机版本指令。

| 输入 | 81A0EE4 选取及复查 | 请求暂止点 |
| --- | --- | --- |
| 原挂载标志 0xA04081 | 普通文件从自由链摘下，转入异步队列 | 80442F0 |
| 先对普通文件 getwithvid | 摘下后发现 iocount 为 1，归还临时 hold，重试并将命名流转入异步队列 | 80442F0 |
| 两者都先 getwithvid | 两次摘下后均拒绝，列表解锁，两个在用节点仍各有 1 个 I/O 引用 | 7FF83D8(1, 1000000) |
| 显式增加 MNT_LOCAL | 普通文件进入同步回收，设置 VL_TERMINATE，完成无竞争 drain，进入 vclean | APFS A74DF50 |
| 同上并给队首设 VISDIRTY | 转入异步队列 | 80442F0 |

复查关心当前 VID、usecount、iocount、链表归属和终止状态。
队首已有的累计引用值 1 允许回收。实际执行 get 后的在用引用触发重试。
普通可复用节点转入异步队列时，freevnodes 减 1，reusablevnodes 先减后加。
这里的挂载标志是回放输入，不能用来推断某台 iPad 的卷配置。

在显式 64 槽等待表中，8047C54 以异步队列地址为事件，选中第 55 号槽
（从 0 起算，字节偏移 0x528）。显式 DAIF=0x80，该槽为空。票据的两端
各推进 1，临时 hold 从 2 降回 1。调用方记录初始时间 1 秒 1 微秒，
在列表锁内递增 waited 和 wanted，进入 80442F0，四个参数为
`&dead_vnode_wanted, 1, 10000, 1000`。10 毫秒是请求的超时时间。
实际阻塞、清理线程执行以及有等待者的调度仍待实现。

### 从同步回收到 APFS 空文件 fsync 返回

同步对照显式使用空策略列表。每个执行方各自从
`vfs-vnode-ops-initialize` 的 8198400 写入取得 vnop_fsync_desc 的序号 25，
读取已挂载 vnode 的 v_op[25]。819FAC0 将描述符、普通文件 vnode、MNT_WAIT
和当前上下文构成的 32 字节实参块传给 A74DF50。

原始卷对象的 +0x2010 尚未初始化。在抢占深度为 0 的现场，802DCBC
进入 872D078 断言入口。另从同一派发现场显式调用 802D334，复用 APFS
组和属性初始化该锁，组内读写锁计数 6→7。卷创建时的自然调用方尚待定位。
接入 A7436D0 后，卷和 inode 先后取得共享锁。81979D8 读到 UBC+0x38
为空，清零错误输出，两个共享锁逆序释放，线程读写锁深度回到 0。
空文件 fsync 返回 0 到 819FAC4。此时 vnode 仍处于终止状态且 hold 为 2。
待接 818523C 的缓冲失效、后续回收及有待写数据的路径。

本轮压力分支含取用前置调用共 8 段，3832 条动态指令、866 次访问。
fsync 原现场、锁初始化、空文件返回共 3 段，456 条、68 次。比对原始执行词
和 C 的有序访问、可见内存、架构事件、调用参数与停止位置。原始执行词来自
21G93 与 21G101 已对齐的内核，运行环境为 WSL 软件 CPU。

```sh
python -B research/vm_upl_lifetime/apfs_vnode_pressure_check.py
python -B research/vm_upl_lifetime/apfs_fsync_check.py
```

## 从空文件 fsync 返回到 VM 对象回收

从 `apfs-fsync/empty-file` 的 819FAC4 继续。21G101 和 21G93 已对齐的
内核执行词是行为依据。公开的 xnu-10063.141.1 用于命名和核对调用次序，
目标内核版本为 10063.142.1~1。参见 bsd/vfs/vfs_subr.c:3098、3103、3149、
3169，bsd/vfs/vfs_bio.c:1686，bsd/kern/ubc_subr.c:1206、1784、2101，
osfmk/vm/vm_object.c:631、1238、1371、1915。

* 819F9AC 把 vnode 原标志 0xE004 保存在 vclean 栈上。原空文件两条
  缓冲链均空，buf_invalidateblks 收到 5，ubc_msync 收到 0xE，区间为空。
  单独以已挂载的 ResourceFork 调用 ubc_msync，65539 字节按 16 KiB
  页取整到 81920，空驻留队列下 paging 为 0→1→0，返回 0。
* 显式放入一个空闲干净缓冲时到 buf_brelse。延迟写对照取自原操作表的
  v_op[2]，81C5FE8 返回 ENOTSUP，复扫发现同一缓冲仍忙，进入 847121C。
  此处保存等待调用参数。统计采用 dirty-rescan，较早的 dirty 截点单独留存。
* vm_object_destroy 清 named、can_persist 并断开 pager 和 control。
  paging 或 activity 为 1 时均在对象锁内到 802EDE0。pager 引用从 2 减到 1
  时保留 UBC。最后一个引用触发 vnode 回调，清除 vnode+0x78，标志变成 0xC004。
* 原有分配样本的 UBC 地址低于所提供的 slab 下界，清零 256 字节后到
  8732A50。独立 stocked 对照在 vclean 前为 UBC、pager 显式提供 zone
  210、211、页元数据和空闲槽，继承原统计和缓存。两项分别归还 256、32
  字节。继续到 vm_object_reap 时缺少 AB5CFBC 的四字节计数。此时对象已置
  terminating，引用仍为 1，线程持有对象锁。
* 以显式初值 0 和对象 zone 212 继续回放。引用在 80E7C78 由 1 降到 0，
  锁组计数 2→1，第三个空闲槽收到 256 字节对象，vm_object_destroy 返回
  0 到 819FC04。命名流的 UBC、pager 和 VM 对象逐字节保留。三组 zone
  编号、元数据和计数初值是软件输入。原执行词和 C 分别继承各自的内存，
  比对有序访问、指定栈槽、可见内存、架构事件、停止点和已定义调用参数。

```sh
python -B research/vm_upl_lifetime/vnode_cleanup_check.py
python -B research/vm_upl_lifetime/vnode_cache_return_check.py
python -B research/vm_upl_lifetime/vnode_object_reap_check.py
python -B research/vm_upl_lifetime/apfs_reclaim_check.py
```

819FC04 之后，vnode+0xF0、+0xF8 均空。各端从 8198400 写出的操作序号
取 42，v_op[42] 指向 A746534。VNOP_RECLAIM 收到原 vnode 和上下文，
取回 mount、volume 和 fsnode，卷锁共享计数增至 1，A746694 以该 fsnode
调用 A79C3A8。此时 vnode 和 fsnode 仍互指。
上述四个入口共 13 段，3102 条动态指令、1045 次对照访问，含显式条件分支。

## 普通文件从 A79C3A8 到 vclean 返回

本次复用包含普通文件和 ResourceFork 的同一挂载队列。内核执行词、
两个独立输入及输出见 `20261215-apfs-reclaim-and-vclean-return.tar.gz`。
5 个入口共 17 段、3840 条动态指令、1526 次对照访问，合计包含不同输入的
共同前缀。以下地址均为内核基址相对偏移。

### 卷状态与分支

A79C3A8 在第 13 个哈希索引对应的独占锁下把 fsnode+0x2C 的位 1 置位，
取得 gate 后释放桶锁。A7CC3C8 先查 volume+0x138，零值时使用本卷，
再读取其 +0xC0 指向的卷头。继承现场的指针为零，A7CC3DC 在地址
0x108 缺少 8 字节。已有构造函数记录中 A7CB90C 从输入 +0x38 读取指针，
A7CBA88 将它写到卷对象 +0xC0。现有挂载样本的 container+0xC0 指向另一对象。
当时的 21G101 清单只记录了系统映像 090-92050-098.dmg。下文已补取原卷头。

| 显式卷头 +0x108 的值 | 原始执行与 C 的共同边界 |
| --- | --- |
| 0 | A7AC5C8，传入卷、普通文件节点、字符串地址 |
| 0x100 | 先独占节点锁，再到 A7E5B0C |
| 1 或 8 | 两条路径均在 A746CE0 读取 backing 间接对象 +0x4F4，缺 4 字节 |

后续采用显式 8，给 +0x4F4 赋 4096。空文件的 xfield 数为零，读取后跳过
大小比较。这两个输入及下述 zone 补充项都随各自的输入文件保留。

### 解除引用与归还顺序

1. A79C178 与查找失败时清理临时节点共用摘链代码。A79C24C 更新前驱
   指针，命名流成为桶内唯一节点。gate 释放时原样缺 7F6D9B0，补充
   释放描述符、页元数据及空闲槽的对照复用 zone 203，分配 64、归还 32。
2. 81A92E0 清 VNAMED_FSHASH。81D10C0 清 vnode 的 v_data，反向的
   fsnode+0x20 仍指向 vnode。此时桶锁和卷锁均已归还。
3. A79DF04 的跳转表项选中 A79DB98。普通文件清空扩展字段，销毁三把
   读写锁及一把互斥锁，锁组计数分别 7→4 和 2→1。原库存的指针低于
   slab 下界，清零后停在 8732A50。显式 zone 213 对照按分配器槽宽归还
   0x1B0 字节，A79DEE8 按对象长度扣除 0x1A8，VNOP_RECLAIM 返回 0 至
   819FD4C。两条分支都检查原桶地址及命名流节点的全部 432 字节。
4. 原现场在 802DC30 缺名称缓存锁。用 KC 的 AC72100→AC6A168 启动
   描述符调用 87303B4，随后 vnode_update_identity 清文件名。单引用时
   vfs_removename 将占用桶数从 2 减到 1，归还 32 字节条目。显式双引用
   对照保留一份引用，两个桶仍占用。命名流的名称指针和条目均保留。
5. 819FD6C 重新锁定 vnode，insmntque(vp,NULL) 移除挂载队列尾节点。
   W1=0 的 vnode_drop 保留 vnode 锁。mount 计数和普通节点 hold 各从
   2 减到 1，队列首尾均对应命名流。普通节点安装 dead_vnodeops 与
   dead_mountp，保留 VL_TERMINATE 并置 VL_DEAD，v_lflag=0x14。
   vclean 返回 819EDF0 时 v_type 仍为 VREG，外层回收继续处理。

公开调用次序见 xnu-10063.141.1 的 bsd/vfs/vfs_subr.c:3169、3174、7358，
bsd/vfs/vfs_cache.c:1112、1224、3499，标志见 bsd/sys/vnode_internal.h:262。
回放仍采用单处理器软件环境，保留各段显式输入、私有栈恢复和未支持停止点。

```sh
python -B research/vm_upl_lifetime/apfs_reclaim_unlink_check.py
python -B research/vm_upl_lifetime/apfs_reclaim_detach_check.py
python -B research/vm_upl_lifetime/apfs_reclaim_record_check.py
python -B research/vm_upl_lifetime/vnode_identity_purge_check.py
python -B research/vm_upl_lifetime/vnode_cleanup_return_check.py
```

### 从 vclean 返回到空节点复用

从上节两个执行端各自的 `vnode-cleanup-return/ordinary` 继续。C 以原调用约定
补回私有栈内仍要读取的寄存器、返回地址和创建参数，逐项与目标保存值核对。
内核使用已与 21G101 对齐的 21G93 指令。公开参考为 xnu-10063.141.1
的 bsd/vfs/vfs_subr.c:351、5420、5698、6843、6854。

| 现场 | 目标执行与 C 的结果 |
| --- | --- |
| 819EDF0 → 81A3CD0 | 列表锁内 VID 从 0x3B9AC9D6 加至 0x3B9AC9D7，类型改为 VBAD，清 VL_TERMINATE 和 owner。process_vp 返回时原地址仍持锁，hold=1，iocount=0。继承输入在 AB86AF0 缺 8 字节。 |
| 81A3CD0 → A708E00 | 用 KC 初值补复用计数。创建方取得一份 I/O 引用，释放 hold 和锁，向调用者 SP+0x38 写回原地址。池总数 2，普通空闲链只余命名流。显式 UINT32_MAX 对照回绕为 0。 |
| 等待标志 | 显式置位 VL_TERMWANT 后先清标志。缺全局队列表时停在 8047C74。给定空队列后，两个票号均由 0 变为 1，返回 819F180 并继续至 A708E00。 |
| 空节点查询 | 独立调用 vnode_getwithvid，旧 VID 和当前 VID 都在 819DFE4 检查 VBAD 后返回 ENOENT，跳过 819E0C4 的 VID 读取。iocount 保持 1。 |
| A708E00 → A708EEC | 从创建成功现场直接进入 APFS。分配槽为空，归还槽有 1 项。8088FDC 交换两组槽，取回原普通文件 fsnode，两个槽计数归零。zone 213 按 0x1B0 计分配，APFS 按 0x1A8 计对象，读写锁组计数 4→7，互斥锁组 1→2。原命名流 fsnode 的 432 字节逐字节保留。 |
| 再次归还和申请 | 从 A708E00 另起一次显式 vnode_put，再调 vnode_create_empty。另一路从 apfs-inode-miss/return 的 ENOENT 继续，按同侧原池补所需全局量。两路均摘除 dead_list 的唯一节点，修复尾指针，走 81A0FFC 直接返回候选，保留 VID 和池总数。 |

以上沿用显式卷标志 8、backing 字段 4096、软件 CPU 和分配器库存。空等待队列
未覆盖实际阻塞线程。A708EEC 时 vnode 与新建 fsnode 仍未相互绑定，原压力样本
X23 是调用占位值 0x114，名称处理需要接入真实的 APFS 上层调用帧。超过最小池
且允许释放的倒序选择停在 81A3B88。

```sh
python -B research/vm_upl_lifetime/apfs_vnode_recycle_check.py
python -B research/vm_upl_lifetime/apfs_recycled_fsnode_check.py
python -B research/vm_upl_lifetime/apfs_dead_vnode_check.py
```

### APFS 资源叉调用帧与空节点再取

从已挂载的普通文件进入 A758170，X19 取自该 vnode 的 v_data。A758174 读回
fsnode+0x20 的 vnode，A758178 取内核字面量 799BA38，A758180 以调用方
SP+0x20 为输出。A709A0C 的两次 inode 查询使用下一层栈帧将覆盖的 48 字节。
连续执行保留这两组保存与恢复。A708CC0 将名称指针保存至 X23，strlen 从
799BA30 对齐读取，名称连同终止字节共 23 字节。输出槽在本次回放为 9603F30。

| 输入与入口 | 目标执行与 C 的共同结果 |
| --- | --- |
| 已有命名流 | A708F4C 命中后取得一份 I/O 引用，输出为原命名流 vnode。 |
| 同一挂载，显式归还第二个空 vnode | A708DF4 从 dead_list 再取该节点，VID 保持 1041。建立 type 4 名称字段后再次查桶，到 A7090B4。 |
| 分段续接查树、解码、挂载与返回 | 源 inode 和资源叉共用对象号 0x12345。命名流 vnode 与 fsnode 双向绑定，UBC 大小 65539，挂载计数 2，APFS 记账 10264。 |
| 从刚发布的结果再次进入 | 881 条指令后回到 A758194，iocount 从 1 增至 2，沿用原 UBC，未再申请 vnode。 |
| 普通 inode 内部标志 0x8000 | 225 条指令后返回 ENOATTR（93），输出槽清零，跳过查桶。 |

`apfs_resource_lookup_reference` 单次执行命中、ENOATTR 或未命中到 A708DF4。
`apfs_resource_construct_reference` 在同一总线上继续未命中路径。连续执行 2335 条
指令到 A7090B4，核对 X0、X19–X30、SP、保存区、两个对象、名称与记账。
此后的查询键和缓存树已经连通，详见下节。运行入口为
`python -B research/vm_upl_lifetime/apfs_resource_caller_check.py`。

本组使用已对齐的 21G93 内核和混合根叶软件现场，显式给定 A758170 入口、
初始空节点归还、分配库存及上下文。更早的 A758054 需要卷的 +0x1EF0 和
+0x1F00，当前现场均为零。原始返回在 A7CC3DC 读取地址 0x108 时缺 8 字节，
显式提供卷头字段 8 后返回 A758194。该路径保留普通源文件，复用第二个空节点。
上一节压力样本中已脱离挂载的普通文件仍缺上层创建请求。

### 资源叉查询键与缓存树

`apfs_resource_key_reference` 从 A758170 进入，接续 A7090B4 的 1024 字节
临时区分配。沿用普通文件先前归还的槽位，保存源 inode 锁、输出地址和两层
调用栈。在 48 字节分配槽中申请 47 字节，写入类型 4、对象号 0x12345、
长度 23 和含末尾零的 `com.apple.ResourceFork`。到 A79E804 时 APFS 计费
从 9728 增至 11263，源锁持有者为 0x1234，线程嵌套计数为 1。

`apfs_resource_tree_reference` 在同一次 C 调用中接着分配 0x1220 字节
查询区，执行清零，打包成 8 字节类型与对象号、2 字节长度和 23 字节名称。
打包后键长 33，值容量 0xEE0。A79E8A0 时 X21 指向工作区，X25 指向值区，
X26 持有缓存树根，引用字从 0 增至 1<<40，APFS 计费为 15903。
后续根锁、叶记录读取和发布已接到同一总线，见下节。

| C 单次调用终点 | 原指令回放 | 对齐的可见访存 |
| --- | ---: | ---: |
| A79E804 | 3242 | 952 |
| A79E8A0 | 3242 + 1276 | 6159 |

第二行包含第一行。清零执行器直接从入口运行时，第 37 条在 81CFF50 读到
不同表示的 vnode 指针。因此原指令侧在 A79E804 交接，从首段原指令的
寄存器、向量、条件码和内存续跑，仅补充未覆盖的查询区库存与表项。
使用显式 DCZID_EL0=4 的软件配置，共执行 71 次 DC ZVA。C 侧全程使用
同一总线，从初始输入自行生成中间状态。比较有序可见访存、架构事件、
X0、X19–X30、SP、两层保存区和工作区，并与此前分段原指令结果核对。
库存、普通上下文和缓存树来自软件现场，机器码取自 21G93 的对照内核。

复现使用前一归档 `20261217-apfs-resource-caller-and-reissue.tar.gz` 中的
`continuous/constructed` 输入，在分析环境中执行
`python -B research/vm_upl_lifetime/apfs_resource_caller_check.py --cases key-joined tree-joined`。
回放分别保存在 `apfs-resource-key/joined` 和 `apfs-resource-key/tree`。

### 混合根叶读取、解码与构造器交接

`apfs_resource_record_reference` 从 A758170 进入，保留外层查询的寄存器，
在 A79E8A0 获取根读锁并增加一次引用。四条记录的混合根叶经过两次比较，
在索引 2 命中。命中位和索引在 A7D9E3C、A7D9E24 写入时检查，搜索栈在
解码时已被复用。工作区中的 33 字节键对应 52 字节值，其中 4 字节为头，
48 字节为数据流描述。释放根锁并回写源 inode 的查询提示后，引用字依次为
`1<<40`、`2<<40`、`1<<40`、线程号、0。解码器把 24 字节头、23 字节
名称和 48 字节描述写进独立的 96 字节槽，按 95 字节计费。

`apfs_resource_publish_reference` 继续归还 4640 字节查询区和 48 字节键槽。
到 A70938C 时两个槽均清零，APFS 计费从 15998 降到 11311，源锁仍由原线程
持有。两次函数返回从当前栈恢复六对寄存器，X27 和构造器 FP−0x68 指向
同一条记录。分配器的空闲槽、元数据与范围在 C 入口给定。原指令续跑时
检查新增库存与入口一致，且前段从未读写过这些变化的字节。

| 单次 C 调用终点 | 原指令累计条数 | 可见访存累计次数 |
| --- | ---: | ---: |
| A79E92C 解码结束 | 6544 | 6513 |
| A70938C 构造器取得记录 | 7222 | 11173 |

两行有重叠。原指令分四段回放，依次执行 3242、1276、2026、678 条。
比较覆盖有序可见访存、指定栈读写、架构事件及交接寄存器。软件现场使用
混合根叶和显式库存，原指令来自与 21G101 执行字已对齐的 21G93 内核。

`vnode-handoff` 从双方各自恢复的 A70938C 帧继续。选择名称、格式化、
构造参数、初始化 vnode 分别执行 18、936、71、62 条原指令。格式化结果为
`NO-NAME/..namedfork/rsrc`，81A3FA0 的 vnode.v_data 指向新 fsnode，
线程锁计数为 2。这组早期回放按函数分段。构造入口现名
`apfs_resource_construct_reference`，原 `apfs_resource_name_reference`
专用于 snprintf，二者可一起链接。

复现依赖 `20261217-apfs-resource-key-joined.tar.gz` 及前序归档。
运行 `python -B research/vm_upl_lifetime/apfs_resource_caller_check.py --cases record-joined publish-joined vnode-handoff`。
结果位于 `apfs-resource-record/{record,publish,constructor}`。

## 从资源叉调用点连续执行到流大小更新

混合叶样本从 A758170 调用一次 C，沿用同一份寄存器、栈和内存。
下表按停止地址列累计值。原指令侧为适配格式化和分配器分段续跑，
最后一行共七段。沿用前缀时检查新增库存与前缀的访存范围无交集。

| 停止地址 | 原指令 | 可见访存 | 到达时的状态 |
|---|---:|---:|---|
| 81A3FA0 | 8309 | 11542 | 格式化得到 24 字节名称，v_data 指向新 fsnode，持锁数 2 |
| 8189944 | 9582 | 11912 | 同一挂载有两个 vnode，各自持有独立的 UBC、pager 和 VM object |
| A709694 | 10528 | 12140 | 两个 32 字节槽依次供名称扩展字段和 VFS 名称缓存使用，vnode 与 fsnode 已互绑 |
| A79BE7C | 11225 | 12300 | 扩展字段区从 24 增至 64 字节，旧槽清零回收，桶号 13 |

type 4 字段保存 `com.apple.ResourceFork`，type 8 流描述从偏移 24 开始，
共 40 字节。流号为 `0x13579`，fsnode 的两处大小与 UBC 大小均为 65539。
这里已计算出桶号，插入和解锁见后续阶段。挂载、混合叶与分配器库存由离线样本提供。

恢复 `20261217-apfs-resource-record.tar.gz` 及前序依赖后，在仓库根目录按顺序运行

```sh
python -B research/vm_upl_lifetime/apfs_resource_initialize_check.py
python -B research/vm_upl_lifetime/apfs_resource_initialize_check.py --mount
python -B research/vm_upl_lifetime/apfs_resource_link_check.py
python -B research/vm_upl_lifetime/apfs_resource_link_check.py --stream
```

归档 `20261217-apfs-resource-initialize-link.tar.gz` 包含以上两组回放，
终点数据见 `apfs-resource-link/size/{checks,handoff}.json`。

## 完成登记并返回调用方

`apfs_resource_complete_reference` 接受 A758170 的寄存器、栈和总线。
首次查询以混合叶和预置库存为输入，原指令侧从入口重放八段，每段直接继承上一段的现场。
C 侧一次调用完成。再次查询从各自上次返回的寄存器和内存重新进入 A758170。

| 场景 | 原指令 | 可见访存 | 结果 |
|---|---:|---:|---|
| 首次建立资源叉 | 12625 | 13516 | A758194 返回 0，输出槽指向新 vnode |
| 相同入口重查 | 881 | 208 | A758194 返回 0，VID 1041，iocount 从 1 到 2 |
| 重查时恢复原有空卷头指针 | 861 | 197 | A7CC3DC 读地址 0x108 的 8 字节时缺输入 |

桶 13 插入新节点后，源节点排在其后，反向链接指向新节点的 next 槽。
两者分别拥有 32 字节 gate。新节点的标志由 10 变为 8，gate 所有者清空。
源 inode 计数加一，线程持锁数降到零。1024 字节临时区及 95 字节记录占用的
96 字节槽都已清零并归还。构造器、查找函数及外层包装函数从实存栈恢复，
调用方 SP、X19 至 X29 与入口一致，X30 指向 A758194。
再次命中沿用已有 UBC、vnode 和挂载队列，APFS 与 I/O 字节记账均未增长。

成功组显式提供卷对象 +0xc0 的指针，并将其指向的结构 +0x108 设为 8。
空指针对照在取得 vnode 引用后停下，保留已增加的 iocount。这组分配库存、
混合叶和卷头取值来自离线样本。

先恢复 `20261217-apfs-resource-initialize-link.tar.gz` 及前序依赖，再运行

```sh
python -B research/vm_upl_lifetime/apfs_resource_link_check.py --complete
python -B research/vm_upl_lifetime/apfs_resource_link_check.py --repeat
```

`20261217-apfs-resource-complete.tar.gz` 保存 `apfs-resource-complete` 下的
`return`、`repeat`、`repeat-inherited` 输入、回放与结果。

## 21G101 恢复镜像的系统卷

四种 M4 iPad Pro 对应的 BuildIdentity 都以 `090-92050-098.dmg` 为 OS。
`research/recovery/apfs_system_volume.py` 读取 538331 字节的 ZIP 局部头、
UDIF 尾部、块表与压缩区段。它从 Apple_APFS 分区解析 NXSB、活动检查点、
物理对象映射和固定键值叶节点，逐块检查 APFS 校验和。事务 423 的卷 OID
`0x402` 指向物理块 `0x10001`，卷名为 `DawnG21G101.J717J718J720J721OS`。
卷头的 `apfs_incompatible_features`（+0x38）为 8，`apfs_fs_flags`（+0x108）
为 1。字段定义见 [Apple File System Reference 第 52、57、61–62 页](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)。
这个样本属于恢复包中的系统映像，设备运行中的数据卷另需采样。

新卷初始化器 A7CBEAC 只设置部分字段。19 条原指令写出的五个树类型与系统卷一致，
预填在 +0x108 的字节保留。移除常量表后，两侧在 A7CBEC8 停止并保留前四次写入。
已有卷走 A7CB8F0。A7CB90C 从输入 +0x38 读出整个 APSB 的指针，检查树类型，
分配 2048、128、512、8、8 字节，合计计费 2704。A7CBA88 发布指针到卷 +0xc0。
到 A7CBA98 时对齐 1298 条原指令、507 次可见访存。

| 接入点 | 原指令 | 可见访存 | 状态 |
|---|---:|---:|---|
| A7CB8F0 至 A7CBD9C，单次 C | 2124 | 859 | 含后段的 21 把互斥锁、13 把读写锁和 1 把自旋锁 |
| 空文件 VNOP_FSYNC | 380 | 52 | 使用构造器生成的卷 +0x2010 读写锁，返回 0，持锁数归零 |
| 资源叉首次创建 | 12626 | 13516 | A758194 返回 0，流大小 65539 |
| 资源叉缓存命中 | 882 | 208 | 引用计数 1→2，沿用原 UBC |
| 普通文件回收 | 272 | 61 | A746CE0 缺设备对象 +0x4f4 的 4 字节 |

查询与回收分别继承对应执行侧的 +0x38、+0xc0 和完整 APSB。A7CC3DC 读到 1，
A7CC3F8 转到 A7CC414 返回类别 0。旧样本 8 走 A7CC40C 返回类别 2，
两者都进入 A709AD8。混合叶、挂载队列、CPU 和有限堆库存仍由样本提供。
卷初始化与 fsync 之间按对象传递状态，保留挂载后填入的字段和锁组计数。
卷构造器 A7CBD9C 后的时间初始化、设备名格式化与最后返回见下文“卷构造器返回与卷级对象映射”。

默认设备操作表 7F64FF0 的前两项为 A6FA598 和 A6FA498。调用号
`0x40046418`、`0x40086419` 对应公开基线 `bsd/sys/disk.h:198–199`
的 DKIOCGETBLOCKSIZE、DKIOCGETBLOCKCOUNT。A6FA778 将首个回调结果写到
设备 +0x4f4。设备回调值与 NXSB 块大小有不同来源。

恢复 `20261217-apfs-system-volume.tar.gz` 及其依赖后，从仓库根目录运行。
缺失的压缩段可由首条命令加 `--fetch` 从苹果 CDN 读取。

```sh
python -B research/recovery/apfs_system_volume.py
V=research/vm_upl_lifetime
R=../../sptm-boot-region-transition-live
python -B "$V/apfs_volume_header_check.py"
python -B "$V/apfs_volume_construct_check.py" --header "$R/apfs-volume-image/21G101-APSB.bin"
python -B "$V/apfs_volume_locks_check.py"
python -B "$V/apfs_volume_sync_check.py"
python -B "$V/apfs_resource_link_check.py" --image
python -B "$V/apfs_reclaim_unlink_check.py" --cases image --output "$R/apfs-reclaim-image"
```

### 设备块大小与回收

默认回调在普通块设备上创建 VFS 上下文，经 VNOP_IOCTL 和 spec_ioctl
读 IOMedia 的活动 minor 表项，释放上下文，向设备 +0x4f4、+0x4f0
写入逻辑块大小。512、4096 是两个软件媒体输入，各执行 514 条原指令。
非活动表项返回 9，330 条后停在 APFS 日志入口，回退值尚未发布。

两种新回收样本都沿用实际系统 APSB。每侧用自己的发布记录核对设备、
vnode 和写入指令，再把两个字段带入各自的回收现场。A746CE0 读到
对应值，空文件跳过数据流阈值比较，各执行 593 条至锁对象释放入口。
媒体注册表仍是外部输入，实际设备的块大小待定。

```sh
python -B "$V/apfs_device_context_check.py"
python -B "$V/apfs_device_dispatch_check.py"
python -B "$V/apfs_device_geometry_check.py"
python -B "$V/apfs_reclaim_unlink_check.py" --cases blocksize-512 blocksize-4096 \
  --output "$R/apfs-device-geometry/reclaim"
```

### 设备块计数

`apfs_device_count_check.py` 接续上面的两份设备现场，从 A6FA780 执行
默认回调 A6FA498。IOMedia 的 getSize 读取容量，驱动按逻辑块大小
做无符号整数除法，A6FA794 写入设备 +0x510，停在 A6FA798。
软件容量 4,295,041,861 字节分别得到 8,388,753 个 512 字节块和
1,048,594 个 4,096 字节块。两个正常样本、零容量及最大无符号容量
各执行 530 条。缺失媒体指针或容量字段时，原指令与 C 在同一读取处
停下。真实媒体映射和容量来源仍待接入。

```sh
python -B research/vm_upl_lifetime/apfs_device_count_check.py
```

### 设备属性与 IORegistry

第三回调从 A6FA798 进入 A6FA150。512 和 4096 字节两种现场都执行
406 条到首次读取 gIOServicePlane。单独的可写查询分别从 IOMedia
读取 0 和 1 并正常返回。特性和固态介质查询都依赖注册表。

服务平面分三个入口对照，分别构造五个键、填充对象和发布全局指针。
符号对象、对象初始化成功和工厂返回值由样本提供，注册锁及登记过程
仍待接入。两份特性现场和一份固态介质现场用各自发布的对象继续
43 条，分别携带 IOStorageFeatures 和 Device Characteristics，选项为 3。
到达 85C191C 的 OSSymbol 入口。

后续在有限的符号池和分配器库存中，两个实际属性名经哈希查找、
字符串比较和保留操作后进入本地字典。OSDictionary 构造 199 条、
初始化 207 条。三个查询各继续 134 条，空字典返回空，释放锁后
符号引用数从 2 回到 1。介质与字典的关联由样本提供。递归查询在
802711C 读取迭代器的分配区，父节点及设备四个字段仍待接入。

```sh
python -B research/vm_upl_lifetime/apfs_device_limits_check.py
python -B research/vm_upl_lifetime/apfs_plane_check.py
python -B research/vm_upl_lifetime/apfs_property_check.py
python -B research/vm_upl_lifetime/apfs_symbol_check.py
python -B research/vm_upl_lifetime/apfs_dictionary_check.py
```

### 从 IOMedia 初始化到 APFS 的可写性结果

目标为 J717AP、iPadOS 17.6.1 21G101，执行使用已对齐的 21G93 KC 指令。
下列地址均省略基址 `0xfffffe0000000000`。苹果的
[macOS 14.6 发行树](https://github.com/apple-oss-distributions/distribution-macOS/tree/19f03746a6c6bc6fe315423d41fb53e040b8f368)
固定了 IOStorageFamily 的公开对照版本。字段语义可对照
[IOMedia::init](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMedia.cpp#L1250-L1318)、
[isWritable](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMedia.cpp#L1192-L1199)
和 [BSD 客户端](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L1519-L1527)。
偏移、寄存器和控制流取自 iPad 内核。

* A159AD0 进入初始化。扩展对象为空时停在 A159B74 的分配调用前，已有扩展但
  `_openClients` 为空时停在 A159BAC 的父类初始化路径。重新初始化按基址、
  大小、首选块长、可写性顺序比较。几何相同且旧可写性缺失时停在 A159B48。
* 软件对象把首选块长从 4096 改为 512，比较在块长处短路。两种 X6 各执行
  40 条，写出属性、整盘标志、可写性、块长、基址和大小。A159BF0 将 X6
  经 W28 写入 `IOMedia+0x9d`。在 A159BFC 保存字段，后续初始化尚未执行。
* 各自把这六个字段接回同侧的驱动检查点。A15997C 取一字节，A15E160
  写四字节到 APFS 回调帧 `SP+0x28`。两组各 43 条、29 次有序访存，
  `errno` 都是 0，输出分别是 0 和 1。A6FA28C 判断查询是否成功，
  A6FA344 准备发出 `DKIOCISSOLIDSTATE`，其结果使用独立的 `SP+0x24`。
  保留原现场时仍在 A15997C 缺一字节，物理介质的 X6 来源未知。

```sh
python -B research/vm_upl_lifetime/apfs_media_writable_check.py
```

### 固态介质查询与父节点

[公开 IOStorageFamily 的 DKIOCISSOLIDSTATE 分支](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L2147-L2170)
先查 `Device Characteristics`，得到字典才继续取 `Medium Type`。
本次复用已构造的同侧 OSSymbol，加入符号池的第 6 号槽。原有的
`IOStorageFeatures` 留在第 4 号槽。两份回调现场均从 A6FA344 经 VNOP、
specfs 和 IOMedia 访问本地及父节点，执行 3575 条后在 85F7970 读取
父节点 `+0x18` 时缺 8 字节。此时固态介质查询尚未写结果。

独立的软件分支在现有堆上构造并初始化空 OSDictionary，分别执行
199、207 条。把这个新字典关联到父节点，在暂停处续行 2313 条至
A6FA348，符号引用计数恢复为 1。A15DE4C 将 `SP+0x24` 写成 0，
可写性和特性字保持各自原值。该结果对应缺少设备特性属性的对象图。
含有介质类型字符串的属性分支仍待验证。

```sh
python -B research/vm_upl_lifetime/apfs_media_solidstate_check.py
```

### 设备号与服务匹配

从 A6FA348 的两个成功返回点继续，各经 30 条进入 861F5C8。
`vnode_specrdev` 读取现有 VBLK 的 `specinfo`，设备号为软件输入
`0x01000000`，服务类名为 KC 字符串 `IOMedia`。符号查找再执行 242 条，
在 85C1998 首缺运行时的 `startup_phase`。公开 XNU 10063.141.1 对照位置为
`bsd/vfs/kpi_vfs.c:1833`、`iokit/Kernel/IOService.cpp:6702–6752`、
`libkern/c++/OSSymbol.cpp:438–493`。

`osfmk/kern/startup.c:215,419` 和 `startup.h:58–80` 界定了阶段变量的
生命周期。以两个明确的调度器尾部输入执行 8730D08 的写入，各自独立续行。

| 调度器输入 | 目标执行 |
|---|---|
| EARLY_BOOT，16 | 7 条后需要 OSSymbol 元类指针。独立执行 85C03C4 起的 7 条发布指令，恢复 13 条至 85BFEA0，缺分配区指针。 |
| LOCKDOWN，0xffffffff | 7 条后在 8726990 的调用入口保存现场。 |

早期分支另接单 CPU 软件分配区。元素规格 32 字节来自 85C03BC 的实参。
各执行 94 条，库存从 8 个变为 7 个，85BFEE0 读到尚缺的实例计数。
分别保存这个现场，再以对象图中已有的两个符号作为软件实例数，4 条后
计数为 3，新对象引用计数为 1，返回到 85C1A18。

随后每组运行 18 条，在 8026C78 读取数据堆头时缺 2 字节。单独提供
散列值为 0、起始区号为 640 的软件数据堆。首个规格的 16 字节取自
内核的分配大小表。恢复 195 条，申请 8 字节，复制 7 个字符，
独立缓冲区内容为 `IOMedia\0`，对象中的长度为 8。

| 插入阶段 | 每组原指令 | 可观察状态 |
|---|---:|---|
| 进入 `insertSymbol` | 53 | 置位 Hashed，原有 8 个桶均未变化，85C0C24 缺锁状态。 |
| 提供空闲锁 | 65 | 当前线程持有锁，选中第 0 桶，85C0DCC 缺池计数。 |
| 按已有两条单元素链提供计数 2，扩容标志为 0 | 43 | 先写计数 3，再写对象链指针和第 0 桶，释放锁。861F5E4 收到相同对象。 |

原现场的启动阶段、符号分配区、数据堆和锁计数缺口分别保留。

```sh
python -B research/vm_upl_lifetime/apfs_media_service_check.py
python -B research/vm_upl_lifetime/apfs_service_symbol_check.py
python -B research/vm_upl_lifetime/apfs_service_string_check.py
python -B research/vm_upl_lifetime/apfs_service_intern_check.py
```

### 匹配字典中的类名

从 861F5E4 恢复，两组都经 87 条执行 `OSSymbol::withString`，
保留原符号。861F6AC 首缺字典元类指针。858A2E4 的独立 7 条写入
指针后，构造字典执行 323 条至 8088EE4，缺默认堆的 601 区缓存。
提供该软件库存，再执行 115 条，得到容量 2 的新字典，停在 861F600。

此时还缺 `gIOProviderClassKey`。在同一符号池上从 861A2E4
执行 671 条初始化指令，861A2F4 发布该键。八桶软件池的第 0 桶此时
依次指向 `IOProviderClass` 和原有的 `IOMedia`。恢复匹配函数后执行
327 条，858884C 写键，85888CC 写值，858893C 发布元素个数。
A71D8C0 得到一项字典，值指针仍指向本次生成的同一对象。
对应公开源码为 `IOService.cpp:458,6702–6752`、`OSSymbol.cpp:244,424`
和 `IOKitKeys.h:89`。

```sh
python -B research/vm_upl_lifetime/apfs_service_dictionary_check.py
```

### 从设备号到全局类表

APFS 从 `0x01000000` 拆出主设备号 1、次设备号 0。两组软件现场
均在 A71D8C0 继续，先运行 465 条抵达 OSNumber 元类读取。派生指针
发布 7 条，恢复 14 条到 85B7584 的专用分配区读取。选择通用堆的
独立软件分支后，执行 2654 条生成两个 32 位 OSNumber 并写入第二张
字典。另在同一符号池上运行 643 条发布 `gIOPropertyMatchKey`，
再经 257 条将两层字典交给 861ED24。下面的值由内存中的字典项解码。

```json
{"IOProviderClass":"IOMedia","IOPropertyMatch":{"BSD Major":1,"BSD Minor":0}}
```

| 调用与状态 | KC 实际路径 | 公开 XNU 10063.141.1 对照 |
|---|---|---|
| 设备匹配 | 861ED24 调用 copyMatchingService；首缺 861ED40 读取的通知锁 | `IOService.cpp:6196`、`OSNumber.cpp:57,85` |
| 通知锁 | 861AC8C 调用分配器，85EDF38 缺 IOLockGroup。软件静态组及 40 字节类型描述符对应的库存使原构造器发布递归锁 | `IOLocks.cpp:178,199`、`IOService.cpp:614` |
| 服务筛选 | 8610550 收到原字典和 4、1，45 条读回 IOMedia 符号。861A524 的 575 条产生另一符号 IOResources，随后走普通类名查找 | `IOService.cpp:505,6056–6087` |
| 类型关系 | 独立构造器从 85C03A4 执行 28 条，只把 857D8B8 写出的父类字段接回 OSSymbol | `OSMetaClass.cpp` 构造器、`OSSymbol.cpp:424` |
| 类表锁 | 85B9A60 起执行 19 条，802760C 首缺分配描述符。单独提供每元素 16 字节的库存后，324 条创建并发布三把锁。查询恢复 8 条至 857F634，缺类表指针 | `OSMetaClass.cpp:340–342,1157–1179` |

在这条路径中，类表锁、停滞类锁和实例锁分别在 85B9A78、85B9A84、
85B9A90 发布。组内互斥锁总数从 1 增到 4，通知锁和类表锁由同一线程
持有。观察点保留两边各自的 RAM、寄存器和待恢复指令。

```sh
python -B research/vm_upl_lifetime/apfs_service_device_check.py
python -B research/vm_upl_lifetime/apfs_service_lookup_check.py
python -B research/vm_upl_lifetime/apfs_service_instances_check.py
python -B research/vm_upl_lifetime/apfs_class_locks_check.py
python -B research/vm_upl_lifetime/apfs_class_directory_check.py
python -B research/vm_upl_lifetime/apfs_service_miss_check.py
python -B research/vm_upl_lifetime/apfs_limits_publish_check.py
```

### 空类表分支与设备字段发布

原查询保留在 857F634。独立运行 `postModLoad` 的初次构造片段，
用它新建且尚未登记类的表走一次未命中分支。运行中 iPad 的类、实例
和媒体属性仍需独立输入。对照 `OSMetaClass.cpp:839,916,1157–1179`。

* 857E988 起各 334 条进入 640 字节请求。普通堆采用 `kalloc_init`
  写到 AC14AB8 的 22 个 32 位档位，见 `typed_heap/data_heap_init.c`
  和 `osfmk/kern/kalloc.h:333–366`。第 10 档是 768 字节，先前用的
  29 项固定类型表在此处是 256。再执行 306 条，857EA10 发布类表，
  容量 48，排序开启，条目数 0。查找再用 35 条解开类表锁。
* 861A5B0 起的 784 条发布 `IOCompatibilityMatch`，消费 72 条后
  A71DA3C 收到空服务，通知锁的持有者和深度已清零。
  858981C 使用单独的释放描述符 7AEF500，统计选择沿用软件通用堆。
  析构共 3002 条。按入表的原地址逐项核对，32 字节区收回两个数字、
  两个条目数组，48 字节区收回内外字典。再执行 178 条返回调用方。

| A6FA7C0 后的写入 | 调用方来源 | 只读样本 | 可写样本 |
|---|---|---:|---:|
| A6FA7C4 → 设备 +4F8 | FP−54，特性字 | 0 | 0 |
| A6FA7C8 → 设备 +4FC | FP−58，可写 | 0 | 1 |
| A6FA7D0 → 设备 +500 | FP−5C，空服务分支的 W24 | 0 | 0 |
| A6FA7D8 → 设备 +504 | SP+5C，固态查询值 | 0 | 0 |

`apfs_device_limits_publish` 手写实现四次发布和紧随的三个分支。
只读路径 10 条到 A6FA960。可写且特性位 4 清零时 28 条到 85ED478，
请求为 32 位块大小左移两位后与 16384 取大。独立控制还覆盖了
可写且该位置位时对 +4F0 向下按 16 对齐的路径、等于和超过下限、
最后一项读取缺失。比较包含每次栈访问、对象写入、寄存器和停点。

### 缓冲区、设备锁和控制器属性

可写样本从 85ED478 进入数据堆。原始的设备几何样本从构造函数中段
开始，X25 仍是占位值。另从 A6FA6A0 执行 3+1 条，得到计数器地址
AE14DE0 和对象大小 0x568。这里用无路径分配、计数从零开始的软件
样本。原循环把两个不同的 16384 字节地址写到 +68、+90，长度写到
+78、+A0。IOKit 与 APFS 各自的计数增量均为 32768。只读样本直接
进入设备锁初始化。两者都接入同侧 `apfs-volume-sync/construct` 的
锁组和属性，66 条创建一把读写锁和两把互斥锁，已计数的互斥锁从
24 变为 26，读写锁从 19 变为 20。

默认回调表 7F64FF0 的 +50 项指向 A6F866C。W1 的 0x40046456
对应公开 XNU 10063.141.1 `bsd/sys/disk.h:279` 的
`DKIOCGETENCRYPTIONTYPE`。原上下文复用后进入 VNOP_IOCTL，
通过 specfs 和 IOMedia 的分发表第 14 项取 `Controller Characteristics`。
空注册表分支在 A15DF34 显式写零，A6F8708 复制到调用方，状态为
成功。A6FA9C0 将该值写到 +508。独立 C 控制验证调用成功时保留
非零值、失败时清零，并验证无论结果如何都先读取输出槽。
这些数据来自软件注册表，实际 iPad 的该项属性仍未知。

这轮同时修正了两处软件库存配置。

* 数据堆从 640 开始共 22 档，通知锁和类表锁分别位于 670、671。
  名称需要 27 字节，实际进入 641 区的 32 字节档。
* `OSSymbol.cpp:400,593–635` 的延迟回收由 85C03E0 开始的
  `zone_enable_smr` 配置。单 CPU 样本下缓存 +30 为域、+38 为
  回收回调。分配端耗尽时，原指令进入 `zalloc_cached_import`
  （`osfmk/kern/zalloc.c:6649`）。独立的部分占用页有 512 个
  32 字节槽，第 0 槽已占用。493 条从位图取第 1 至 8 槽，剩余
  503 槽，延迟释放队列中的四个对象保持原顺序。尚未执行宽限期
  结束后的批量回收。

```sh
python -B research/vm_upl_lifetime/apfs_device_buffers_check.py
python -B research/vm_upl_lifetime/apfs_device_locks_check.py
python -B research/vm_upl_lifetime/apfs_device_property_check.py
python -B research/vm_upl_lifetime/apfs_device_property_model_check.py
```

## 设备对象返回与块单位换算

A7EB034 的空可选参数路径经 A7EB124 进入设备构造。软件平台字节 +13 的
位 2 置位。分配对象长 0x568，传出槽是调用方 FP−0xF8。描述符 +10 的
路径为空时 A6FA738 将设备 +560 清零。把前段已执行的字段移入清零对象，
构造器计费只算一次。两组沿用各自原有的栈与回调结果。

* A6FA9C4 后进入 dev_init 日志。首次缺时钟，原指令与 C 在 27 条后
  同停 85CC6FC。单 CPU 样本采用 24 MHz 软件时间、初始消息环和未配置
  的视频控制台。两次输出各 14491、16229 条，消息环内读回的时间相差
  1 微秒。第 303 行打印属性值 0 和编译时间，第 306 行打印 512、
  8388753、features 0 及 internal。字段来自软件媒体与空注册表。
* A6FAB28 把 X19 写到 X20 指向的栈槽。退栈 0xD0 后，A7EB2F0 从该槽
  读回 X24。手写 C 对比原指令的寄存器、读写顺序及内存。正常各 35 条，
  设备 +4F0 保留 512，+4F4 变为 4096，+510 变为 1048594。X27 仍为
  4295041536 字节，整块换算余 512 字节。下一次申请大小为 4096。
* 块宽 4096、8192 的对照均跳过改写。3000 和 0 转 A7EB444。省去
  块数时停 A7EB310，传出槽及上游写入保留。两个构造现场与五个对照
  均通过。接续包为 20261220-apfs-device-caller-return.tar.gz。

```sh
python -B research/vm_upl_lifetime/apfs_device_caller_check.py
python -B research/vm_upl_lifetime/apfs_device_log_check.py
python -B research/vm_upl_lifetime/apfs_device_return_check.py
```

## 21G101 容器第零块到 nx_mount

恢复镜像中 Apple_APFS 分区的第零块是 NXSB。块长 4096、事务号 423，
块数 1708544，容器长度 6998196224 字节。输入来自本地 UDIF 已存区段。
设备第一个读取缓冲由第 655 区分配。下面各条路径使用独立的软件运行态。

| 路径 | 观察到的状态 |
|---|---|
| 两个 APFS 缓存均为空 | A6FA140 起 239 条，将一个逻辑块折算为八个 512 字节单位。再走 54 条进入 buf_getblk，块号 0、大小 4096、操作 BLK_META。 |
| XNU 缓存哈希为空 | buf_getblk 18 条到缺 bufhashtbl，64 桶空表和空闲锁下 48 条进入 getnewbuf，实际锁仍由本线程持有。 |
| APFS 第一个已分配缓冲含第零块 | 软件输入有效长度 4096，原指令 1209 条完成查找、拷贝和解锁。目标缓冲与镜像全部字节相同。 |
| 容器头检查 | 24 条到 A70E9F8，1367 条完成 Fletcher 核对，180 条消费字段。A7EB3A4 收到 0。另测短输入、错误魔数、较长输入、四个字段分支和缺块数。 |
| 设备整块共 4295041536 字节 | 块头检查成功，外层 20 条进入 nx_dev_init 第 781 行诊断，两个实参为 6998196224、4295041536。 |
| 设备整块共 6998196224 字节 | 重新执行 IOMedia 的 getSize 路径 530 条，回传 13668352 个 512 字节块。把该发布值及媒体长度移入第 306 行日志之前，重新执行换算、读取和块头检查，容量比较相等。 |

校验过程读取偏移 8 至 4095，使用原镜像里的 16 个 SIMD 权重。
对照包括通用寄存器、向量寄存器、条件码、栈和访存序列。
APFS 头与设备容量分开判定。缓存内容由恢复镜像装入，物理存储控制器
尚未进入这条路径。邻近公开源码为 XNU 10063.141.1 的
`bsd/vfs/vfs_bio.c:149,3074` 和 `bsd/sys/buf.h:982–989`。

### 挂载参数与缓存初值

A7EB034 的 X1 为空可以进入设备构造。通过容量比较后，A7EB614 会读
X23+8 的两字节，空指针样本停在这里。另一组提供十字节输入，前两个字为
0 和 0xffffffff，标志为 0。另设标志 0x100，检查 SIMD 掩码的第二个半字。
按各自执行器移交父栈及保存寄存器区，构造器退栈实际恢复 X23，块头返回后
39 条进入 `kernel_sysctlbyname`，参数为 `hw.memsize` 和长度 8。

原始现场分别保留几何锁与注册树缺口。空树对照返回 ENOENT，日志第 1121 行
报告回退到 512 MiB，W26 取 2500，随后查询 `apfs_obj_cache_size`。
手写函数 `apfs_nx_initial_cache_limit` 以 768 MiB 为门槛，达到门槛后
将字节数先除以 57 再除以块大小，最少取 4096，向上对齐到 1024。
九个样本与机器码一致，其中 4 KiB 块、8 GiB 和 16 GiB 软件输入得到
36864 和 73728。这里记录的是启动参数覆盖前的计数。真机内存值尚缺。

```sh
python -B research/recovery/apfs_system_volume.py --container-only
python -B research/vm_upl_lifetime/apfs_device_first_block_check.py
python -B research/vm_upl_lifetime/apfs_buf_getblk_check.py
python -B research/vm_upl_lifetime/apfs_device_image_geometry_check.py
live=../../sptm-boot-region-transition-live
python -B research/vm_upl_lifetime/apfs_nx_header_check.py --phase prefix --parent "$live/apfs-device-first-block/w1"
python -B research/vm_upl_lifetime/apfs_object_sum_check.py
python -B research/vm_upl_lifetime/apfs_nx_header_check.py --phase fields --checksum "$live/apfs-object-sum/w1"
python -B research/vm_upl_lifetime/apfs_nx_mount_check.py
python -B research/vm_upl_lifetime/apfs_nx_options_check.py
python -B research/vm_upl_lifetime/apfs_nx_memsize_check.py
python -B research/vm_upl_lifetime/apfs_nx_cache_check.py
```

## 首块、卷对象与容器缓存

这组实验使用 iPad16 发行内核的已对齐指令和 21G101 恢复镜像的 APFS 数据。
内核版本为 10063.142.1~1。公开的 xnu-10063.141.1 用于核对接口和字段语义。
下列地址为相对内核基址的十六进制偏移。两份执行现场分别沿用上一阶段的
ARM64 状态和 C 状态。按指令生成的 C 用来检查执行语义，另写的 C 模型用于
检查布局、计算和结构关系。所有内存容量、运行时表、库存和时钟都保留输入来源。

### 从首块定位系统卷

* `apfs_buf_incore.c` 和 `apfs_buf_store_check.py` 经过 XNU 的缓冲区查找和
  分配。APFS 上层缓存为空，XNU 下层给定已完成的块 0。复制 4096 字节后，
  `apfs_buf_release_check.py` 观察到解除关联、释放存储、回到无效散列和空队列。
* `apfs_restore_volume.c` 通过块读取回调依次取得 0、14678、14679、65539、
  65540、65537。集成用例由上述缓存提供块 0，其余五块来自离线镜像。
  首块与选中的检查点头在偏移 984 有差异，两者分别通过校验。
  容器为 1708544 × 4096 字节。卷对象号 1026，事务号 423，
  卷名 `DawnG21G101.J717J718J720J721OS`，卷头与提取的 APSB 全部字节相符。
  读取器支持本镜像的平坦检查点环和根即叶的 OMAP。测试覆盖逐块缺失和空卷槽。

### 两次内存查询决定分配和错误返回

空 sysctl 树下，第一次 ENOENT 触发 512 MiB 回退，第二次触发
`obj_mem_mgr_init:6986` 和 `nx_mount:1279`。释放设备和数据缓冲后返回
A708EEC，错误码 2，IO 记账归零，APFS 记账仍有 432 字节。
有树的路径使用原有 `sysctl`、`hw`、`name2oid` 和 `memsize` 四条描述符，
执行注册函数 8737184 和处理函数 8476640。两次查询各自返回八字节。
公开源码参见 `bsd/kern/kern_newsysctl.c`、`bsd/kern/kern_mib.c:921`。

| max_mem 来源 | 覆盖前数量 | 最终对象上限 | 桶数 | 缓存字节上限 | 全局预算（字节） |
|---|---:|---:|---:|---:|---:|
| 启动模型 512 MiB | 2500 | 2500 | 1024 | 10240000 | 10737418 |
| 软件对照 8 GiB | 36864 | 10064 | 4096 | 41222144 | 171798691 |

`apfs_nx_cache_state.c` 独立构造全局管理器、容器缓存、桶数组、2048 字节
辅助数组与八个空队列。对照范围分别为管理器 [0x28,0x1b0)、缓存
[0x188,0x510) 和两张完整数组。两组共比较 11536 和 36112 字节。
锁和记账由原指令路径单独检查。表中容量属于软件实验输入。

### 容器对象发布

A7F4D60 发起三次分配，分别取得 4096 字节数据、0x4a8 字节 nx_t 和
8 字节引用状态。类型描述符的 A76D540、A76D300 完成临时 NXSB、
设备与缓存关联和辅助对象初始化。此时临时头 XID 为 1，镜像头 XID 为
423。A7F4C04 后将同一对象接入桶 1、队列 0、调用方输出槽，并解开缓存锁。
XNU `fs_buffer_cache_gc_register`（`bsd/vfs/vfs_bio.c:4762`）在空表中
写入第一个回调与 nx_t，16 槽全满时返回 ENOMEM，两条路径均释放锁。
无可选服务的调用方写回设备的对象引用，随后调用 DKIOCISVIRTUAL。

恢复相邻归档后，从仓库根目录在 WSL 中按顺序运行。若已有六块输入，
可直接运行读取器。缺少块时，先对本地恢复镜像运行
`apfs_restore_volume_check.py --prepare`。

```sh
for phase in buf_incore buf_release restore_volume buf_volume \
    nx_cache_setup nx_globals nx_unwind sysctl_oids sysctl_memsize \
    nx_manager nx_cache_init nx_cache_handoff nx_cache_state nx_object nx_publish nx_gc
do
    python -B "research/vm_upl_lifetime/apfs_${phase}_check.py" || exit 1
done
```

## 从容器对象到检查点选择

### 镜像头何时进入缓存

A7EC218 的 DKIOCISVIRTUAL 经 VFS、specfs 和设备驱动，驱动在 A15E0C8
写出 0。实验保留了 IOService 查找和策略字的首次缺失，策略字取软件输入 0。
A7EC2E0 将块 0 完整复制到前述对象的缓冲区，XID 从 1 变为 423。
A7EC2E8 至 A7EC2F0 把对象和镜像的下一对象号 41579 写回缓存。
`apfs_nx_first.c` 从已分配且保有引用的对象开始，独立构造临时头、
辅助对象、队列和桶，再执行回收表登记与镜像复制。
两种容量分阶段累计比对 20600 / 45176 字节，包含在不同阶段重复观察的字段。
手写代码的回收表还覆盖全部 16 个空位和满表。

无路径构造输入在 7FC68D0 首次读取地址 0 时停止。命名分支复用早期设备构造帧，
在同侧当前库存中执行 A6FA6B0 至 A6FA73C，再将其内存结果交还原挂载帧。
这是分段组合的控制样本。`/dev/disk0s1` 为自定输入，原代码去掉前缀并分配
8 字节，将 `disk0s1` 连同终止符复制到缓存。A7F98D8 把缓存接入管理器，
A7F12A4 重算预算。两组均只有一个缓存实例，分配上限分别保持在 2500 与 10064。

### 扫描和重读

21G101 恢复镜像的一个 892 字节压缩段包含完整描述符环。基址 14676，共 60 槽。
挂载方和扫描函数各申请一块 4096 字节暂存区。A770BEC 计算物理地址，
A6FA140 用两个既有的 16 KiB 软件缓存窗口读取数据。每次窗口切换均在下一次读取
入口进行。8 组共复制 245760 字节，逐块比较调用方收到的内容。活跃记录如下。

| 槽号 | 物理块 | 对象类型 | XID |
|---:|---:|---|---:|
| 0 | 14676 | checkpoint map | 422 |
| 1 | 14677 | NXSB | 422 |
| 2 | 14678 | checkpoint map | 423 |
| 3 | 14679 | NXSB | 423 |

其余 56 个槽全零。扫描函数 A7E9C98 检查了四个非空对象的 Fletcher 校验，
返回槽 3、XID 423，释放扫描暂存区。独立标量 C 选择器 `apfs_nx_select.c`
得到同一结果，另以 16 个合成分支测试同事务优先级、无候选和读取失败等语义。
它假定输入为已检查的 4 KiB 平坦环，读取回调成功返回 1。相同事务优先选
NXSB，同类型同事务取后者。仅有 map 时它也可成为扫描候选。后续挂载方另行
确认对象类型，这两个判断在不同阶段。

A7EC444 的调用方由返回槽号重新算出 14679，读取到自己的暂存区。
本次 A70EBC0 的第三参数为 1，返回 0。块 0 与该检查点的载荷有一处字节
差异（偏移 984），A7E9F5C 的兼容性比较通过，环尾计算结果也是 3。
下一条调用为 A770AC0，参数为容器对象、0、1、1。

复现时使用恢复包自带的 `21G101-descriptors.bin`。如已有原始 UDIF 缓存，
也可用安装了 lzfse 的 Python 运行 `apfs_nx_ring_check.py` 提取该文件。
其余步骤在包含原 kernelcache 和恢复现场的 WSL 环境中执行。

```sh
for phase in nx_media nx_first nx_name nx_link nx_scan_setup nx_select nx_scan nx_checkpoint
do
    python -B "research/vm_upl_lifetime/apfs_${phase}_check.py" || exit 1
done
```

## 两个检查点对应的卷和数据环

新增的 `apfs_restore_scan_volume()` 使用与旧六块入口相同的块读取回调。
先读块 0，扫描整个描述符环，再重读选中的检查点头与 map，最后通过 OMAP
解析卷。实验中两条路线都读了 66 次，块号均相对 Apple_APFS 分区起点。

| 路径 | 检查点头 / map | OMAP / 根叶 | 映射键 XID | APSB 物理块 / XID |
|---|---|---|---:|---|
| 全环可读 | 14679 / 14678 | 65539 / 65540 | 423 | 65537 / 423 |
| 扫描时令最新两槽读失败 | 14677 / 14676 | 65859 / 65861 | 419 | 65782 / 419 |

前一行的完整 APSB 与六块快速入口一致。后一行使用未改写的原始旧对象，
由 C 读取回调模拟两次读取失败。检查点事务号为 422，引用的 OMAP 和根叶
仍为 419。原先的相等条件在块 65859 拒绝了有效对象。模型现接受不晚于引用方的
非零元数据事务，保留物理身份、键和卷头事务匹配。两者卷对象号均为 1026，
卷名相同。旧事务回退是独立读取器的对照样本。

`apfs_nx_ephemeral_check.py` 根据两次映射逐一取得原始数据页。422 的四项落在
8866 至 8869，423 的五项落在 8870 至 8874，九项的对象号、类型、子类型、
校验和以及事务号均与各自映射和头部相符。增量源数据来自两个受限的 Apple
镜像区间，旧卷对象所需的压缩段为 204848 字节，数据环段为 15413 字节。

### 挂载时构造的范围树

A770AC0 对首块登记时建立单叶树。树节点对象为 0x110 字节，数据页 4096 字节，
键为起点（8 字节），值为起点和块数（16 字节）。临时对象号来自缓存的
+0x190，使用 1024 后自增至 1025。+0x188 仍为镜像记录的 41579。
初始根节点标志 7，目录表占 576 字节，初始可用空间为 3424 字节。

| 登记顺序 | 物理起点 | 块数 | 登记后的空闲字节 |
|---|---:|---:|---:|
| 容器首块 | 0 | 1 | 3400 |
| 描述符环 | 14676 | 60 | 3376 |
| 数据环 | 8866 | 5648 | 3352 |

键和值按插入顺序从两端增长。第三次插入只移动目录项，逻辑键序为
0、8866、14676。`apfs_nx_range_leaf.c` 用独立的小端序读写构造页头、目录、
键值和页尾。每个容量样本比对空根和三次插入后的完整页，四次共 16384 字节。
该模型限于未分裂的单叶。

随后 A7EA178 复用检查点头所在的 16 KiB 窗口，读取 14678。
它逐条检查五个 40 字节条目，归还 4096 字节暂存页后回到 A7EC758。

```sh
for phase in nx_volume nx_previous nx_ranges nx_range_root nx_range_insert nx_range_leaf nx_map
do
    python -B "research/vm_upl_lifetime/apfs_${phase}_check.py" || exit 1
done
```

### 从映射读取对象并采用检查点头

`apfs_nx_load_check.py` 从上一步的 A7EA4B0 继续。软件设备内原有的描述符
窗口先提供 14678，随后两个 16 KiB 窗口装入映射指向的五页原始数据。
下表按 A6FA140 实际读请求排序。每项都核对了读回的 4096 字节、对象头和
缓存桶双向链接。运行输入是两个容量配置的离线软件环境。

| 数据块 | OID | 类型 / 子类型 | 运行时对象字节数 |
|---:|---:|---|---:|
| 8870 | 1025 | reaper，17 / 0 | 224 |
| 8871 | 41575 | reap list，18 / 0 | 200 |
| 8872 | 41576 | spaceman，5 / 0 | 1072 |
| 8873 | 41577 | 空闲队列树，2 / 9 | 272 |
| 8874 | 41578 | 空闲队列树，2 / 9 | 272 |

在 512 MiB 配置的 1024 桶中，OID 1025 和 1 同在桶 1，旧表头的反向指针
改指向新对象的 next 字段。8 GiB 配置下有 4096 桶，五项各自进入空桶。
空间管理器以数据页 +0x38 的 53 为元素数，申请 212 字节并写入 53 个
0x03008000。其第二个设备槽的向量指针为零。A76D9C0 使用 32 位输入产生
64 位乘积，C 翻译时必须在乘法前扩宽；两端实测乘积为 0x8eaaaaaaf20。

五项发布完成后，A7EC7A4 收到返回值 0。A7EC7FC 将 14679 的全部 4096 字节
复制到容器 +0xc0 指向的区域。此处以整页比较区分事务号相同的首块与候选头。
默认输入及每个阶段的结果位于分析目录的 `apfs-nx-ephemeral/` 和
`apfs-nx-load/{vm,8g}/`。本地已缓存压缩段时可用带 LZFSE 的 Python 运行
`apfs_nx_ephemeral_check.py`，再在 WSL 中运行 `apfs_nx_load_check.py`。

### 从空间管理器走到卷查询

`apfs_nx_ephemeral_load()` 是单一平坦映射的独立 C 读取器，调用者提供
已选 NXSB 及块读取回调。它按数据环顺序返回完整对象及原映射下标，
支持绕环。每对象一页，映射覆盖整个活跃区间。两次实盘映像输入合计
9 页、36864 字节。绕环和乱序记录来自合成对照。

紧接 A7EC800，挂载代码从 NXSB +0x98 取出 OID 41576，经 A8036B0
保存在容器 +0xe0，再三次调用 A8013E4。空间管理器数据区 +0xd0 开始，
每 0x28 字节取一条队列 OID。结果按槽号排列如下。

| 队列槽 | OID | 源块 | 保存位置（相对空间管理器对象） |
|---:|---:|---:|---|
| 0 | 41578 | 8874 | +0x1b0 |
| 1 | 41577 | 8873 | +0x1b8 |
| 2 | 0 | 空 | +0x1c0 |

这四次查询没有读设备。模式 2 处理完毕时，空间管理器和两棵树的 +0x10
字段均清掉位 37，两个树对象的 +0x100 被设为同一个回调。
下一次物理查询取自 NXSB +0xa0，类型参数为 0x4000000b，分配 312 字节。
设备窗口同时包含 65539 和 65540。到 A76E82C 为止只有一次设备读，
实际读取 65539，取得根叶块号 65540。回收器 1025 和列表 41575 均从
已有缓存取回，列表首项为 0xffffffff。此时 A76E82C 提交的卷 OID 为 1026。
两种容量配置的原始指令与转译 C 均走到同一位置。

```sh
for phase in nx_ephemeral_c nx_load nx_queues nx_omap nx_omap_read
do
    python -B "research/vm_upl_lifetime/apfs_${phase}_check.py" || exit 1
done
```

### 真正由挂载路径找到的卷对象

A76E82C 的参数是虚拟 OID 1026。原代码创建 0x22e8 字节的对象，随后在
A7FBFBC 查询 OMAP。此时才请求窗口第二页 65540，键比较回调为 A7FB2E8。
A7F78E4 返回 0，输出事务号 423，把物理块号 65537 写到卷对象 +0x80。
下一次设备调用实际请求 65537，软件设备提供该页。A7F6D20 校验结果为 0。
两个容量配置的 APSB 均与独立 C 扫描器的 `selected-APSB.bin` 完整匹配。

从 A7F6D20 再走 101 条指令，调用 A7CB8F0。此处保存的对象 +0x38
指向上面读出的 APSB。卷对象首字段指向挂载缓存，缓存 +0x180 指向
同一个容器。构造器从这两处实际取值，写到卷 +0xc0 和 +0xd0。

| 构造前段的输入 | 原指令数 | 与手写 C 比较的可见访存次数 |
|---|---:|---:|
| 较早的独立构造器样本 | 2124 | 859 |
| 挂载链，512 MiB | 2119 | 854 |
| 挂载链，8 GiB | 2119 | 854 |

对照早期 `apfs-volume-sync/construct/target.json.gz` 和挂载链
`apfs-nx-construct/vm/start/slice-00/target.json.gz` 的逐指令轨迹，
指令计数差异全部集中在 8026D7C 的 `ldr x1, [x21, #8]`。
五次分配在挂载现场均已有统计指针，8026D78 直接跳过该读取。

挂载链上，`apfs_volume_start_reference` 接收原始构造器入口的寄存器和内存。
比较包含构造器自身的栈帧，排除已退出的嵌套辅助函数的私有栈。
截至 A7CBD9C，卷内五个分配槽互不相同，APFS 和 I/O 各增加 2704 字节，
互斥锁、读写锁和自旋锁的计数分别增加 22、13、1。互斥锁含范围结构内的一把。

软件输入包括数据页和引用对象各四个补充空闲槽、卷类型分配区、辅助缓冲区
分配库存和自旋锁组。原指令执行分配、查树、校验、发布和锁初始化。
21G101 的镜像页来自恢复包系统卷，内存配置和设备缓存由离线环境提供。


### 卷构造器返回与卷级对象映射

继续上面的挂载现场，两种配置的执行路径一致。

| 执行段 | 指令数 | 可见结果 |
|---|---:|---|
| A7CBD9C → A7CBDA0 | 256 | 取软件计时器，初始化 3600、24，分配 192 字节 |
| A7CBDA0 → A7CBDA8 | 586 | 原始格式串 `%ss%d`，写入卷 +0x21f0 |
| A7CBDA8 → A7F7D58 | 58 | 追加两把互斥锁、一把读写锁，构造器返回 0 |
| A7F7D58 → A76E830 | 355 | 卷查询返回 0，输出指针仍指向同一对象 |

从 A7CB8F0 到返回共 3019 条指令。前段的手写 C 覆盖到 A7CBD9C，
后段由原始 ARM64 指令和按指令转译的 C 对照。两阶段合计六次分配，
按请求大小计 2896 字节。软件计时器读值对应 1 秒，整小时字段为 0。
设备名 `disk0s1` 与卷序号 1 形成 `disk0s1s1`。这段字符串用于设备标识，
APSB 中的文件系统卷名仍为 `DawnG21G101.J717J718J720J721OS`。


**当前映像的两级映射**

| 引用位置 | 目标物理块 | 该页事务号 | 后续指向 |
|---|---:|---:|---|
| 选中容器头 NXSB +0xa0 | 65539 | 423 | 容器 OMAP 根叶 65540 |
| 根叶记录 (OID 1026, XID 423) | 65537 | 423 | 已有卷头 APSB |
| 已有卷头 APSB +0x80 | 65550 | 419 | 卷 OMAP 的根块号 65604 |

最后一页来自同一系统映像压缩段 `1409909-236116.raw`。它是当前检查点仍在
引用的较早事务对象。A7CC118 根据卷 +0xc0 指向的 APSB 取物理块号，
读入、校验并将卷对象关联到 OMAP。返回后程序遍历剩余 13 个空卷槽，
回到 A7EC820。这里的 65604 来自读回的 OMAP 字段，当前这段执行没有读取该页。
A7EC820 是容器挂载内部的一次成功返回，完整系统挂载还在后面。

在带 LZFSE 的宿主 Python 中执行一次
`python -B research/vm_upl_lifetime/apfs_nx_volume_map_check.py --extract`，
从已缓存压缩段提取卷级 OMAP。使用前述恢复包中的独立读取结果和挂载现场，
在 WSL 运行以下后续段。

```sh
for phase in nx_resolve nx_apsb nx_construct nx_construct_return nx_volume_map
do
    python -B "research/vm_upl_lifetime/apfs_${phase}_check.py" || exit 1
done
```

### 从卷对象到新事务

这一段沿用同一对离线现场，取 21G93 的指令、21G101 的恢复映像和
J717AP 设备树模板。两组软件内存配置分别为 512 MiB、8 GiB，
使用同一份 1,708,544 块的系统映像。下文地址沿用本篇的内核相对地址。

卷构造器的手写 C 已从 A7CBD9C 接至 A7F7D58。
`apfs_volume_complete_reference` 合并前段、锁初始化和尾段，
恢复保存寄存器、栈指针及返回值。两组分别对齐整个 8,936 字节卷对象和
4,096 字节 APSB。尾段从显式时钟输入生成小时边界，取 192 字节计时存储，
生成设备名 disk0s1s1。手写实现把计时服务返回值和分配地址作为输入。

**范围树与检查点选择**

A7EC820 返回后，空间管理器在 8872 号块中给出两项输入。
A77092C 先登记位图，再登记内部池。相邻记录各自保留，最后叶节点
剩余 3,304 字节。手写 C 和原指令在两次插入后逐页对齐。

| 起始块 | 块数 | 对应区域 |
|---:|---:|---|
| 0 | 1 | 初始容器头 |
| 8866 | 5648 | 检查点数据区 |
| 14514 | 162 | 内部池 |
| 14676 | 60 | 检查点描述符区 |
| 14736 | 16 | 内部池位图 |

A7ED000 之后，原始日志记录最大和最佳 XID 均为 423，候选槽为 3。
A72EF00 查询设备树。既有 `ane-driver-device-tree/published-plane.json.gz`
提供 IORegistry 根和 IODeviceTree 平面。固件
`DeviceTree.j717ap.im4p.payload` 给出根下 24 个节点的顺序及第二个节点
`/chosen` 的 74 个属性名。Python 按这部分数据组织集合，属性值保持未映射。
XNU 自行定位、持有、查询并释放节点。模板缺少请求的键，
临时 OSSymbol 归还触发一次满仓轮换，原来的 8 项仍在 depot 中。
此处使用恢复包模板，启动时引导程序还可追加属性。

A7F96E0 遍历缓存中的 6 个对象。第二条日志在 nx_mount 第 1644 行
打印稳定索引 desc 2、data 4。候选槽号 3 与数据区索引 4 各有独立含义。
检查点原页在 +0x88 至 +0x97 保留四个 32 位值 2、2、4、5，
工作头的同一窗口清零。A80C1FC 收到新事务号 424。

| 阶段 | +0x28/+0x2c | +0x30/+0x34 | +0x38/+0x3c |
|---|---|---|---|
| A7ED6A8 刚刚返回 | 60 / 5648 | 4 / 9 | 60 / 5648 |
| A7ED6F8 写入后 | 60 / 5648 | 4 / 9 | 2 / 4 |

事务占 232 字节，容量字段为 (4096 − 40) ÷ 40 向下取整的 101。
4 个节点各占 144 字节，每个节点连到两个不同的 4 KiB 缓冲。
APFS 计账增加 33,576 字节，I/O 计账增加 32,768 字节。
`apfs_nx_transaction_init.c` 从输入库存独立建立双向队列，
在返回与发布两个位置各比较 33,576 字节。这里观察到的是事务初始化，
磁盘页上最新的有效检查点仍为 423。

### 元数据区域与分配表

`spaceman_metazone_init` 依据设备字节数和块大小分段计算预算。
对于 4 KiB 块，本样本落在 [6 GiB, 16 GiB) 分段，固定取 512 MiB，
共 131,072 块。原指令给出两个相接的半开区间，
[1577472, 1643008) 和 [1643008, 1708544)，各为 65,536 块。
以 32,768 块为一个分块，从零起算，与该范围相交的第 48 至 52 项
均增加 0x04000000 标记。两个端点跨过部分分块，所以涉及五项。

`apfs_nx_metazone.c` 实现分段计算和单设备空分区路径。
每组对照 9,476 字节，包含空间管理器、原始页、新表及 53 个分块字。
另将纯计算片段与 69 个容量边界样本对照。A7CF214 随后创建
1,328 字节的分配管理对象及 134 × 24 字节的数组。槽 0 保留，
空闲链为 1 → 2 → … → 133 → 0。第二个设备块数为零，跳过构造。


### 同步请求如何走回 XNU

两份现场中，`nx_mount_initiate_free_space_trims` 首先走到设备同步。
进入同步时，离线读入的两个 16 KiB 窗口各保留 4 KiB 有效数据，
起始块为 65550、8874。长度字段也参与输出条件判断。以下首次输出是
这一软件输入的执行结果，实际机器是否在挂载时写出这两页仍需设备记录。

1. 设备取窗口 0，插入一项在途区间。设备扇区 512 字节，APFS 块 4,096 字节。
   块 65550 换算为逻辑扇区 524400。XNU 以 BLK_META 查询桶 48，未命中。
2. `getnewbuf` 从 BQ_EMPTY 和 invalhash 取回最初读取块零后归还的同一个头。
   原始头重新挂到 vnode 的 clean list 和桶 48，存储由 KHEAP_VFS_BIO
   重新分配。复制结果与卷 OMAP 的 4,096 字节完全相同，页上 XID 为 419。
   独立 C 从该头出队前的现场构造 336 字节缓冲头、整页数据和队列等字段，
   每组比较 4,550 字节。
3. 旧的单一 ioctl 输入曾使用静态描述符的零初始化值。现改用 XNU
   注册代码已经写出的 63 个序号，再取内置 specfs 表的 36 项及默认方法。
   strategy、bwrite、ioctl 分别为槽 1、2、15。块大小和块数量查询在更新后的
   分派表下重新通过。原始写回走槽 2 的 nop_bwrite，进入 buf_bwrite，
   vnode 在途输出数增加到 1，再经槽 1 进入 spec_strategy。
4. 两次设备查询 DKIOCISSOLIDSTATE、DKIOCGETTHROTTLEMASK 返回码均为 0，
   软件注册表给出的结果也均为 0。这里父对象使用 IOResources 的虚表。
   其元类继承链由 8619258、86190F8、85FD508、85810E8 四个构造调用确认，
   依次为 IOResources、IOService、IORegistryEntry 和 OSObject。
5. major 1 的策略和 ioctl 来自内核 ADF5E10 处同一张设备表。
   dkstrategy 在 A15D1E0 转入 dkreadwrite，选择 minor 0，检查媒体格式与容量。
   两条计算得到相同的媒体内偏移 524400 × 512 = 65550 × 4096 = 268492800。
   请求长度 4,096，方向 kIODirectionOut。A15CDE4 即将读取 kernel_task。
   窗口仍在途，设备完成回调尚待执行。

公开源码对照采用本地 `xnu-xnu-10063.141.1` 的
`bsd/vfs/vfs_bio.c` 3261–3330、3689–3715、3873 起，
`bsd/miscfs/specfs/spec_vnops.c` 131–171、2497 起，
`specdev.h` 179 以及 `osfmk/kern/thread.c` 2753 起。
Apple 的 [IOMediaBSDClient.cpp 设备入口](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L1240-L1249)、
[单段内存描述符](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L2816-L2823)
和[范围检查](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOMediaBSDClient.cpp#L2900-L2944)
用于核对方法含义。上述分派槽、运行参数和停止位置均来自目标 KC 与保存现场。

在仓库根目录的 WSL Python 环境中，恢复卷交接包和本次所用的设备树平面、
固件模板、vnode 序号表之后，可依次执行以下各段。带 reference 后缀的
手写实现使用保存的输入输出做对照。容量函数另以 `--kernel` 传入原始 KC
时可执行分段样本。

```sh
for phase in volume_finish nx_spaceman nx_spaceman_ranges nx_stable nx_chosen \
    nx_indices nx_transaction nx_transaction_init nx_metazone nx_metazone_reference \
    nx_sm_table nx_sync nx_recycle nx_recycle_reference nx_bwrite nx_spec nx_dk
do
    python -B "research/vm_upl_lifetime/apfs_${phase}_check.py" || exit 1
done
```

### 从写回请求到任务对象和内存描述符

这里使用的是 J717AP、iPad16,3 和 21G93 内核。虚拟地址在表中省略
`FFFFFE0000000000`。写回缓冲区来自前一节的 21G101 恢复映像软件窗口。
两组内存值是 512 MiB 与 8 GiB 的软件输入。以下区分了原指令写出的值、
从已有归档接入的值，以及为单个函数提供的调用条件。

| 21G93 位置 | 实际执行和观察 |
| --- | --- |
| 8059220 → 8068D00 | 从原任务现场接入各自的 8 字节 max_mem，保留 5120 MiB 的待定 footprint 策略，警告阈值分别为 99%、98%。 |
| 8702EA0 → 8702EB4，8068D00 → 80590DC | 用单个 NUL 的空命令行对照，执行 BootArgs 指针发布和原参数解析。两次 DT 查询均未命中，CPU 监控采用 50% 和 180 秒。 |
| 80590DC → 8059130 | proc 原始大小 1856，按 8 字节对齐后仍为 1856。task 大小 1632，合并申请 3488 字节。 |
| 8059130 → 8059190 | 原 zone_create_ext 创建保留区 24，原分配消费一个空闲槽。先写 kernproc，再按 proc 的对齐后大小写 kernel_task 和栈上 child_task，停在 task_create_internal 入口。 |
| A15CDE4 → 866708C | 悬停的磁盘调用者只接入已发布的 8 字节任务指针。工厂参数为原缓冲区、4096、方向 2 和该任务。 |

`apfs_nx_task_join_check.py` 保留了策略执行器留下的通用与向量寄存器、
NZCV、SP、已写栈字节、栈保护值和策略输出，接入 APFS 的单 CPU 分配环境。
与分段执行相比，两个配置各自的 3488 字节合并对象、192 字节分配区、
32 字节统计和六个全局槽完全一致。原 footprint 回调仍保留在待提交现场。
实际计数器与任务地址属于离线分配环境，不能作为设备运行地址使用。

#### 任务资源账本

从 K+873090C 执行 16 份 SFI 启动登记，再从 805AD8C 执行
init_task_ledgers。每次都从容量 1 的表开始。模板、回调对象及可变长
数组使用独立的软件分配接口，按目标请求大小建空白存储并释放旧块。
原代码执行字符串查找、别名比较、表扩容、复制、索引生成和回调注册。
模板构造在进入 zone_create_ext 前累计执行 39,973 条指令。

| 组成 | 结果 |
| --- | --- |
| 固定条目 | 52 项。对照公开 task.c，目标构建略去四项 DEBUG pages_grabbed 统计。 |
| SFI 等待时间 | 16 个类按账本名称复用 10 项。 |
| 模板容量 | 64 个槽，62 个有效条目。名称表占用 64 × 112 字节，索引表占 384 字节。 |
| 实例 | 29 × 16 + 33 × 48 = 2048 字节。加上 24 字节头部，共 2072 字节。 |
| 注册回调 | phys_footprint、interrupt_wakeups、physical_writes。完整项初始化时写入回调动作标志。 |

`task_ledger_shape.py` 从目标参数、登记记录与 XNU 源码独立提取项目，
逐项核对顺序、名称、组、单位、宽度、偏移及别名来源。原代码在
805B79C 发布模板，任务构造在 80592EC 读取模板。动态区 38 是当前
软件区表的下一个空位。实例计数器取 KC 冷初值，当前实例编号为零。
`apfs_nx_ledger_reference.c` 只读调用前的模板和计数器，独立构造完整实例。
两种内存配置的 KC 与转写 C 共四份结果，每份 2072 字节均与手写 C 一致。
零填充库存使小条目中的填充字节有确定值。

首次联调回收时发现，直接用页首做空闲槽会触发 8088414 的对象位置检查。
库存现按目标写出的 z_elem_offs 放置首个对象，检查
`页数 × 16384 = 首槽偏移 + 对象数 × 对象大小`，按完整块末尾设置范围。
原内核的分配区结构和实际释放路径共同约束了这组值。

| 分配区 | 对象大小 | 块页数 | 每块对象数 | 首槽偏移 |
| --- | ---: | ---: | ---: | ---: |
| proc_task，24 | 3488 | 2 | 9 | 1376 |
| Per-task ledger，38 | 2072 | 2 | 15 | 1688 |
| pmap，14 | 192 | 1 | 85 | 64 |

公开代码依据为 XNU 10063.141.1 的
[task_init 和任务构造](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/task.c#L1023-L1559)、
[SFI 类登记与别名](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/sfi.c#L136-L290)、
[账本模板与实例化](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/ledger.c#L432-L705)、
[实例布局](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/ledger.h#L67-L111)
和[分配区布局](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc_internal.h#L241-L252)。

#### 计数器、pmap 和两种页分配结果

`counter_alloc` 从 KC 的启动声明创建每 CPU 分配区和统计视图。软件库存为
一个 16 KiB 永久分配页和一个干净的 8 字节计数器。原代码分配两份各
32 字节的统计对象，计数器视图记账增加 8，并把返回指针写入 task+360。
计数器的零值来自干净库存。任务调用帧在 8059350 留存。

下段直接使用这份帧中 X19、X23、W24、W26 的实值，从 8059380 的
账本写入开始。中间的机器相关任务字段初始化尚未接通。8059380 将实例
指针写入 task+308，普通无父任务路径以 (ledger, 0, 1) 进入
pmap_create_options。原 wrapper 增加一份引用。另从 pmap_init 的分配区
构造块 8143D4C 执行至 8143D70，创建保留区 14。此时永久分配页已启用，
第三份 32 字节统计区紧接前两份。原分配得到 192 字节对象，其 pmap+28
指向同一账本。这里的 pmap+28 与稍后 I/O 请求所需的 task+28 属于不同对象。

两边分别接入 `pmap-bootstrap-asid` 中自己的 2048 标识符配置。初始化位图
共 256 字节，0 已保留。原代码选中编号 1，可用数 2047 → 2046。抢占计数
在锁内增加一次，释放锁后恢复原值。内核随后以 flags=4 调用
`pmap_page_alloc`，三种调用条件出现了可区分的结果。

| 调用条件 | 观察到的结果 |
| --- | --- |
| 继承 APFS 线程，抢占计数 3，启动阶段 16 | 页请求返回 6，pmap 创建返回空。原代码归还编号 1，位图恢复 2047 个可用编号，分配游标仍为 1。原释放分支将 192 字节清零并退回库存，账本引用从 2 还原为 1。 |
| 独立可抢占对照，IRQ 屏蔽 | 从 814CE2C 的中断状态读取开始，页请求同样返回 6。 |
| 独立可抢占对照，IRQ 允许 | 进入 vm_page_grab_options，取出旧归档经 vm_page_release_startup 发布的软件页。空闲数 1 → 0，qstate 3 → 4，队列头重新自指。 |

失败路径再从 805963C 返回任务调用者。原代码分别退回计数器和账本，
账本模板引用 2 → 1，8059194 收到 KERN_RESOURCE_SHORTAGE（6）。
这是继承磁盘线程条件的结果。实际启动线程的抢占计数与中断状态仍需现场。
允许中断的对照在 8726FF8 的物理页查询入口留存。传入的软件物理地址为
`0x3000100000`。64 字节页描述符、8 字节队列头和 4 字节空闲数与原有
独立 C 队列结果一致。此时尚未取得查询返回、根页、vm_map 或最终的
kernel_map，磁盘写回也尚未完成。

相关公开源码为
[counter_common.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/counter_common.c#L79-L96)、
[SPTM 构建的 XNU pmap 分配与失败清理](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c#L2286-L2468)、
[页分配的抢占条件](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap_data.c#L416-L508)
和 [vm_resident.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_resident.c#L3191)。
这里执行的是 XNU 一侧的普通资源管理。闭源监控器和 TXM 的运行现场另行保存。

#### 4 KiB 描述符和平台 mapper

原工厂从 192 字节分配桶消费一个空闲槽，构造了 176 字节的
IOGeneralMemoryDescriptor。类元数据来自已执行的静态构造器，
对象体由本次执行产生。区间数量为 1，地址和长度保持原写回窗口的
`K+1DBE0000` 与 4096。对象账本由 192 增至 368，类和直接父类
实例数各从 0 到 1，OSObject 从 2 到 3。初始化参数为 0x12。
下列三类证据分别回答固件、采集时设备和启动路径的问题。

| 来源 | 观察与范围 |
| --- | --- |
| J717AP 固件 DeviceTree | 两个构建的成员摘要及 ZIP 身份相同。解析 299284 字节、371 个节点、4576 个属性，同名 IOPlatformMapperPresent 命中为零。arm-io 的 iommu-present 是独立属性。 |
| 2026-12-10 的 21G93 实机归档 | 只读采集白名单包含该键。AppleARMPE 请求成功，返回了 Platform Memory Ranges 等字段，未返回该键。IOMapper 查询可见 IODARTMapper 服务。 |
| 21G93 内核的启动逻辑 | 866E8EC 存在条件删除操作，866E91C 读取平台实例本地属性，866E920 将是否存在传给 setMapperRequired。采集时的答复与启动期查询有时间差，实际启动参数和当时的 gSystem 仍待确认。 |

按编译时初值 1 执行，原描述符需要在 8658A1C 读取 sMapperLock。
单独把归档缺键作为查询结果，执行静态构造器中的 IOLockAlloc 和发布逻辑。
互斥锁库存 5 → 4，锁组计数 4 → 5。原 setMapperRequired(false)
持锁写入 gSystem=0，解锁后在 8047C74 需要全局等待队列表。
复用此前的软件空队列，补入 36 字节存储和显式 IRQ 屏蔽值，执行 183 条
指令后回到 866E92C。尾调用结果为 KERN_NOT_WAITING（48），锁已释放。

把实际发布后的持久字段接回描述符的等待路径，经历加锁、查询和解锁。
最终 176 字节对象与独立的无系统 mapper 对照一致，临时寄存器 X9、X10
保留各自的调用现场。对象 flags 为 0x112，区间计数为 1，缓冲区原始
4096 字节保持完整。两组都在 86645EC 等待 task+28 的 8 字节映射指针。
task_init 后段还要释放临时映射，并用 kernel_map 替换，见
[task.c 的启动任务交接](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/task.c#L1135-L1165)。
这里保留缺失读取，避免把尚在构造的用户 pmap 或任务对象里的初始零当作该映射。

相关公开源码为
[平台属性读取](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOPlatformExpert.cpp#L143-L157)、
[mapper 发布与等待](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMapper.cpp#L63-L168)
和[描述符默认 mapper](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L2097-L2112)。

#### 21G101 与 21G93 的可复现范围

`apfs_nx_build_binding_check.py` 从保留的 21G101 Mach-O 按地址重新取指、
解码并回放，给定同一批 21G93 分段入口 RAM 和软件 CPU 环境。
16 个阶段每种配置各取 71 个片段，合计执行 34984 条指令，比较 20010 次
有序访问。4976 个不同指令地址中，4555 个属于 com.apple.kernel，
421 个属于 IOStorageFamily。两份 KC 整体字节不同，这些地址的成员归属
和指令字一致。142 个片段的执行顺序、寄存器、声明的 RAM、访问和停止原因
均与保存结果一致。其中 104 个到达指定出口，38 个复现预期的缺输入读取。
分段条件包含不同分支和补入依赖前后的停点，不能把这些数字相加当作一次开机。

另用 21G101 KC 独立执行 SFI 登记与账本模板，最终寄存器、内存和条目清单
一致。唤醒尾调用也单独在两份 KC 上运行，两个配置各自的目标和 C 最终现场
相同。上述额外结果未计入 142 个片段。两份固件的原生启动环境仍各自独立。

在仓库根目录，使用已有 WSL Python、目标 KC 和恢复包中的输入重放。
命令中的 Q 是外部实验目录，以下顺序包含各脚本的依赖。

```sh
Q=../..
V=research/vm_upl_lifetime
T=research/typed_heap
K101=../recovered-artifacts/vm-vfs-upl/evidence/target/kernelcache.macho
L="$Q/sptm-boot-region-transition-live"
python -B "$T/task_memory_continue.py" --q "$Q" || exit 1
python -B "$T/task_cpumon_continue.py" --q "$Q" || exit 1
for phase in task task_join ledger_template ledger ledger_reference counter \
    pmap asid pmap_unwind task_failure page_grab descriptor mapper \
    mapper_platform mapper_lock mapper_wakeup
do
    python -B "$V/apfs_nx_${phase}_check.py" || exit 1
done
python -B "$T/task_ledger_shape.py" || exit 1
for phase in ledger_template mapper_wakeup
do
    folder=$(printf %s "$phase" | tr '_' '-')
    python -B "$V/apfs_nx_${phase}_check.py" --kernel "$K101" \
        --output "$L/apfs-nx-$folder-21G101" || exit 1
done
python -B "$V/apfs_nx_build_binding_check.py"
```

## 同一笔写回从内存描述符到媒体入口

这里跟踪的是 21G101 映像中卷 OMAP 的物理块 65550（XID 419），作为
事务 424 所用的软件预装缓存窗口。512 字节扇区号 524400 和 4096 字节块号
65550 指向相同的字节偏移 **268492800**。以下每项均有 512 MiB 和 8 GiB
两组软件配置。原始数据来自镜像，磁盘写入只走离线组件执行。

### 从临时映射到描述符

先前停在 K+86645EC 的请求需要读取 task 的 map。旧 VFS 实验保存了
`kmem_init` 在 8733F08 发布全局映射后的帧，下一条为 8733F0C。
`apfs_nx_map_range_check.py` 取指针及页移位两个字段，执行
task_init 的 80591DC..8059200 独立赋值块，把原指令产生的 task+28
接回暂停的描述符。该赋值块的前提是旧临时映射已经释放。
上游的成功建 task、释放临时映射和 kmem_init 完整返回仍单列。

| 现场 | 实际输入与结果 |
| --- | --- |
| 80E2A64 范围查询 | 有效长度 4096，页移位 14，按页覆盖 16384，页数 1 |
| 866399C 初始化管理数据 | 48 字节头 + 8 字节页信息 + 两个 40 字节 ioPLBlock 容量，共 136 字节 |
| A15CEF4 工厂返回 | 描述符 K+1DD1C000，MixedData K+1DE1C000，数据 K+1DD18000，已用 48 |
| 8661F90 → 8662170 | 调用者传 0，描述符提供 Out=2。DMA 读，已用 48→56，wireCount=0 |
| 8110F9C 记账标签 | 未绑定栈的线程首先缺 0x3FF0。保存栈独立且无 allocation_name 的软件条件下，当前帧在栈外，返回 0，IOKit 取 3 |

MixedData 的类元数据来自相邻静态构造器已返回的归档。对象由有限的
typed 库存分配，可变长度视图用编译期声明及普通堆。实际启动后处理的
视图仍缺。映射的 pmap 采用已有 published-state 结果中的规范指针身份。
K 表示 0xFFFFFE0000000000。

### 地址分类决定是否进入 UPL 调用

`arm-vm-layout/collection-adjust-checkpoint.json.gz` 内的静态判断区间为
[K+0700C000, K+42000000)。原缓冲 K+1DBE0000 落在区间内。
原 `wireVirtual` 把范围扩大为 16384，调用 814519C，转入
`mmu_kvtop`，在 7FC60F8 首次读取缺失的 DAIF 时停止，物理翻译结果待取。
这一支没有进入动态 UPL 调用。

动态对照选用同一份软件布局的第一行地址 K+50000000，行首 PA
0x3040000000，页移位 14 对应首个软件页号 0xC10000。
`apfs_nx_dynamic_buffer_check.py` 从 8182538 的 allocbuf 入口分支，
继承已接挂的 BQ_EMPTY 头。追加一个地址取自该行的空闲槽后，由内核分配
4096 字节，再由 APFS 完成数据复制和回调注册，沿 bwrite、spec_strategy
和 dkreadwrite 到 A15CD90。原始地址与动态地址两份 OMAP 内容逐字节相同。
`apfs_nx_wire_layout_check.py` 在此继承动态分配记录，以已发布无 mapper
的配置执行工厂和 prepare。后续释放用到的 zone 归属来自本次分配输入。
该软件行用于构造一致的测试输入，设备页表与硬件页号仍待实测。

### 同一组 UPL 参数在两种映射下的结果

原调用在 8662854 进入 80FB0A4。x0 是 kernel_map，x1 是上述动态地址，
*x2=4096，x3 指向输出 UPL 指针，x4 是外部页槽 K+1DD18030，*x5=1，
*x6=0x1401（COPYOUT_FROM、SET_LITE、SET_IO_WIRE），x7=3。
原 swap 案例使用 0x441 和内部页表，这里使用外部页表。

- **刚发布的空映射**取归档的锁与空树根。读者数 0→1→0，线程锁计数
  1→2→1。原查找返回未命中，vm_map_create_upl 返回 KERN_FAILURE (5)，
  prepare 转为 kIOReturnCannotWire (0xE00002DE)。长度 56→48，
  容量仍为 136，wireCount=0，返回 A15CFDC。
- **普通单页驻留对照**沿用 acquisition_check.py 的无分页器对象形状，
  在独立输入中明确给出单节点映射、一个驻留页及空闲库存。
  映射插入和物理分配为外部前提。查找命中后对象标为 true_share，
  引用 7→8，释放对象锁、映射读锁，80FBB78 接到长 4096 的请求。
  这一步原地的内存类型输出已经为 0，寄存器 x6 保留请求标志 0x1401。
- IOPL 按 16384 的覆盖范围分配外部列表 UPL，发布的 u_size 为 4096。
  528 字节延迟工作区的首元素偏移为 16，使用后清零并回到释放队列。
  位图 0→1，外部页号与 highest_page 均为 0xC10000，UPL 标志
  0x300→0x10300。对象引用 8→7，仍保留一个活动引用。使用初始为零的
  VM 锁组、释放计数和关闭的跟踪筛选器。
- 原 prepare 追加一个 40 字节 ioPLBlock，已用 56→96，容量 136，
  描述符标志 0x112→0x8112，wireCount 0→1。buf+0xC0 保存描述符。
  随后 A15D198 通过媒体表槽 +0x560 调用 A158FA8，x2 仍为 268492800，
  x3 仍是该描述符，完成回调为 A160138。

本地 XNU 10063.141.1 的语义依据为
`iokit/Kernel/IOMemoryDescriptor.cpp` 第 2255–2326、4083–4483、4665 起各段，
`osfmk/vm/vm_resident.c` 第 9101 起的标签选择，
`osfmk/vm/vm_pageout.c` 第 6642、9150 起两个入口。
这里的实际字段偏移、控制流和状态来自 KC 执行，开源版本用于解释对应行为。

### IOMedia 写入与零字节回调

A158FEC 第一次读取 IOMedia+0xB0 时缺少打开状态。保留这个停止点，
再从同一份保存帧分别执行两种条件下的原始存储指令。

| 输入 | 写入路径 | 可观察结果 |
| --- | --- | --- |
| A159C0C 的初始零值 | A158FA8 → A160138 | NotOpen (0xE00002CD)，已传输 0，描述符仍持有一份准备引用 |
| 聚合访问值 3 经过 A158420 和 A158524 | A158FA8 → 86021C8 | 到 getProvider，在 86021E0 缺注册表对象 +0x10 的 4 字节代数 |

访问值 3 是外部条件。完整打开过程、匹配到的 provider 和实际设备请求仍待接入。
上表两行的页、偏移和描述符输入相同，原 4096 字节数据在两条路径均未改动。

完成回调传给描述符的是 complete(0)。在这一条写出路径，原代码调用
upl_commit，参数为 UPL、0、4096、0、0、0。这里释放的是软件页的使用权。
媒体报告的写出字节数仍为 0。wireCount、页 busy、对象 activity 和位图各自
从 1 降到 0，对象引用为 7。工作上下文累计归还两次，192 字节头槽和
16 字节位图清零归还。MixedData 已用长度 96→48，标志 0x8112→0x112。
首次跟踪 ID 分配到 1，下一可用 ID 变为 2，返回 A160208。

释放阶段沿原始析构链逐一检查 192、48、192、96 字节四个槽的归属、内容
及释放队列。OSObject 实例记账按 176 + 40 减少 216 字节，根类计数减少 2。
在 KC 的 IOReturn 表找到对应字符串后，IOLog 走原始格式化函数返回 A16029C。
到 81837A4 的 buf_biodone 入口，b_error=13 (EACCES)，b_resid=4096，
B_ERROR 已置位。使用的日志模式字节与计时开关均取冷启动初值。

### 两个异步窗口与最后一次同步

这条分支延续的是软件设备的未打开状态。两个待处理窗口来自前面用固件块
预装的读缓冲。它们的出现取决于这个输入，不能据此统计真机启动时的写请求。

| 量 | 第一个窗口 | 第二个窗口 |
|---|---:|---:|
| 容器物理块，单位 4096 字节 | 65550 | 8874 |
| 对象号 / XID | 65550 / 419 | 41578 / 423 |
| 512 字节扇区号 | 524400 | 70992 |
| 设备字节偏移 | 268492800 | 36347904 |
| 请求字节 / 回调写出字节 | 4096 / 0 | 4096 / 0 |
| 回调的 b_error / b_resid | 13 / 4096 | 13 / 4096 |
| 异步提交返回 | 0 | 0 |

首个回调的 buf_biodone 将 v_numoutput 从 1 减到 0，取走一次性的函数和参数，
再调用 A6F8FA8。APFS 用 524400 × 512 ÷ 4096 得到原块号 65550。
A6F8EC4 的单项分支把有效计数从 1 改为 0，旧条目在计数之外仍有原字节。
buf_brelse 断开数据指针并把实际获得的 4096 字节槽归还原区。释放队列
4→5，数据清零，缓冲头回到 BQ_EMPTY 和失效哈希。此时错误和残量仍在头内。

第二窗从已有设备字段取出物理块 8874，源数据逐字节匹配归档的
`apfs-nx-ephemeral/8874.block`。同一个头重新接挂时 b_error 和 b_resid
均被清零。分配器交换库存，在已有的五个归还槽中取走刚释放的一项。
原 VA 被再次使用，描述符为另一个实例，跟踪 ID 为 2。这一轮从发送到回调、
回收和排空都继承前一轮现场。两次写操作结束时，计入此前读取的一轮，
本例元数据分配和归还计数均为 12288 字节。

两个窗口清空后，原代码调用 buf_flushdirtyblks 相关等待入口 81858FC，
再进入 VNOP_IOCTL。命令值 0x80186416 对应 DKIOCSYNCHRONIZE，
24 字节的 offset、length、options、reserved 均为 0。A159188 使用同一个媒体，
返回 NotOpen。A6F89C0 读到 13，A80C928 收到的也是 13。这是独立同步请求
的错误，和上表两次异步提交的返回值处在不同调用层。

### 事务冻结失败后，容器如何返回

事务 424 的标志依次为 0xC、0x8、0。解锁后的原始唤醒在 8047C74 缺少
启动时才发布的 global_waitqs。保留停点后，复用已有 64 项软件等待表模型，
只提供实际事件哈希命中的空队列。原代码取回 KERN_NOT_WAITING (48)。
冻结函数保留原错误 13。内核日志缓冲实际新增的一行包含
`nx_mount_initiate_free_space_trims:929` 和设备 disk0s1，说明发出 TRIM 前
冻结失败。此分支直接返回 A7ED9B4，随后 nx_mount 继续工作。

1. 缓存中回收器 1025 和回收列表 41575 对应 8870 和 8871。查询期间各取得
   一个引用，退出时引用字恢复。两个对象的 4096 字节都与固件块一致。
2. 原类型声明给出 `site.nx_fx_defrag_state_t` 的 56 字节请求。缺少类型区时
   保留原始读取；在独立软件库存上运行分配和互斥锁初始化，将结果发布到
   NX+0x368，锁组多一个互斥锁。
3. 14 个卷槽只有第 0 项为 1026。复查得到的 APSB 对应物理块 65537，
   4096 字节与归档相同。两份临时 NXSB 各 4096 字节，按顺序清零归还。
   此段 APFS 记账净变化为 56 − 8192 = −8136 字节。
4. 组件实际写出容器 K+1D59C000，X0=0，栈指针与保存寄存器恢复。活动头仍为
   检查点 423，事务对象仍为 424。写入成功、事务持久化、VFS 完整挂载均待取证。

A708EEC 来自 `apfs_device_caller_check.py` 入口注入的 ctor.END。
它是组件的返回哨兵。APFS 可执行段中直接调用 A7EB034 的 BL 位于
A715C30、A71C958、A736454，接收槽分别为各自 SP+58、SP+88、SP+A0。
组件返回使用 SP+10，不能在 A708EEC 上接一条假定的 VFS 调用链。

### 对照范围与重放

六个独立手写 C 模型覆盖范围计算、wireVirtual、映射命中与未命中、
IOPL 填页、complete 和 buf_biodone。complete 的末帧对照单独排除
跟踪 ID 分配的 8 字节 Reserved 指针，原始执行另行验证其发布和释放。
biodone 的两档、两执行器、七节点合计 28 次对照，排除执行私栈后
累计比较 20450724 字节，差异为 0。此数含同一对象在多个阶段的重复观察。

第二份 KC 复跑使用相同 21G93 入口 RAM、CPU 配置和外部条件，
重新从 21G101 解码。17 组共 262 段，每档 131 段，130938 条执行指令，
100248 次有序访问。10017 个不同地址分属 XNU 8105、IOStorageFamily 872、
APFS 1040，逐段帧、寄存器、轨迹、内存、访问和停止原因均一致。
其中 180 段抵达目标，80 段复现缺内存输入，2 段复现缺系统寄存器输入。
这批统计独立于上文的 142 段。代码版本一致性限定在重放过的地址和输入上。

公开源码参照
[XNU 的 buf_biodone](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_bio.c#L4172-L4320)、
[buf_brelse](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_bio.c#L2716-L2950)、
[dk_synchronize_t 和命令号](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/sys/disk.h#L121-L193) 和
[等待返回值](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/mach/kern_return.h#L306)。
APFS 事务和容器行为来自目标 KC 及上述条件输入。

```sh
V=research/vm_upl_lifetime
for part in map_range descriptor_finish descriptor_prepare dynamic_buffer wire_layout \
  static_lookup upl_miss upl_resident iopl iopl_return media_write iopl_complete \
  descriptor_release biodone second_window freeze_return mount_return \
  map_range_reference wire_reference upl_map_reference iopl_reference \
  complete_reference biodone_reference
do
  python -B "$V/apfs_nx_${part}_check.py" || exit 1
done
python -B "$V/apfs_nx_build_binding_check.py" --scope descriptor
```

## 从缓存卷挂载到 VFS 的失败返回

### 同一个卷有三个返回值

在 J717AP 的软件配置里，`nx_mount` 交回了容器，`apfs_mount` 也成功取得卷对象。
随后 VFS 要求找到相应媒体服务。两轮查询都返回空，`apfs_iokit_mount_eligibility`
给出 1，调用方撤销本次挂载。卷内的时间戳、引用和设备号在这个过程中有明确的生存期。
这三个返回值对应三个函数边界，报道中应分别引用。

| 位置（去掉统一高位） | 执行结果 | 证据脚本 |
| --- | --- | --- |
| `nx_mount` 到组件哨兵 `A708EEC` | 0，输出槽得到容器 | `apfs_nx_mount_return_check.py` |
| `A77FF48`、`A77FFEC`、`A780380` | 建立 VFS 栈，324 字节请求落入 384 字节槽。参数偏移 8 的模式 2 经跳表选中 W26=1，vnode 给出设备号 0x01000000 | `apfs_nx_volume_enter_check.py` |
| `A780864` → `A780BAC` → `A7C7E84` → `A780BB0` | 槽 0 选中 OID 1026，APSB 位于块 65537，XID 423。首次返回 0，输出卷。成功态副本立即再调返回 16，清空本次输出，归还重查取得的引用 | 同上 |
| `A79D05C`、`A72E04C` | 读到磁盘名 `disk0s1s1` 和卷名 `DawnG21G101.J717J718J720J721OS`。第一次匹配 IOMedia 为空 | `apfs_nx_volume_log_check.py` |
| `A72E110` → `A7815A0` | 卷和容器均无现成节点，经容器设备 vnode 重查 0x01000000，仍为空，返回 1。日志行号依次为 2833、2842、2897 | `apfs_nx_volume_unwind_check.py` |
| `A781A58` → `A77989C` | 卷标志 0x20→0x800，容器挂载计数 1→0，324 字节记账撤销，全槽 384 字节清零并归还 | 同上 |
| `A7C84D8` → `A72DACC` | 再次同步返回 0xe00002cd，转换为 13。清理继续，标志 0x800→0xa00→0x200，时间戳、设备号清零。空队列唤醒返回 48 | `apfs_nx_volume_release_check.py` |

### 哪些值来自固件，哪些来自软件输入

- 21G101 系统映像中的 APSB 提供卷名、OID 和事务号。容器 UUID 由 NXSB 偏移 0x48 的 16 字节取得。
  21G93 内核回放使用同一份 21G101 文件系统输入，日志中的版本字符串来自这份输入。
- 容器组件先返回到自身测试哨兵。VFS 从独立的原始函数入口另起栈帧，在分配后指定模式 2。
  参数复制、挂载表遍历、按设备取得已有容器和选择槽 0 是这次拼接的前提。
  再次调用使用成功帧的副本，主路径继续沿用首次成功的输出。
- 两档 CPU 时间都采用 24 MHz、24,000,216 ticks、零历元、零校时。按 XNU 定点换算得到
  1,000,008,999 ns。日志按微秒显示 1.000009 秒。这个时间是测试时钟值。
- 原 VFS 线程先缺 `kernproc`，接上 `task_init` 的发布值后又缺原进程的名字。
  两处停点单独保留。日志用例以已分配的进程 0 为当前进程，执行 `bsd_init` 的两段名称和引用初始化，
  得到 `kernel_task`。查找父进程时引用字 0x140→0x240→0x140，线程持有数同样恢复。
- 第二次媒体查询先保留符号库存耗尽的停点。单独提供四个 32 字节空槽后，查找由原始代码执行。
  返回 1 的直接条件是此软件注册表缺少匹配的媒体服务。先前同步产生的 13 另有来源。
  64 项等待表沿用前一阶段，卷事件只补对应的空槽。没有设备写入或原生开机测量。

公开源码用于解释可见的 XNU 边界。对应版本是 `xnu-10063.141.1` 的
[日历比例](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/clock.c#L1109-L1120)、
[设备号访问器](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/kpi_vfs.c#L1833)、
[进程初始化](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/bsd_init.c#L545-L607)、
[进程名查询](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/kern_proc.c#L1314-L1442)、
[锁分配](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOLocks.cpp#L54-L57)
和 [errno 定义](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/sys/errno.h#L90-L108)。
APFS 私有字段的偏移与分支来自目标内核映像。

### 卷释放与外层返回

`apfs_nx_volume_vfs_return_check.py` 从缺失的 OSString 元类读取处接续。
运行构造函数的发布段，将 24 字节 OSString 放入单独的 32 字节软件槽，并按已有 OSSymbol 子类占用一份计数。
原始代码把 NXSB 的 UUID 格式化为 `9E8E4FD0-6B00-4A09-B694-7EC08E16627E`，
作为 `AppleAPFSContainer` 的匹配条件。空匹配后，临时字符串被归还，卷引用字从
`0x14000000000` 减至 `0x4000000000`。最后一份是本来就存在的缓存状态。

设备表锁首次读取缺失。单独从 `A72E7AC` 运行初始化段，使用已有的锁组和空槽，
四次调用 `IOLockAlloc`，写入锁指针并清空链表头。恢复原先等待的 `/dev/disk0s1` 查询后，
空表分支释放锁，调用方保留错误 1。VFS 组件执行原始函数尾声，恢复 X19–X30 和 SP，
以 `EPERM` 返回到独立入口保存的哨兵 `A708EEC`。此用例最终没有安装挂载点。

两份手写 C 分别从挂载入口和资格检查前的输入开始。首次、重入共 20 个阶段样本，
每个比较 27,516 字节。错误撤销共 36 个阶段样本，每个比较 20,464 字节。
撤销模型把媒体查找返回空作为外部输入，核对回退设备号、状态、计数、整槽归还和清理调用参数。
IORegistry 实际查找与最终函数尾声由原始指令和逐指令 C 回放覆盖。

```sh
V=research/vm_upl_lifetime
for part in volume_enter volume_enter_reference volume_log volume_unwind \
  volume_unwind_reference volume_release volume_vfs_return
do
  python -B "$V/apfs_nx_${part}_check.py" || exit 1
done
python -B "$V/apfs_nx_build_binding_check.py" --scope volume
```

`--scope volume` 覆盖上述 5 个原始指令程序。两档各 92 段，共 184 段、6,851 个不同指令地址、
176,554 条动态指令和 81,736 次有序访问。用 21G101 的对应代码字重放 21G93 的相同软件输入，
各段的帧、指令轨迹、访问次序、停止原因和声明内存一致。

## 从挂载来源找到卷槽，再登记容器

前一节把已选的容器和槽 0 作为调用前提。这一组从保存的模式分派现场分出，
让原始代码产生槽号、构造设备表项，并把选中的容器交到卷挂载入口。
新分支保留了设备表项，清理过程与空表用例分开记录。

| 问题 | 观测 | 依据 |
| --- | --- | --- |
| 槽 0 是否来自栈初值 | `/dev/disk0s1s1` 被拆为 `/dev/disk0s1` 和 0。多位数对照 `snapshot@/dev/disk0s1s12` 得到同一容器路径和 11。两次均捕获 `A7837E8` 对槽号的四字节写入 | `apfs_nx_volume_path_check.py` |
| 设备表怎样产生 | 空设备表经 `A71C278` 查找未命中，分配 96 字节表项，写入路径，首字指向原表头，偏移 0x18 为 0x40000000。就绪发布段把初始计数写为 1，本次获取后增至 2 | `apfs_nx_volume_register_check.py` |
| vnode 从哪里来 | `vnode_open` 传入打开模式 0x13，408 字节 nameidata 和 456 字节属性对象分别占 416、464 字节槽。到达内部打开调用后，软件条件指定现有块设备 vnode。引用数从零开始，`vnode_getwithref` 取得 I/O 引用，`vnode_ref_ext` 按栈中 0x13 各加一份使用和写引用，返回段写回 vnode 并归还两个临时对象 | `apfs_nx_volume_lookup_check.py` |
| 容器如何交给回调 | 媒体匹配返回空后，`A71C958` 真正调用 `nx_mount`。在该函数边界使用已保存的同档、同执行侧返回值和容器指针，回接 `A71C95C`。回调 `A7831C0` 核对槽号、NXSB 数量、非空 OID 等，返回 0 | 同上 |
| 表项何时可用 | `vnode_setmountedon` 写入设备标记，`vnode_put` 使 I/O 引用回到 0。随后 `A71CFBC` 写入容器和 vnode，状态字为 0x06000001。两层原函数退栈至 `A780864`，继续执行后 `apfs_mount` 的 X0–X3、X24–X26、SP、LR 与先前样本相同 | 同上 |

**复现所用的外部条件。** 挂载来源用缓存中的设备名和固件中的 `/dev/` 前缀组装，假定前面的 VFS 挂载表扫描未命中。
设备表初始化和就绪写入来自两个独立执行片段。内部 `vn_open` 的实际路径解析及打开结果仍由软件配置给出。
旧 `nx_mount` 输出来自另一帧，交接时比对容器地址和前 256 字节。这里保留两个执行现场各自的栈。
`SI_MOUNTEDON` 是设备 vnode 的标记，最终是否安装挂载点还要看后续资格检查和清理。

XNU 对照点为 [vnode_open](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L7698-L7745)、
[vnode_getwithref](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6333-L6336)、
[vnode_put](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6436)
和 [vnode_setmountedon](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/kpi_vfs.c#L2256-L2271)。
`81A50D4` 的入口名由 `vm_swap_put` 的目标调用点与公开 XNU 对应调用交叉定位。[调用点依据](apfs_function_contracts.md?plain=1#L64)。
`--scope lookup` 在两档内存配置各回放 35 段，共 3,609 个不同指令地址、21,452 条执行指令及
10,520 次有序访问。21G93 与 21G101 同输入一致。

### 设备表命中时，卷失败如何转为容器清理

保留上节原代码登记的设备，重走 `apfs_mount` 至释放。软件媒体表仍查不到对应的 IOMedia，资格检查返回 1。
`apfs_nx_volume_registered_check.py` 记录到卷引用已退回，设备表中仍挂着同一路径、容器和 vnode。
最后一份引用退出后，表项偏移 0x18 从 0x06000001 变成 0x46000000。先前空表样本的返回点在这条路径上还没有到达。

`is_system_shutting_down` 依次读取 I/O 与 BSD 状态。各自保留首次缺读，再给普通运行时的 0、0 输入。
XNU 对照为 [IOPMrootDomain.cpp](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOPMrootDomain.cpp#L532)
和 [kern_shutdown.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/kern_shutdown.c#L74)。
调用到 `A7EDB24` 时 X0 是原容器，LR 是 `A71BDEC`，设备 vnode 上的 `SI_MOUNTEDON` 仍然置位。
`--scope registered` 对齐 100 段、6,394 个指令地址、158,622 条指令及 74,480 次有序访存。

### 事务 424 与设备句柄的释放

`apfs_nx_volume_detach_check.py` 从容器的事务链读出各节点和缓冲区。释放端的分配器视图使用原分配点已发布的软件 zone 与统计指针。
匹配条件是 KC 中的名称、类型签名两项重定位目标及标志和长度。设备单槽补齐沿用 `apfs_nx_unwind_check.device_stock` 的页描述和空闲槽。
下表按进入 `nx_unmount` 时的 APFS 字节计数计算累计差额，I/O 字节计数为另一个口径，不能相加。

| 执行位置 | 原指令产生的状态 | APFS 累计减少 |
|---|---|---:|
| `A7EDBDC` | 归还 56 字节的整理状态，容器偏移 0x368 清零 | 56 |
| `A7EDBE4` | 容器偏移 0xF0 清零。reaper 引用字从 0x14000000000 降到 0x4000000000，仍留在缓存 | 56 |
| `A80F014 → A7EDC30` | 事务标志从 0 到 1，传入容器和 8，调用返回 0 | 56 |
| `A80C55C → A7EDDE4` | 四个 144 字节节点和八个 4096 字节缓冲区逐一清零并归还。此时事务管理器还在 | 33,400 |
| `A7EDE0C` | 归还 232 字节事务管理器，累计少两把互斥锁 | 33,632 |
| `A7EDE54` | 类型 0x88000002 经原表项分派至 `A7F0564`，释放 4096 字节数据及 272 字节对象 | 38,000 |
| `A7EDE80` | 归还两个 16 KiB 设备缓冲区、带终止符的 8 字节设备名和 1384 字节句柄 | 72,160 |

4 KiB zone 的两组槽初始分别有 4、3 项。前五次归还填满原空闲组，交换用途后其余三项进入原分配组，最终两组分别有 8、7 项。
两边都逐项核对原有地址和八个事务缓冲区的地址。此时 I/O 字节计数共减少 65,544。
`nx_unmount` 以尾调用把缓存交给 `A7F1064`，SP 恢复到入口，LR 仍为 `A71BDEC`。
`--scope detach` 对齐 26 段、1,596 个指令地址、21,644 条指令及 154,372 次有序访存。

### 缓存清理的顺序与 XNU 分配器

两档软件内存都从 `nx_unmount` 的原尾调用进入缓存回收。全局管理器中的三个计数分别扣除本容器对应的值。
在 `A7F1108`，`sub v0.2d, v1.2d, v0.2d` 同时扣减两个 64 位计数。旧翻译漏掉了高半部，第一次差异出现在
`A7F110C` 的第二笔写入，残值为 524,288。修正两路向量减法，补齐原子 `LDCLR` 后，原指令与标量 C 两侧都写出 0。

| 软件配置 | 指针表 | 到首次缺少分配区为止，按类型首次释放的顺序 | 自进入缓存清理起 APFS 计数减少 |
|---|---:|---|---:|
| 512 MiB | 8 KiB | reaper、reap list、卷、OMAP | 62,180 |
| 8 GiB | 32 KiB | reap list、reaper、OMAP | 70,828 |

两个 OMAP 均已归还。相同类型复用同一分派表项，故按返回的槽逐个检查对象。
8 GiB 配置中的卷在后续回收阶段释放。两档的三个全局计数初值分别为
(10,240,000, 524,288, 10,240,000) 和 (41,222,144, 524,288, 41,222,144)，随后都变为 (0, 0, 0)。
`--scope drain` 在两档分别比对 17、13 段，共 1,503 个指令地址、58,596 条指令和 157,335 次有序访存。

4 KiB 分配区的两组槽都满后，`80887C4` 首次读取 `zc_magazine_zone`。
该字段由 [zone_init](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L10465-L10468)
创建。磁盘映像里该位置的零值不适用于启动后的运行现场。默认分支在此保留缺读。

`apfs_nx_volume_recirculate_check.py` 使用另一组明确的输入。在释放 OMAP 前给回收队列提供一个空的 magazine，
为原空闲组单独留出 16 字节头，将原有槽内容照原序移入，避免覆盖另一组的末两个元素。
[XNU 的回收逻辑](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L5844-L5886)
随后从队列弹出该空组，将已满的八个地址交给回收队列，原本等待归还的 4 KiB 缓冲区进入新组的首槽。
两个分支各自留存，后面的设备关闭使用这个具有空组的分支。

`--scope recirculate` 对齐 26 段、1,433 个不同指令地址、18,439 条指令、79,869 次有序访存。
原指令释放空闲区间缓存、spaceman、容器、2048 字节辅助数组及对象缓存，经 `A71BDEC` 回到 APFS 调用方。
软件计数此时为 432。随后 `vnode_clearmountedon` 清除挂载标记，`A71BE3C` 调用 `vnode_getwithref` 重新取得 I/O 引用，
`A71BE58` 调用 `vnode_close`，模式为 3。

### 为什么在关闭阶段发现打开模型少了一份引用

按 [vn_open_auth_finish](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_vnops.c#L185-L202)
及 [vnode_ref_ext](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L2332-L2372)，
带 `FWRITE` 的打开在持有 I/O 引用时还会增加写计数。早期输入直接指定使用引用，关闭时原代码走到了写计数诊断。
现在从打开阶段执行两段原始函数，并从那里重放至关闭。以下按使用引用、I/O 引用、写引用的顺序记数。

| 位置 | 三个计数 | 发生的操作 |
|---|---|---|
| 路径解析给出的块设备 vnode | 0 / 0 / 0 | 模型输入给出 vnode 身份 |
| `vnode_getwithref`（`81A50D4`）返回 | 0 / 1 / 0 | 取得 I/O 引用，`v_references` 从 0 增到 1 |
| `81A4C3C` 返回 | 1 / 1 / 1 | 使用栈中 0x13 作为打开模式 |
| 登记时的 `vnode_put` 返回 | 1 / 0 / 1 | 归还临时引用 |
| 关闭入口 `81A9740` | 1 / 1 / 1 | 重新取得 I/O 引用 |
| 进入 `VNOP_CLOSE` 前 | 0 / 1 / 0 | 块设备先释放使用和写引用 |

最后一行对应 [vn_close 的特殊设备路径](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_vnops.c#L809-L839)。
`si_opencount` 是另一项计数。单独从已保存的打开帧执行 [spec_open 的块设备成功尾部](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/miscfs/specfs/spec_vnops.c#L456-L462)，
采用前述外部打开成功条件，令 `81E0DF8` 写出 1。只将这个结果接到关闭帧。设备驱动的打开过程仍由该条件替代。

### 关闭设备的实际停点和调用方对照

1. 先前 XNU 初始化样本给出 `VNOP_CLOSE` 为槽 9、`VNOP_INACTIVE` 为槽 41。按实际 specfs 表，槽 9 进入 `81E0744`。
   [devsw_lock 和 devsw_unlock](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/bsd_stubs.c#L349-L411)
   使用初始空队列，两次 40 字节申请各占 48 字节槽。
2. [spec_close](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/miscfs/specfs/spec_vnops.c#L2838-L2870)
   对最后一个块设备打开执行同步及缓冲区失效。再次持锁时打开次数从 1 降到 0。
   主设备号 1 的关闭槽在固件初始表里是通用占位入口。已登记软件设备使用和 strategy、ioctl 同一张 IOMedia 表的关闭入口 `A15AA54`。
3. `A15AA7C` 缺少第一把运行时锁。独立执行 `A15FF80–A15FF94`，用原有的最后一个 16 字节槽和补充的一个槽，
   经两次 `IOLockAlloc` 写入并持有两把锁。设备记录沿用几何查询的 minor 0，媒体指针存在，扇区大小为 512。
   **真实指令分支保存在 `A15AC44`**。下一步要读取 minor 偏移 8 的 BSD 客户端，该字段在当前软件记录里为零。
   早期几何查询只需要媒体对象。这里缺少可供关闭的客户端、打开状态及其发布过程。

### 对照试验如何与驱动现场分开

`apfs_nx_volume_close_check.py` 保留驱动入口帧，再从两份独立副本回到 `81E096C`。
0 和 6 是调用方实验给定的两个返回值，6 用于检验关闭失败是否覆盖更早的挂载错误。
`target.json.gz`、`C.json.gz` 始终保存缺少客户端时的驱动分支，调用方返回现场分别保存为 `ok-return-*` 和 `error-return-*`。

| 给定的 d_close 返回 | vnode_close 实际返回 | vnode 三个计数 | 设备表 | VFS 组件返回 |
|---:|---:|---|---|---:|
| 0 | 0 | 0 / 0 / 0 | 解除链接，归还 96 字节 | 1 |
| 6 | 6 | 0 / 0 / 0 | 解除链接，归还 96 字节 | 1 |

调用方均恢复 X19–X30 和 SP，最后回到组件哨兵 `A708EEC`。这条带登记项的路径与空表路径有不同的清理过程。
设备计数从 2 回到 1，表头为零。APFS 统计字在释放表项时从 432 减到 336。
分配阶段 `A71C410` 领取槽后，本样本未观察到同一统计字增加 96，故这里分别列出实际槽归还情况和计数器变化。
两者不能直接换算为剩余活跃对象的总大小。

`--scope close` 对齐两档各 28 段，涵盖 2,073 个不同指令地址、58,200 条指令和 29,374 次有序访存。
从路径解析开始的六组新增比对共 308 段、336,953 条指令、505,950 次访问。
连同前面三组，九组共 896 段、679,429 条指令、707,944 次访问。统计包含两档、独立片段、分支、未补输入的停点及条件对照。
各段使用相同软件输入，分别执行 21G93 与 21G101 对应成员的指令，比较寄存器帧、执行顺序、声明内存和访存事件。
这组数衡量所列样本，不用于估计完整系统的复原比例。

### 从上一个卷入口存档继续

恢复 `20261230-apfs-volume-enter.tar.gz` 及其前置存档，保留两份本地内核映像。
新存档 `20261230-apfs-volume-registration.tar.gz` 保存两侧阶段现场、XNU 操作表序号和二次构建回放输入。
在仓库根目录、既有 WSL 研究环境中依次运行以下程序。若只检查归档的两个构建，恢复新存档后执行第二段循环即可。

```sh
set -e
d=research/vm_upl_lifetime
for part in path register lookup registered detach drain recirculate close
do
    python -B "$d/apfs_nx_volume_${part}_check.py"
done
for part in lookup registered detach drain recirculate close
do
    python -B "$d/apfs_nx_build_binding_check.py" --scope "$part"
done
```

## 从打开到关闭的内核对象交接

目标是保留原固件实际产生的状态和次序。模型控制器的“未覆盖”与固件的错误返回分别处理。关闭尚未返回时，控制器不向上层提交任何结果。下表区分 XNU、私有文件系统和 I/O 驱动各自承担的工作。

| 交接 | 独立 C 的输入与动作 | 停点或输出 |
|---|---|---|
| [XNU 打开引用](apfs_nx_vnode_open_reference.c#L33) | 保存的块设备 vnode、模式、路径解析和打开返回条件。执行 `vnode_getwithref`、`vnode_ref_ext`、发布、`vnode_setmountedon` 和 `vnode_put` | 使用、I/O、写引用依次为 0/0/0 → 0/1/0 → 1/1/1 → 1/0/1。独立的成功 `d_open` 尾段贡献 4 字节打开计数 |
| [APFS 取回同一设备](apfs_nx_mount_error_reference_check.py#L151) | 中间卷与容器清理仍由保存的现场提供。把上一步生成的 256 字节 vnode 和 32 字节 specinfo 交给关闭前的调用方，清占用标志，再取 I/O 引用 | `v_references` 由 1 变为 2，三种引用均为 1，打开次数为 1。按实录比较 40 次非栈访问和 `vnode_close` 的实参 |
| [XNU 关闭和分派](apfs_nx_spec_close_reference.c#L175) | 沿用同一份内存。先释放使用及写引用，检查设备计数和空队列，随后分派至已登记的块设备驱动 | 不提供驱动结果时保留待返回状态。原指令实录继续到缺少 BSD 客户端处，此时设备锁仍由当前操作持有，I/O 引用为 1 |
| [关闭调用方与 VFS 返回](apfs_nx_mount_error_reference.c#L100) | 分别给出驱动返回 0、6。归还设备锁和 I/O 引用。保留关闭结果并执行调用方的原清理次序 | 两组均在设备表锁内摘下表项、清零并归还 96 字节、更新统计、解锁。外层取回早先的挂载错误 1。设备表头为空，计数为 1 |
| [未打开媒体的完成回调](apfs_nx_media_result_reference.c#L115) | 独立的写入样本。原初始化产生访问值 0，完成回调传输 0 字节。取 `b_bufsize` 写残量，读取指定构建的内核错误转换表，按次序写错误号、错误标志 | `b_resid=4096`、`b_error=13`、`B_ERROR`。调用 `complete(0)` 时方向参数仍为 0 |
| [交给缓冲完成逻辑](apfs_nx_media_result_reference_check.py#L140) | 用写入错误字段前的日志返回现场提供其他状态。交给下游的 336 字节缓冲头来自上一步 C，4096 字节内容来自请求 | `buf_biodone` 消费错误，异步提交返回 0。块 65550 移出在途队列，进入块 8874 的分发入口 |

每种内存配置分别对照原指令记录和逐指令 C 记录。独立打开模型共比较 572 次有序访问。打开与关闭交接、外层清理及空设备表对照共比较 940 次选定访问。日志内部、嵌套分配器的私有栈帧和未声明寄存器不在这项比较内。两次媒体测试分别从 21G93 和 21G101 内核读取错误转换函数，使用相同的保存现场。每次测试的四组输入在七个下游节点逐项比较已声明持久内存，累计比较 20,450,388 字节，差异为零。这里统计的是各节点重复比较的字节数。

已有存档恢复至 `../../sptm-boot-region-transition-live` 后，在仓库根目录的 WSL 研究环境执行以下命令。脚本在临时目录编译，只读原始记录。首两条可以独立检查局部投影，第三条直接连接多个 C 模型。

```sh
d=research/vm_upl_lifetime
python -B "$d/apfs_nx_vnode_open_reference_check.py"
python -B "$d/apfs_nx_spec_close_reference_check.py"
python -B "$d/apfs_nx_mount_error_reference_check.py"
python -B "$d/apfs_nx_media_result_reference_check.py" --with-biodone
python -B "$d/apfs_nx_media_result_reference_check.py" --with-biodone \
    --kernel ../recovered-artifacts/vm-vfs-upl/evidence/target/kernelcache.macho
```

## BSD 设备登记与打开、关闭的状态交接

同一设备有三种易混淆的量。XNU 的 `si_opencount` 记设备打开次数，BSD 的 `bdevOpenLevel` 记块设备请求级别，IOMedia 的 `_openLevel` 记向下申请的访问级别。新实验让上一层的 C 输出直接成为下一层的输入。测试平台为 J717AP，系统为 iPadOS 17.6.1。21G93 与 21G101 分别提供指令和访问表，vm 与 8g 的 target、C 文件是四组软件输入。

### 哪些字段来自原记录

- 先从 `apfs-nx-volume-register` 读取模式 `0x13`、线程和设备 vnode。从 `apfs-nx-volume-recirculate` 取设备表项、设备路径和媒体首选块大小。挂载源 `/dev/disk0s1s1` 在这组数据中对应设备 `/dev/disk0s1`。独立实验从该路径给出单元号 0 与分片串 `s1`。真实注册树的祖先遍历和单元分配仍缺。
- 原几何表只声明 1 个槽。长度 80 的记录中，`+8`、`+24`、`+40`、`+56` 四个八字节字段为零，分别对应客户端、名称存储、块节点和字符节点。用原输入运行时，模型报告缺少四项，不提交写入。这个状态码属于实验程序。原关闭现场仍在 `A15AC44`，没有驱动返回值。
- 独立首桶使用新的匿名存储区。三项对象标识只供复制和比较，名称使用本地缓冲区。媒体和首选块大小 512 来自原记录。两版内核各组执行 180 条登记片段指令，得 64 个槽共 5,120 字节、设备号 `1/0`、名称 `disk0s1` 与 `rdisk0s1`。[手写登记函数](apfs_nx_minor_reference.c#L43)与[对应原指令](apfs_nx_minor_reference_check.py#L69)对照完整 80 字节及 23 次有序写入。这里将 16 字节清零拆成两个八字节效果。与旧记录比较时单独列出四项标识，其余 48 字节一致。
- 节点分配、客户保留和属性发布有各自的调用边界。这里比较 `BSD Name`、`BSD Unit`、`BSD Major`、`BSD Minor` 四个属性的实参。保存的匹配字典与 VFS 的设备号一致。目录容量 48，实际计数 0，服务查找返回空，随后资格检查返回 1。[设备身份与空目录](apfs_nx_service_identity_reference.c#L199)仍以旧现场为准。

### 同一记录的两个返回分支

| 位置 | provider 拒绝首开 | provider 同意首开，最后关闭也完成 |
|---|---|---|
| 交给媒体前 | 块打开次数 1，级别 7 | 同左 |
| `IOMedia::handleOpen` | 终止，客户端表为空，媒体级别 0 | 记录客户端级别 7，媒体级别 3，Open 属性为真 |
| `dkopen` | 返回 16，撤销计数和访问级别，80 字节逐字节回到登记后 | 返回 0，保留计数和访问级别 |
| `spec_open` | 不增加计数，仍有一份 I/O 引用，准备解锁 | 打开计数 0 → 1，交给原成功路径 |
| 最后一次关闭 | 无已打开设备，停止在拒绝分支 | XNU 与 BSD 的打开次数均从 1 降到 0，恢复 512 字节块长，80 字节与初始记录一致 |
| 清理后 | `vn_open_auth` 清空 `ni_vp`，归还最后的 I/O 引用，APFS 撤销临时登记并保留 16 | 媒体级别归零，待重新登记标志为 1。驱动侧条件返回 0，VFS 仍返回资格错误 1 |

原先的写请求样本在掩码前直接给入 3。新实验从打开模式取出读写和共享锁，计算出请求 7。两版的 8 × 8 访问表与公开源码 64 字节逐字节一致。首个客户端选择第 3 行、第 7 列（从 0 起），表项 3 解码为聚合值 7，按读写掩码后得到 3。这解释了两个条件为何能写出相同的媒体级别。旧样本的输入仍记为 3。

[整链检查](apfs_nx_media_lifecycle_check.py#L124)在 provider 未知时首先停下，再给出两种条件。接受分支沿用原来的路径解析成功、`vn_open` 成功、APFS 中间清理帧及库存。关闭模式为 3，打开模式为 `0x13`。已保存的普通新 IOService 有独立的初始化来源，`ExpansionData` 的 `fRegistryEntryGenerationCount` 和缓存代数同为 0，返回空 provider。原媒体的该字段未声明，保留四组原始缺读。[独立对象对照](apfs_nx_provider_identity_reference_check.py)说明了两种对象的来源。

### 从驱动拒绝到挂载组件返回

单独给定 `vn_open_result=16`，从 `81A96EC` 进入包装层返回段。[失败对照](apfs_nx_vnode_decline_reference_check.py#L34)在两版内核、每版四组现场中分别执行 338 条指令。每组 53 次有序访问与 [C 返回段](apfs_nx_vnode_open_reference.c#L164)一致。先归还 464 字节的 `vnode_attr` 槽，跳过 `ni_vp`，把 `*vpp` 写为零，再归还 416 字节的 `nameidata` 槽，最后携带 16 返回 APFS。该独立包装层检查给定 16，用于与下述跨层结果比较。

[完整拒绝分支](apfs_nx_open_failure_check.py#L140)从未知的两个打开结果开始。以已有查找结果、XNU 操作序号、无争用设备锁库存和独立的媒体登记为前提。四组输入的 vnode 向量均选择序号 7。提供者拒绝后，`dkopen` 撤销块设备打开，产生 16。`spec_open` 解锁，`vn_open_auth` 清除路径结果并调用 `vnode_put`。现场的 `v_freelist.tqe_prev=0` 走队列提前返回。计数已清零，先保留缺少全局回收策略的停点，再从同档 `apfs-nx-volume-lookup` 的 `released` 入口取四字节声明值 0。解锁后 `vnode_put` 返回 0，`vn_open_auth` 原样传出 16，无重试。这里不再单独给定包装层错误。

[APFS 临时登记撤销](apfs_nx_vnode_open_error_result_reference.c#L98)接收包装层已清理的内存。登记计数由 2 降至 1，表头为空，临时 96 字节项归还。`A780054` 停在诊断调用前，`W27` 和外层错误槽均为 16。[后续独立分支](apfs_nx_open_error_caller_reference.c#L95)给出诊断完成，按 324 字节扣减 APFS 请求记账，按 384 字节归还分配器槽，恢复保存寄存器和栈，返回 16 到实验组件哨兵 `A708EEC`。两档计数依次为 150296 → 150200 → 149876、174872 → 174776 → 174452。原生 VFS 上层帧尚缺。

### 复现入口与源码版本

在仓库根目录使用有 GCC、Unicorn 和 Capstone 的研究环境。保留原有两份内核、`../../sptm-boot-region-transition-live` 下的 APFS 记录及独立对象样本 `../../avd-registry-object`。公开源码取 Apple [IOStorageFamily 的固定提交](https://github.com/apple-oss-distributions/IOStorageFamily/tree/e45fbe30a7879e0b16e26dddb78538f1b00e0bff)，用来解释语义和核对访问表。匹配的结构大小、字段和次序由目标样本决定。

```sh
rev=e45fbe30a7879e0b16e26dddb78538f1b00e0bff
src=../recovered-artifacts/sources/IOStorageFamily-e45fbe30
mkdir -p "$src"
for f in IOMedia.cpp IOStorage.h IOMediaBSDClient.cpp; do
    test -s "$src/$f" || curl -fLsS "https://raw.githubusercontent.com/apple-oss-distributions/IOStorageFamily/$rev/$f" -o "$src/$f"
done
d=research/vm_upl_lifetime
python -B "$d/apfs_nx_media_lifecycle_check.py"
python -B "$d/apfs_nx_vnode_decline_reference_check.py"
python -B "$d/apfs_nx_open_failure_check.py"
python -B "$d/apfs_nx_provider_identity_reference_check.py"
```

复现时主程序输出 `PASS_APFS_NX_MEDIA_LIFECYCLE` 和两版内核的分组结果。可加 `--output` 将两条分支的计数和外部输入写成 JSON。完整拒绝分支输出 `PASS_APFS_NX_OPEN_FAILURE`，独立对象测试输出 `PASS_APFS_NX_PROVIDER_IDENTITY_REFERENCE`。本组实验单列，不累加到此前的 896 段。
