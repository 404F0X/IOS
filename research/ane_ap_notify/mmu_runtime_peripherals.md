# 同reset有限外围输入与初始化续接

目标为T8132 ANE UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。
从已保存的configuration `99e68` Frame继续同一对象、堆、页表、架构域和
调用栈。此支线继承此前明确的软件CPU/MMU/cache/AIDR profile，并新增明确
的软件外围输入。原Device未知现场仍在 `Q/ane-mmu-runtime-configuration`。

## 输入和可恢复接口

`FiniteASC`直接接入 `mmu_runtime_io` 的Device接口。初始CLI必填五个独立
read32值，分别用于 `40/40/40/400/80c`。每个事务按实际PC、VA、PA、宽度、
MAIR和方向匹配；五个write只进入sink。后续read始终消费各自声明值，
与前次write无关。任何其他事务严格缺输入。

到实际 `97b0c` 缺写之后，`--accept-irq-programming`可明确接收37个有限
write：`c88`、16组`a00/a80`、`1000/1004`、两次`1018`。这些值均由目标
代码从本机对象/掩码buffer计算，新增Device read值为0。写入不进入普通RAM，
不产生未定义的硬件副作用。

到实际 `94638 MRS CNTFRQ_EL0`缺失之后，`--frequency`可声明软件频率；
当前运行明确选择48,000,000Hz。其来源保存在source中，设备实际频率仍未知。
每次读取CNTPCT或未声明的寄存器仍需新的真实输入或明确软件profile。

在实际`97acc/VA2e0001018`边界，`--irq-enable-read32 2`新增独立软件观测，
并接收随后`97ae8`的mask写。该值独立声明，先前的写记录不充当读取来源。
继续到实际`a56e4`后，`--accept-mailbox-write`仅接收一次4B写：
`VA2e0004100 → PA501604100`；写值由原指令的X8产生，不新增读值。
两次admission均在目标继续前保存，原未知现场保存在各自前序stage。

随后每次实际`97acc/PA501600a94`缺读，`--irq-read32 0`只准入该次独立
软件读及其随后`97ae8`写sink。本批在port位置50、52、55、57分别声明，
四个0互不推导、各消费一次。第二邮箱在位置54的实际`a56e4`再准入一次
`--accept-mailbox-write`，写值仍由本机对象和原指令产生。后续事务按
`continuation_transactions`的原时间顺序追加，不能把所有读和写重新分组。

## 明确的未打补丁文件输入

实际`96c64`读`ECDB0/4B`和`97284`读`ECDDC/4B`先各自保留缺失现场。
之后`--cold-power-word`准入原文件中的4字节零值，`--cold-tunables`
准入整个`_rtk_tunables ECDD8..ED478`、1696字节声明区。前者属于
`_rtk_power ECA70..ECDD8`，文件偏移F0DB0；后者文件偏移F0DD8，版本字
`ECDDC=FFFFFFFF`。原码按unsigned比较将该版本排除，未把它改为0。

准入绑定同一payload UUID、S_REGULAR文件区间、零重定位且无动态fixup
命令；整个范围在同一原16KiB Normal leaf内，PA=data_delta+VA，当前Bus
没有写过其中字节。仅扩展只读文件视图`initialized_data`，新增可变RAM为0，
原Frame/架构不变。之后实际9684还按相同规则准入D8890的8B `__const`
literal slot；新增文件视图共1708B，新增可变RAM仍为0。
此输入明确选择**未打补丁的冷文件支线**；原生预启动
patch值仍缺。`93440/94330`是后续电源恢复计数写者，不能晚插为初始化。

## 逐次架构输入与64位Device访问

`--sysreg-read VALUE`只在已保存的实际私有MRS故障处准入一次读，绑定
PC、原字和寄存器编码。`Architecture`分别消费自己的有限观测计划，
每次原读取生成一条事件；`self.values`中的先前MSR值不充当读取来源。
当前软件声明为96EC4的13579BDF2468ACE0和970B0的89ABCDEF01234567。

`--accept-sysreg-write`只在实际私有MSR故障处接收当前源寄存器值，记录
一个有限write sink。后续同寄存器的读取仍需独立观测。目标setter在96EB0
实际写1；后续功耗路径96E60/96E64的源是`MOV W8,#-1`，零扩展后为
00000000FFFFFFFF。固件先读取并保存+34/+38，再写1，原生初值仍缺。

`--device-read64 VALUE`在实际96EFC或96F84的LDR处按原基址/立即数或
寄存器偏移重新计算地址，确认当前原页表路由到Device，再仅接一个8B
观测。96F84的完整A5910 helper产生offset51838，variant17才是51C18；
当前分支选bit20，另一变体选bit46。两次明确软件输入分别为
0123456789ABCDEF和4000000000100000，均与先前write无关。

`--counter-sample VALUE`只准入当前CNTPCT_EL0 MRS的一次样本，消费位置
及完整事务随架构快照保存；样本耗尽立即严格停。首次明确软件样本是
100000000，设备的原生计数器现场保留。各次准入均在新target执行前保存。

快照包含完整port事务、位置、独立read值以及新增write计划。Native与
Unicorn分别从相同initial port恢复并独立消费，最后比较完整port状态；
两个执行器不共享可变游标。快照恢复使用显式 `FiniteASC` factory。

## 已接通的状态

原控制叶完成后，原caller调用 `9739c` 控制对象初始化：本机mapper复用
Device区域，真实heap分配四项buffer，初始化19个descriptor与掩码，再调用
`97b04`编程。随后原caller进入timer频率初始化与 `94358` 架构timer类，
从 `97784`开始登记实际IRQ回调。`7c14`是当前栈System Thread/adopt界限；
此前A3988已经真实构造独立栈worker，不能把两种线程创建路径混为一条。

`Q/ane-mmu-runtime-peripherals/checks.json`保存最新逐段结果。原字对照覆盖
完整GPR/SIMD/SP/PC/NZCV、完整RAM、有序写、架构bank/domain和完整Device
事务。目标在对照前保存。通过的stage保留在checks.rows，后继仅检查新段。

累计 **175789条原指令通过**，45个保存stage中一个是零退休绑定诊断；
本批在此前29184条结果之后新增146605条，旧段不重跑。两个邮箱初始化
真实返回`9e534/9e544`，缓存控制器返回`9e564`，服务初始化返回`8564`，
随后registry reserve和调度记录池预留均完成，原配置constructor/caller
真实返回 **`7c14/error0`**。这份checkpoint是后续System Thread的真实父状态。

同Bus已产生worker `D8AC0`、context `2000583C90`、自分配stack800；它的
constructor没有写TPIDRRO。服务初始化真实把优先级62改为63、状态设为2，
再退出保护区。registry由8项增长到256项，新表`2000582C60`保留worker ID0，
旧表`D8A30`通过真实free/coalesce释放。调度32B记录库存0→2048，原代码
执行256次malloc256，全部来自本机运行时heap。

端口保存63个已提交事务，其中独立读13次、write sink50次；此前每个`1018`、
`a94`、`40`及Device64观测仅用于各自那次读取。两个私有MRS、一个MSR sink和
一个CNTPCT样本也是独立明确软件输入，原生未知现场仍保留。

独立C已消费此支线实际输入：

- [Device叶](mmu_runtime_device.md)：同reset五次RMW，普通RAM保持不变。
- [控制对象构造与编程](mmu_runtime_irq_controller.md)：真实mapper与堆，
  四次分配、19个descriptor、完整非栈RAM及37次Device写。
- [架构timer与IRQ整链](mmu_runtime_irq_registration.md)：从94358经真实
  97784登记、976b8启用到97acc缺读；71次规范C写与全部非栈RAM/架构一致。
- [IRQ enable续接](mmu_runtime_irq_registration.md)：从保留97acc现场消费
  独立read2，真实8词返回944b4；完整GPR/SP/PC/NZCV、IO和非栈RAM一致。
- [clock mux](mmu_runtime_clock_mux.md)：八项command和时间包装器已实现；
  原21组ABI/1607词保留；本批再接真实deadline生产者、锁/IRQ记账，
  19组新ABI/1664词通过。
- [SIMD补充](mmu_runtime_peripheral_vectors.md)：新SHL/CMLT/BSL的49例/51词
  完整32向量寄存器对照通过，包含别名和64位向量高半清零。
- [邮箱初始化](mmu_runtime_mailbox_controller.md)：command1经真实mapper、
  IRQ登记/enable及真实signal/post，第一对象已返回`9e534`。
- [第二邮箱整链](mmu_runtime_mailbox_lifecycle.md)：从同Bus实际caller生产
  `DA460`参数；两个mapper、三次IRQ登记、九次真实heap分配及最终signal
  返回`9e544/W0=0`，255原store/295规范C写、6348464B完整非栈RAM、
  14架构动作及bank/domain/port54→59一致。
- [信号同步](mmu_runtime_sync.md)：9a97c真实CAS、返回及竞争边界，8组新
  ABI/184词；显式单PE串行执行条件，已接实际DA420/DA500对象。
- [回调向量](mmu_runtime_callback_vector.md)：真实heap/realloc/copy/free，
  本机192B分配和cap12/count1已接邮箱；另22注册/2801原词覆盖多次扩容。
- [缓存控制器](mmu_runtime_cache_controller.md)：从96c14完整C调用真实
  6MiB/384页mapper、两次tuning及955bc/A0224，实际分配16/40B节点；
  getters、Device64和锁/MSR setter均接入，真实返回9e564，460规范有序写、
  6348464B完整非栈RAM、407架构动作及bank/domain/port61一致；commands2..8
  新8ABI/2222原词、真实active IRQ记账4ABI/612原词通过。
- [调谐RMW](mmu_runtime_tunables_check.md)：6新ABI/772原词覆盖32/64位
  Device RMW、版本选择、count/sentinel与准确缺读/缺写；与主线输入分列。
- [调度初始化与priority/记录池](mmu_runtime_scheduler_init.md)：真实空
  `_rtk_threads`初始化、worker优先级62→63与库存0→2048；记录池完整C
  scope7426规范写、6348464B RAM和1539架构事件一致，实际分配256次256B。
- [线程与registry](mmu_runtime_thread.md)：实际worker工厂697规范写及5个
  算法点架构动作一致；registry reserve256复用同一增长/heap算法，298写、
  全RAM和33架构动作通过，包含30次真实DC ZVA。constructor与运行中保存态分列。
- [完整服务初始化](mmu_runtime_service_table.md)：从A3988自己的初始RAM
  经真实dispatcher、72B表、工厂、priority及command9返回8564；761规范写、
  6348472B全非栈RAM、20实际架构事件/bank/domain/port63一致，没有callee
  返回服务、写回放或来自后继阶段的RAM。

`Architecture`将CNTP_CTL的MSR值作为已发出控制写保存，后续94544的MRS
需要独立读取接口。交叉对照[QEMU v9.0.0的gt_ctl_write](https://github.com/qemu/qemu/blob/v9.0.0/target/arm/helper.c)，
该实现只更新控制位，ISTATUS由timer状态维护。新增host guard复现旧通用
bank直接读回先前写值0，修复后准确缺输入且架构/Device状态不变，guest0。
结果在 `Q/ane-mmu-runtime-timer-read-guard`；原未知读取现场保留。

早期曾在restore加载map.so之后覆盖同路径，dlopen继续使用旧handle，在
9739c未退休任何指令。该stage原样保留并单独按完整Frame/RAM/架构/port
不变检查，标记 `HOST_PRESERVED_STALE_MAP_BINDING_DIAGNOSTIC`。
已改为先build再restore；它不计入目标原指令数。仅改变外围输入时复用
现有映射库，新增目标代码窗口时才重新编译。

## 运行

仅在新增实现或输入时运行；已有结果直接恢复。

```text
.venv/bin/python research/ane_ap_notify/mmu_runtime_peripherals.py \
  --read32 0xa5a50000 0x13579bde 0x2468ace0 0x1 0x80000002
.venv/bin/python research/ane_ap_notify/mmu_runtime_peripherals_check.py
```

新code窗口用 `--resume`从保留Frame接续；实际97b0c边界可再加
`--accept-irq-programming`，实际94638边界可再加 `--frequency 48000000`。
实际97acc/1018边界可加`--irq-enable-read32 2`，实际a56e4边界可加
`--accept-mailbox-write`；这些选项只匹配各自已保存的具体请求。
实际后续97acc缺读可另加`--irq-read32 0`，每次都需独立声明；96c64和
97284的冷文件分支分别需`--cold-power-word`与`--cold-tunables`。
私有MRS、Device64和CNTPCT在各自实际缺失点使用前文逐次输入接口。
实际A56A4的`--device-control-read32 0x2468ace1`仅接一次fresh读及随后99E2C
的已绑定mask-write sink，原代码实际清bit0后写2468ACE0，旧40观测不复用。

到达已保存的7c14后，由`mmu_runtime_thread.py --parent
../../ane-mmu-runtime-peripherals --output ../../ane-mmu-runtime-thread/adopt`
继续同Bus当前栈System Thread；该后继的具体已验证范围见线程文档和STATE。
每次新target保存后再检查，原父前缀不重放。代码窗口、软件输入、原Frame、
RAM和所有事务在 `source.json`、各target与admission中；当前停点以checks为准。

恢复包[`20261211-ane-scheduler-thread-runtime.tar.gz`](../../recovery-data/20261211-ane-scheduler-thread-runtime.tar.gz)
相对Q解压，含387文件/248,719,080B原始/10,514,184B压缩。保存本页45个
stage、独立架构/Device/冷文件admission，以及新增缓存控制器、调度/记录池、
服务表/线程/registry和实际adopt三段输入/原字/C结果。还包含社区DART访问
权限及快照隔离修前修后证据；旧恢复包继续保留，生成so/o/pyc排除。
