# CEnvironment 运行时资源池初始化

目标 H16 ANE 固件 UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。
`1DC20..1DEDC` 的断言引用 `B7C2F` 处的
`./ffw64_rtxc/ffw/rtkit/CEnvironment.cpp`；这里按可证的类与业务命名，
原二进制没有保留此方法的 C++ 符号。

实际配置 caller 在 `7CA4` 把已有环境对象 X19 传给 X0，`7CA8 BL1DC20`。
主函数成功返回 `7CAC`。其后开始构造 ISRManager，并在 `7CC4` 发布至
环境 `+108`，因此 `7CAC` 是本组件与下一业务的自然边界。

|构造次序|真实入口|请求字节|count 来源|环境发布|静态发布|
|---|---|---|---|---|---|
|QueuePool|`341A0 →340C4`|`58`|`+D0`，64 位|`+60`|`508748`|
|MailboxPool|`2AF1C →2AE44`|`60`|`+C0`，64 位|`+58`|`5086F8`|
|ResourcePool|`34960 →347DC`|`58`|`+D8`，64 位|`+68`|`508758`|
|SemaphorePool|`34BF8 →34ABC`|`58`|`+E0`，64 位|`+70`|`508760`|
|SignalPool|`37378`|`60`|`+E8`，64 位|`+78`|`508798`|
|TimerPool|`3AC14 →3AB3C`|`58`|`+F8`，64 位|`+88`|`5087B0`|
|TaskPool|`37E98 →37680`|`D8`|`+F0`，32 位|`+80`|`5087A0`|

表内数字按十六进制。所有对象的 X1 为目标原字符串，X2 为同一环境对象，
X3 为原 LDR 指令读取的 count。分配通过当前 Bus 的原 method heap 与
runtime fallback 算法计算；构造器与批量队列/资源算法由
`mmu_runtime_environment_pools.c` 提供。

`1DEDC..1DFFC` 是主函数内部的 ResourcePool helper：构造后两次执行
`34A70 →3464C`，把原队列取出的 mutex 分别写环境 `+40/+48`。
尾调用 `33098` 用真实写者把 `1E190 /1E1C8 /tree_resource` 发布到
`508730 /508738 /508740`，使后续父对象 registry 调用真实 lock/unlock hook。
主函数最后在 `1DD80` 从 SemaphorePool 取得一个资源，`1DD88` 发布到
`5085C0`，再执行 `9A97C` 的真实 signal/post。

`runtime_environment_initialize` 是单 PE 序列化、非栈函数 ABI：私有输出
临时量保存在 C local；环境、堆、registry、队列和资源的全部实际读写使用
调用方当前 mapper_bus。缺内存、架构输入或未实现 callee 会在原指令位置
返回 strict 状态，并保留此前写入。输入不建立冷全局或分配成功结果。
保存的同 reset 原词 target 由 root 的 `mmu_runtime_environment.py` 生产；
本模块 checker 仅读其 initial 状态执行独立 C，不执行 guest 或 Unicorn。

TaskPool 的 accounting 查询通过本组件的实际 `A4490/A46EC` 算法组合：
`9B648` 获取当前 registry mutex，`A4590` 按 feature、记录 ID 和原
`B42F8` selector 字节选择当前 accounting 对象；普通 ID 通过真实
`9BF28` 的 IRQ/spinlock/registry 查询得到。`A4698` 双读时间与累计值，
FIQ 路径同时扣除对象 `+10` 并按原 DAIF 保存/恢复顺序执行。
需要当前时间时经真实 clock vtable 调用 `94644`，换算经 `99B4C`。
`94660/946C4` 内的 active accounting 直接复用已实现的
`timer_accounting_start/end/phase`，counter 由调用方当前有限架构接口消费。
稳定快照在本单 PE ABI 内观察到非稳定数据时保留原回跳边界，等待并发写者
不属于该序列化函数接口。

## 同 reset 整体 C 结果

`../../ane-mmu-runtime-environment/C/checks.json` 记录唯一一次整体 C 首跑
`PASS_SAME_RESET_CENVIRONMENT_C`：入口 `7CA4`，精确停在真实 `9B764/SVC`
（`D4000001`），与 root 保存的七段原词执行比较。全部 **179,411 次非栈读、
100,185 次非栈写**的顺序、原指令 PC、地址、宽度和字节一致；完整
**6,348,464B 非栈 RAM**、全部架构 bank/events/inputs/domain 及 Device 一致。
分配算法实际计算 **3,274 次**分配。该 C 检查执行 guest/Unicorn/旧 C 各零次。
root 的七段原词/Unicorn 共 **1,752,379** 退休指令；scope 另有六次缺代码
fetch，checker 的 `original_fetches_in_scope=1,752,385` 保留这一区分。

|已发布池|同 Bus 地址|
|---|---|
|QueuePool|`20006BA640`|
|MailboxPool|`20006A2548`|
|ResourcePool|`20006A0458`|
|SemaphorePool|`200069C368`|
|SignalPool|`2000690270`|
|TimerPool|`20006901B8`|

实际 heap/tree mutex 分别为 `20006A03A8 /20006A0388`。TaskPool 构造中创建
TASKTERMINATOR，引出调度请求；TaskPool 的 `5087A0 /环境+80` 发布、print
semaphore 和 `7CAC` 返回仍待这次真实 SVC/线程调度生命周期继续。

检查仅在 `377E8` 实际读取时接入 root 已声明的 `D88A8` 原文件 8B slot。
counter 原 31 项耗尽后，才在原 `94644`/position31 接入 root 的 1024 项
明确软件观测；末位置 `114/1055`。这些观测保留 non-native 来源。
`C-target.json.gz` 在比较前保存完整 C 结果；`input.json.gz` 保留首 stage
initial Frame/RAM/架构及晚准入声明，后续可用 `--cached-reference` 读取 C 缓存，
无需再执行任何已通过行为。
