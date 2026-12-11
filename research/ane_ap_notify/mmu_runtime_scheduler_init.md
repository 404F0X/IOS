# ANE 调度初始化 9C3FC

`runtime_scheduler_init` 对应 `[9C3FC,9C49C)`，接受实际 X0 flags、W1 interval
及 caller LR，通过现有 `mapper_bus` 写回当前 Bus，使用既有 callee ABI。
它按原顺序执行八次写入，包括回调槽先清零再安装的两次写，不预置成功输出。
缺少任一写入时，立即返回 status2 与原 PC/地址/宽度；保留此前已完成写入。

| 原 PC | 目标 | 生产 |
|---|---|---|
| 9C41C、9C420 | 50AC68、50AC78 | 先清零两个回调槽 |
| 9C424、9C428、9C42C | 50AC29、50AC2A、50AC2B | 字节 0、0、1 |
| 9C440 | 50AC38 | W1，实际主线传入 10000 |
| 9C45C、9C460 | 50AC68、50AC78 | 原 ADR 生产的 9C49C、9C4B0 |

固件 UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` 的 `_rtk_threads` 节为
`[4B8000,4B8000)`，size0。因此 flags.bit0=0 时，原循环第一次比较即退出，
不读取 descriptor、不调用线程工厂 9B200。flags.bit0=1 直接走相同发布尾部。
此组件绑定该目标镜像的空节；非空节不在此 API 的适用范围。

安装的 9C49C 回调通过 9CB84 为 D9E30 arm 定时事件；9C4B0 经 9CBE4 cancel。
这两条生产者属于后续组件。已有 `runtime_clock_deadline_reference` 实现对应
DA248 队列的 9CCB0 查询。当前函数不消费时钟、架构或 Device 输入。

调用关系的证据是原固件静态顺序；首线程是否已建立取决于当前 Bus 的动态链。

`mmu_runtime_scheduler_init_check.py --stage <saved-stage>` 从该 stage 自己的
initial RAM 执行 C，截取真实9C3FC入口至 caller LR 的原访问进行对比，包含
全部非栈 RAM、有序非栈写以及架构、翻译域和 Device 不变检查。没有 guest 或
Unicorn 执行入口，证据先写 `Q/ane-mmu-runtime-scheduler-init/input-target.json.gz`。

实际 stage35 的 `[9C3FC,首次855C fetch)` 共33条原指令；C 对照结果
`PASS_SCHEDULER_INIT_SAME_RESET`：8次有序写、39字节、完整6,348,464字节
非栈 RAM 一致，architecture/domain/Device 不变，线程工厂调用0次。
结果保存于同目录 `checks.json` 与 `C-observed.json.gz`。

## 实际优先级变更 9C150

`runtime_scheduler_priority` 实现真实 `9C150→9BF84`：读取当前 Bus 的 thread
base priority；发生变化时持有 `50AC34` 锁，更新 thread+29，遍历 D9E08
继承链，重算并写 thread+28。对于 ready 状态，按原 `9BA40` 算法从旧队列
移除，再按 `9B66C` 算法插入新队列；相应更新64位 ready mask 和32位计数。
算法复用现有 thread/bootstrap_scheduler 的队列规则，通过当前 Bus 直接读写，
保留原 PC 与写顺序，不导入其运行状态。

wrapper 在变化后真实进入 `9B6C0`。当前同 reset 的 current-thread 全局为4，
原分支直接解锁、恢复 IRQ 后返回，此分支已实现。其它 current 分支严格停在
`9B6FC→94754`；state3 的 `9B030` 使用现有 invoke ABI，缺实现即停。活跃 IRQ
accounting 路径保留原 clock/accounting callee 边界。

每次原 DAIF MRS 都通过 `MAPPER_MRS=8` 与原始指令字读取当前 Bus 架构 bank；
DAIFSet/Clr 使用现有 action 接口。本路径没有读取 TPIDRRO，不补充该寄存器值。

stage40 的实际 caller LR 为 **A3A04**。`--priority --stage
actual-finite-device-caller-40-code-9c150` 只检查新 priority scope，未重跑初始化。
`Q/ane-mmu-runtime-scheduler-init/priority/checks.json` 为
`PASS_SCHEDULER_PRIORITY_SAME_RESET`：

- 真实 thread D8AC0，base priority62→63，effective priority63。
- scope229条原指令；15次非栈写、90字节、19次非栈读，按种类/PC/地址/宽度/值
  对齐后次序一致；STP16按两个8字节 beat 比较。
- 完整6,348,464字节非栈 RAM 一致，7条架构事件及最终 bank 精确一致。
- translation domain、Device端口与MMIO历史保持一致；新增 guest/Unicorn 执行0。

同目录 `input-target.json.gz` 先保存 stage40 自己的 initial RAM/架构与精确
scope；C 只从该初始状态执行。原写仅用于 comparison-only RAM oracle。

## 调度32字节记录池预留 9B0E8

`runtime_scheduler_pool_reserve` 实现 `[9B0E8,9B128)` 和 `[9A890,9A950)`。
请求数量为两个参数的32位乘积。它读取当前 Bus 的 `50A59C` 可用计数，库存
足够即返回；不足时先释放调度锁，调用真实 runtime heap 的 malloc256，
将每块的8个32字节记录串接，重新加锁更新 `50A590` 链首及 `50A598/50A59C`
两个计数，然后继续原循环。分配失败返回原状态 `80000005`。

allocator/free-list 和 heap mutex 复用 `mmu_runtime_heap.c` 的现有算法。
include 时通过局部宏把 get/put 自带的原 PC 传给 Bus，保持 heap 写原 PC，
不改共享文件。Bus 的实际读写负责 backing 检查，不添加 probe 观察。
heap 尚未初始化、guard不符、mutex竞争保留严格原停点；没有分配返回服务。

stage44 initial RAM 的实际可用计数是0，请求2048；scope精确为
`[9B0E8,首次8594 fetch)`。本次真实执行256次 malloc256，将可用记录数增加到
2048。`Q/ane-mmu-runtime-scheduler-init/record-pool/checks.json` 为
`PASS_SCHEDULER_RECORD_POOL_SAME_RESET`：

- 120170条已保存原指令；C 只执行这一个新实际输入，guest/Unicorn新增0。
- 6914条原非栈写，按8字节beat归一化为7426条，53,256字节，原PC/地址/宽度/
  值及顺序一致；完整6,348,464字节非栈RAM一致。
- 1539条实际 MRS/DAIFSet/Clr 事件及最终bank一致，domain/Device不变。
- 架构对照截取本scope的原事件前缀，stage44在8594后的DC ZVA属于后续caller。

运行 `--pool-reserve --stage actual-finite-device-caller-44-code-9b0e8` 只消费新
stage44及其自己的 initial RAM；旧priority和调度初始化均未重跑。同目录保存
先写的 `experiment.json`、`input-target.json.gz` 与 `C-observed.json.gz`。
