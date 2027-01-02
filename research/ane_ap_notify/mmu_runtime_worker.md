# 当前 reset 的服务 worker

入口来自当前线程实际 ERET 的 Frame。9C254 将 X0 作为接收者、直接 BLR X1；本次 X1=A3D18，接收者 DA1D8。A3D18 保存寄存器、初始化栈上等待对象，以 A5118 的 command7 进入 9BC20。线程 ID 的解析使用本 Bus 的 D9E28 当前线程和 50AE10/50AE18 注册表。

`runtime_worker_reference` 恢复这条入口、实际注册表查询、968A4/968E0 锁与 94660/946C4 IRQ 屏蔽算法，包括可选时钟记账的 94644、A52D0 和 A4A98 前段。每次访存都经 mapper_bus，架构读取从 action8/raw MRS 获取。保留完整 GPR/SIMD、SP/NZCV 和实际栈访问；缺值停在原指令，并保留此前副作用。未知分支在准确代码入口停 status4。

本次原词 target 已先保存到 `../../ane-mmu-runtime-worker/actual-worker-entry.json.gz`。C 的输入只有该段 initial Frame/RAM/architecture。最终 RAM、访存和寄存器只用于比较。检查脚本独立编译 C，不执行原词或 Unicorn。

入口 scope 的停点位于注册表解锁内 94644 的第二次 CNTPCT 读取。原有显式软件样本 100000600 在加锁时已消费；解锁再读缺输入。此时 command7 的 9BCB8 字段写以及 A3D64 后的业务循环尚未到达。

第二段 `actual-worker-counters-1.json.gz` 独立从该 94644 Frame 续接，使用原段 initial architecture 中新声明的非设备观测软件样本 100000700。C 真实计算时间差、累计记账、恢复 IRQ、返回注册表、执行 9BCB8 的线程 +18 接收者写入，然后进入 A3D64 的空 pending 分支；以真实参数 `(DA1D8,1,21,1)` 停在 A3FC4 缺代码边界。A3FC4 本体由独立 transition 组件负责。

两个 C scope 已分别比较通过：

| 证据 | 原词实际执行 | 完整 RAM | 标量读/写 | 架构动作 | 完整停止 Frame |
|---|---:|---:|---:|---:|---|
| `../../ane-mmu-runtime-worker/C-entry/checks.json` | 159 | 6,418,096 B | 36 / 55 | 3 | 相等，94644 |
| `../../ane-mmu-runtime-worker/C-counters-1/checks.json` | 94 | 6,418,096 B | 37 / 12 | 2 | 相等，A3FC4 |

检查包含全部 RAM（含栈）、原有序标量访存、全部架构 bank/events/inputs/domain 与 Device 端口保持；每段单独消费自己的初始状态。第二段通过 `--resume-counter` 选择，不重新执行入口第一段。C 本批 guest/Unicorn/旧 ABI 执行数均为 0。

静态准备了 A3F24 后的 command7 重入、空 pending 等待、A50BC command6/state2、实际 ready queue 删除和 9B6C0 调度请求算法。这条新入口尚无当前 reset 的实际 target，未执行 C 对照。当前原主线在 A3FC4 转换的 A3F80 尾部已先触发调度请求，尚未返回 A3F24；该转换 scope 由独立 worker_transition 组件负责。

## 本批闭合的执行链

服务worker到中途抢占累计4549原词；`mmu_runtime_worker_transition.md`
覆盖真实状态转换，`mmu_runtime_worker_records.md`覆盖发送/日志/注册，
`mmu_runtime_worker_boot_callback.md`覆盖8830实际条件分支。转换尾真实触发
SVC，尚未返回A3F24，三个服务状态字段21、worker priority0/request1/DAIF80。

第二SVC/context/timeslice队列/selector/ERET见`mmu_runtime_worker_switch_check.md`，
新增1021原词及C匹配，实际选回D8948/context2000572110；
`mmu_runtime_thread_return.md`再覆盖148原词及完整Frame/RAM的C对照，
原System Thread真实返回7C34，X0=D8948/SP=EA8E0/DAIF200。
整批5718新增原词通过Unicorn，软件profile/原生未知分支继续分开保留。

恢复包`recovery-data/20261212-ane-service-worker-preemption.tar.gz`含138文件、
69970247B原文件/5170575B压缩，相对Q解压，依赖2d048b3及更早包；
保留全部target、准入输入、原词对照、C输入输出与构建源，so/o/pyc排除。
下一游标7C34的GPIO初始化阶段尚未执行。
