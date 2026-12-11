# DART BUSY的原始计时与WFE等待

从`Q/dart-diagnostic-lock/busy-status-stops-at-real-counter.json`恢复
同Bus的`SPTM+7b1b8`，父前缀guest重放0。新增执行**30条已退休原字**，
由Unicorn运行普通指令；显式counter读与WFE事件采用可恢复的架构函数ABI，
独立C核对截止时间、比较标志及本次poll返回结果。完整RAM保持不变。

该次原caller实际给`X13=1000000000/X14=0/X15=100/X9=1`，即
延迟分数为`100/10^9`秒、一次poll。示例明确提供非native频率24MHz，
目标`AND/MUL/UDIV/MADD/ADD`算出2个tick，截断规则与C相同。
软件counter样本依次为0、1、2，没有自动时钟或默认设备频率。

| 阶段 | 实际结果 |
| --- | --- |
| 输入counter0 | 7b1bc严格缺CNTFRQ_EL0 |
| 明确频率输入 | deadline=2，7b1d4严格缺WFE事件状态 |
| 显式设置local event | WFE消费一次并清flag，7b1dc严格缺下一counter |
| 输入counter1 | 未达deadline，重新停在WFE等待事件 |
| 第二次显式event与counter2 | 实际退出delay循环 |
| 原poll尾部 | 实际恢复callee寄存器/SP、RETAB返回原caller7acbc，X0=1 |

本模型的WFE profile是**同域、允许执行、不发生trap**的明确软件函数ABI。
事件寄存器初始未知，`signal_event()`使它为1，WFE消费后变0；没有事件时
保存原PC及寄存器，等待新输入。counter是有限样本队列，每次实际MRS消费
一个；过去读值不会进入静态arch字典充当未来counter。频率要求调用者显式
提供正uint32，并在本次函数输入域内保持稳定。

原BUSY位仍是父组件的显式pre-command输入；本次未执行TLB命令写入。
X0=1是这个原poll的返回值，不能作为TLB硬件完成回包。原写400后缺
readback的`Q/dart-diagnostic-lock/checkpoint.json`保留，未接入本分支结果。
原生world、真实counter/频率、WFE路由与设备事件仍需要各自输入来源。

每段target先保存，再做C与状态比较；全部GPR中未修改字段、callee恢复、
SP、完整RAM、无写事务与实际原字绑定均检查。C另核对SUBS的NZCV。
`busy_wait_check.py`恢复当前和两份严格epoch，guest0，检查样本cursor、
event flag、pending和完整RAM，确保续跑不会再次消费旧样本/事件。

```sh
python -B research/dart/busy_wait.py --kernel "$KC" \
  --parent "$Q/dart-diagnostic-lock/busy-status-stops-at-real-counter.json" \
  --output "$Q/dart-busy-wait-ns" --counter-start 0 --frequency 24000000 \
  --before-deadline 1 --at-deadline 2
python -B research/dart/busy_wait_check.py --kernel "$KC" --output "$Q/dart-busy-wait-ns"
```

恢复：`BusyMethods.restore(kernel, read(checkpoint)['state'])`。
允许调用者继续向该Bus提供明确counter/event输入并`resume()`；当前返回
现场保留原scheduler调用栈，后继仍须消费其真实硬件状态。
