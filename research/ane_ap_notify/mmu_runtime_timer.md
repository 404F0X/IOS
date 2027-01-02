# ANE runtime timer class

目标为 T8132 `h16_ane_fw_leto_j7x.im4p.payload`，UUID
`ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。实现的是目标 timer 方法及其对象
生命周期；本批函数实验以独立 flat-address function ABI 执行目标原字。
主 runtime guest 调用和父案例重放均为0。

## 可调用实现

`mmu_runtime_timer.h` 的 `runtime_timer_reference` 接收入口、X0..X3、
caller return、显式 DAIF 和三个带 opaque 的回调。`read/write` 提供当前
调用者 RAM；architecture 提供 `CNTFRQ_EL0` 或下一项 `CNTPCT_EL0`。
回调返回1表示成功，0表示缺输入。C 不保存全局对象或默认时钟。

| 入口/命令 | 实际行为 |
| --- | --- |
| `94630, command1` | `94638` 读取外部 CNTFRQ，低32位写对象+20，然后执行基类初始化 |
| `99950, command1` | 实际基类初始化；设置+18 bit0；+24/+28均零时将+28写4；生产换算字段和初始 offset |
| command2 | 返回0 |
| command3 | 清+38、+48、+50、+5d |
| command4 | 通过实际 vtable+18 读取 adjusted ticks，保存至+40 |
| command5 | 通过实际 vtable+28，以+40为请求时间执行 set-time |
| command8 | 从实际 vtable[x2] 取方法地址，写至 x3 |
| command`3d` | x2低32位写+20，并重新生产+58；没有写硬件 CNTFRQ |
| command`3e` | +5d保存 x2是否非零；关闭时清+48/+50 |
| 其他命令，包括6/7 | 返回实际 W0=`80000003` |
| `94644` | 外部 counter 加/减+38的offset；+5c非零选择减法，所有运算为64位模运算 |
| `99a9c` | 完整 set-time：两次实际 counter 读取、临时移除并恢复 offset/mode、更新符号/offset或+48/+50锚点，并恢复 IRQ mask |
| `99b4c` | ticks→μs，支持整数倍率快路径和频率除法路径 |
| `99b70` | μs→ticks，支持整数倍率快路径和频率除法路径 |
| `96b84` | 三个 pure-virtual vtable slot 的实际 panic 前缀，停于`96ba4→9f270` |

对象+20是 Hz，+58是 Hz 可整除1,000,000时的 ticks/μs，否则为0。
乘法保留64位低位后做 unsigned divide；Hz=0时遵循 A64 UDIV 的除零结果0。
`999ec` 的 offset 来自实际 `da9f3` 长度8声明与 `da9f7` 数据。
文件模板该 offset 为0。本目标固定长度8；改变该声明长度会在 memcpy
边界严格停下。

set-time 的+5d分支保留目标原行为：第二次 adjusted ticks 大于请求时间时，
把 adjusted/raw 两个值保存到+48/+50，并更新+38；另一分支按第一次 raw
sample与请求时间之差生产+5c/+38。C逐项预测写入顺序，不调用目标解释器。

## 严格依赖

每次硬件寄存器读取都调用外部回调，缺频率停`94638`，缺 sample 停
`94644`。`timer_result` 保留缺失 PC、地址/寄存器ID、宽度、已提交写入
后的 DAIF 和读取次数。原生频率、counter 当前值和增长时序仍缺。

继承类对象需要映射非零+8时，执行到真正`96bd4→9cd18`映射服务调用
边界。active IRQ accounting已接实际`a52d0/a57ec/a4b74`算法；开始时间、
累计tick和进入次数由这些实际写者生产。trace关闭、抑制或phase不变时
正常返回，需要新trace事件时停于`a4b40→a4880`真实transport边界。
异常 vtable target也保留真实 call PC/target/arguments。

完整新增范围、字段及11组/23次/3068条原字结果见
[mmu_runtime_timer_accounting.md](mmu_runtime_timer_accounting.md)。共享C
改动后用此前保存的50个target重比C，旧guest执行0；原API保持兼容。

本批有效函数输入采用文件 timer 对象、实际 vtable、原 offset patchbay、
显式软件频率/有限 counter 序列和显式 DAIF。IRQ未屏蔽案例将实际
S_ZEROFILL `50ab18` 声明为这个 cold-class 生命周期的 inactive accounting
consumer。该声明没有迁入主 reset Bus。输入频率48,000,000、12,345,678等
均为软件例值；24MHz设备频率没有被推定。

## 原字与独立 C 结果

`Q/ane-mmu-runtime-timer/checks.json`：**12组 / 50次函数调用 /
2018条原字 PASS**。包括连续同对象初始化→offset→capture/restore→换算、
mode分支、IRQ mask恢复、双向64位溢出、非整 MHz和零除数、纯虚方法、
频率缺失、counter耗尽、映射服务及输出指针严格边界。

原字由 Unicorn 执行。`94644/9466c/94670/94708` 直接复用已有
`ane_thread_switch.machine.SwitchState.operation` 的精确系统寄存器语义；
每次调用前显式提供下一项 sample，未装载它的旧状态。新 CNTFRQ hook
同时核对实际指令字`d53be008`。

每个原字结果先保存完整初始/最终 Frame、RAM、访存和词序列至
`<case>/<index>-target.json.gz`，再运行 C 并保存
`<index>-reference.json`，最后标记该调用通过。对照覆盖全部 nonstack
RAM、全部有序写字节、返回 X0、严格 PC/缺项、DAIF、counter/frequency
消耗。函数实际返回时还检查全部 callee-saved GPR和 SP。

有效的连续输入示例：48MHz软件频率生产+58=48，counter110与请求2000
生产offset1890，后续counter130返回2020；改由command3d设置32768Hz后，
32768 ticks换算为1,000,000μs，500,000μs换算为16384 ticks。
另一个连续输入按真实mode分支产生+48=37、+50=150、offset36。

首次局部绑定漏纳静态跳转表，在`99978`保留18条失败输入诊断，文件
`00-diagnostic-superseded-input.json.gz`。补真实静态表后使用新声明输入。
`a550c`的 RET绑定缺口则从保存的22条原 Frame继续；该前缀计入最终
2018条一次。已经通过的调用直接恢复缓存，guest执行0。

```text
python -B research/ane_ap_notify/mmu_runtime_timer_check.py \
  --payload ../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload \
  --output ../../ane-mmu-runtime-timer
```

完整 source/原字、假设与有限输入在 `source.json`、`experiment.json`。
主线实际暂停的 native clock Frame继续保留，由主线决定其下一硬件输入。
