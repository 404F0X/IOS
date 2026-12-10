# SET2 连续路径到 scheduler 的 SVC 切换边界

后续增量已从本文 checkpoint 接通有界 SVC 异常与真实向量，见 [ane_exception](../ane_exception/semantics.zh-CN.md)；本文保留 scheduler 单例的原始边界。

新增单例从3e280进入，同一 Frame/Bus、一次执行器调用，连续经过 SET2接收、物理映射、barrier排队、线程阻塞与9b6c0 scheduler，停在真实 `9b764: SVC #0`，PASS。barrier仍待worker应答，尚未返回到40784及1a72c。

## 新增实现与输入

新增提升103条目标指令，复用已通过的3838条映射。范围见windows.py和`runs/ane-scheduler/map/source-receipt.json`：9b6c0..9b764与9b768..9b824覆盖scheduler的SVC前后本地代码；9b660是临界区入口；94754..94774读取CurrentEL/SPSel区分线程上下文；a57a8与a5554是直接thunk。9b764的真实SVC字`010000d4`单独作为缺失的架构切换边界，未映射成普通BL/RET。

有限线程、registry、空指针队列及未signalled reply event沿用前一轮输入结构。本例从入口明确提供DAIF=0、CurrentEL=EL1（MRS编码值4）、SPSel=0，表示使用SP_EL0的可调度线程上下文；运行中DAIF的变化由真实MRS/MSR及临界区代码产生。另提供global50ab18=0（IRQ统计对象为空）、50ac28..2b=0（初始scheduler请求/标志）。没有把旧停止现场的DAIF直接改成新值后续跑；这是一条以新完整入口输入开始的连续案例。

架构适配只覆盖真实指令位置：9466c与9b6d8读取DAIF，94670设置I位，94708清I位，94754读取CurrentEL，94760读取SPSel。其他架构操作仍是明确缺失输入。真实分支读取这些值，得到thread-mode=1；scheduler检查入口保存的DAIF、global50ac29及thread+2a，再沿调度路径执行。

## 实际状态变化

先前真实排队/阻塞行为在本例作为依赖连续发生：manager序号7→8，内部dispatch -5节点304e08入队，write index0→1，reply event发布等待线程310000，thread+18指向wait descriptor304d40，thread+2a=3，就绪mask/count=0。

scheduler真实读取CurrentEL/SPSel并检查blocked状态；经过临界区代码后，`9b75c` 写global50ac28=1，实际请求调度，然后到达SVC。最终registry锁、scheduler锁均为0，DAIF=80，当前SP=304ce0，LR=9b758，NZCV=8。sender原始controller/barrier/队列等待栈仍在同一Bus，reply未signal，转换函数未执行。

## 具体下一边界

PC9b764，目标字d4000001，下一顺序PC9b768；CurrentEL=EL1、SPSel=0，因此下一步是同步异常入口和线程上下文切换，需要完整明确的异常寄存器/分bank栈状态。当前没有提供运行中的VBAR_EL1、SP_EL1、TPIDRRO_EL0及其上下文存储。

目标初始化94a04真实写VBAR_EL1=92800，证据保存在checks.json；固件还存在其他VBAR写者，运行值继续保留为输入。若采用92800，向量92800先保留348字节栈，读取ESR_EL1和TPIDRRO_EL0，再按其指针保存寄存器。该向量的目标字节也已保存，没有把它当成已经发生的异常入口或worker执行。这里不以host回调补SVC、barrier返回或reply。

`runs/ane-scheduler/checkpoint.json` 保存全部31个X寄存器、PC/SP/NZCV、SIMD字节、当前架构状态及27段共42736字节有限RAM；包含原始packet、排队节点、等待栈、线程及global写入，可供下一段在相同状态上接续。只读目标代码仍由原payload提供。

## 重现

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_scheduler/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-set2-queue/map --output runs/ane-scheduler/map
$PY -B research/ane_scheduler/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --map-directory runs/ane-scheduler/map --output runs/ane-scheduler
```

只执行了新增连续案例。结果与完整输入/访问/架构操作保存在`runs/ane-scheduler/checks.json`，生成映射的build.json记录new_instructions=103、unsupported=[]。
