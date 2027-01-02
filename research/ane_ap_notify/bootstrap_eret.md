# 同 Bus 的实际 ERET / TASKTERMINATOR 后继

执行前假设/架构输入见 `Q/ane-bootstrap-eret/experiment.json`。
从 `bootstrap_scheduler.restore_checkpoint` 恢复同 Bus，旧输入guest0。
首先保存完整 `native-eret-boundary.json.gz`。当前 EL1h/SPSEL1 是
原有限 selector 的软件架构输入；本分支明确采用已有
`armv8.0-aarch64-el1t-no-routing` 有界profile，原生CPU启动发现仍缺。
VBAR/ESR/FAR/MDSCR等未生产寄存器保留未知，ERET无需读取这些值。

直接复用 `research/ane_worker/machine.py:WorkerState.eret` 原实现，
不加载该模块的CPU/RAM快照。ERET所需ELR9C254、SPSR4、
SP_EL0=78138000、31 GPR和32 SIMD全部来自本Bus实际constructor和
context restore。独立C核对该profile的返回PC/SP/DAIF/NZCV；
GPR/SIMD/RAM在ERET操作中逐字节不变。

ERET之后使用原目标指令及Unicorn逐段核对；动态CurrentEL/SPSEL
读取采用既有WorkerState规则，SPSEL0来自这次实际ERET结果。
不把先前软件EL1h的固定SPSEL1延续成新线程读值。

原factory挂起Frame和config/factory live栈保留。selector组件入口
上游的真实IRQ到达与旧bootstrap context保存仍是明确缺口。

`restore_checkpoint(payload,artifact_root,directory)` 返回
`saved,bus,arch,frame,engine`，guest0。每个stage保存完整Frame/RAM/
架构/有序访问及PC序列。

```text
python -B research/ane_ap_notify/bootstrap_eret.py
```

## 实际结果

**1次复用ERET语义/独立C PASS，随后664条新原字/Unicorn PASS**。
原 `92D60` 严格Frame保存在 `native-eret-boundary.json.gz`；实际
返回现场是 `actual-eret-to-constructor-produced-context.json.gz`。
ERET把PC/SP置为 **9C254/78138000**，模式变为 **EL1t/SPSEL0**，
DAIF=0。返回前后全部31 GPR、32 SIMD和RAM保持相同。

目标 trampoline实际进入 **9DD6C TASKTERMINATOR**。完整TLS首次
初始化/注册得到key0，真实 `9C4BC` 将 **50AA08** 写入当前线程
**D92C8+50**。TLS库缺失的24个 S_ZEROFILL 字节均在真实严格读取
现场之后按该fresh冷生命周期声明，没有导入其他组件RAM。

随后 **9DE00→9AB1C** 对真实event **50AA20** 调用wait，实际写者
建立等待记录 **78137F50**，event保存当前线程D92C8，当前state
变为3，ready count **2→1**，mask **4000000000002000→2000**。
这次移除优先级62节点，剩余优先级13的原factory worker D89D0。
新增独立C对照用进入本分支前的真实链表作为输入，核对完整64个head、
线程节点和mask/count的移除结果，PASS。

当前严格停在 **9B764 SVC #0**。同一个有界 `enter_svc` 实现读取到
**VBAR_EL1未知**，在修改Frame/异常状态之前拒绝进入；完整现场为
`native-SVC-boundary.json.gz`。当前模式EL1t/SPSEL0、
SP_EL0=**78137EF0**，SP_EL1仍为软件selector bank **7D80EF00**。
VBAR/ESR/FAR/MDSCR没有填默认值。原factory仍挂起，没有wait假返回。

下一依赖是native异常初始化/VBAR生产。目标完整启动方法94920在
94944计算异常stack，9495C/64切换SP bank，后续949FC ADR计算
92800、**94A04 MSR VBAR_EL1,X8**；这些是本次原字静态定位，
该完整启动方法及其输入尚未在本Bus运行。

`restore-check.json`：**guest0、2,109,173B、PASS**，核对ERET/C、
TLS key/value、真实wait队列、64个ready head及config/factory live
stack。checkpoint保留这次新架构模式和实际active SP bank；原factory
挂起Frame在 `saved['check']['suspended_factory_frame']`。

```text
python -B research/ane_ap_notify/bootstrap_eret_check.py
```
