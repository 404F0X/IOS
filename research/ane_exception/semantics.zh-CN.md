# 真实异常初始化、SVC架构步骤与92800向量

后续线程选择和现场恢复见 [ane_thread_switch](../ane_thread_switch/semantics.zh-CN.md)，已执行至 ERET；本文保留本次向量实验的原始范围。

本轮直接读取`runs/ane-scheduler/checkpoint.json`，没有重跑SET2完整链。新增正常例与缺SP_EL1例均PASS。真实初始化指令产生VBAR和异常栈bank；原sender Frame执行完整的有界SVC架构步骤后，真实92800向量保存上下文并调用947ec线程选择函数，在其入口停止。

## 目标初始化写者

新增提升79条目标指令，复用3941条映射。94944..94968从目标ADR计算base=eaa70，读目标字面量b0174=1000，经MSR SPSel,#1与实际MOV SP,X8产生SP_EL1=eba70，再执行MSR SPSel,#0切回原bank。949fc..94a0c实际执行ADR X8,92800及94a04的MSR VBAR_EL1,X8，得到VBAR_EL1=92800。

这些是两个独立init块的明确ABI案例，使用单独init Frame；没有宣称执行完整94920启动函数。R77原有MSR SPSel接口返回选择bank的SP；案例在实际MOV SP后捕获bank值，再执行切回指令。没有直接把eba70或92800作为最终架构寄存器输入。初始化过程不覆盖sender Frame和等待栈。

目标字节、初始化读写和各次bank选择均已保存。显式提供eaa70..eba70的有限RAM，内容为合成初态；地址与容量由目标指令/字面量计算，当前运行基址沿用既有VA0模型。

## 有界SVC精确语义

architecture.py实现本例的一个AArch64架构指令步骤，保留原R77用于全部固件指令。支持profile明确为基础Armv8.0、EL1t、无EL2/EL3路由及可选PSTATE扩展；SS/IL等非NZCV/DAIF/mode字段在该输入profile中为0。其他profile直接拒绝，不套用本例状态规则。

实际目标字d4000001为SVC #0，使用原checkpoint的PC9b764、NZCV8、DAIF80、EL1/SPSel0：

| 架构状态 | 指令步骤结果 |
|---|---|
| ELR_EL1 | 9b768，即SVC后继指令 |
| SPSR_EL1 | 80000084，即原NZCV、DAIF与EL1t状态 |
| ESR_EL1 | 56000000：EC=15、IL=1、ISS=0 |
| FAR_EL1 | 保持显式初值0 |
| PSTATE | 800003c5：保留NZCV、D/A/I/F全mask、EL1h |
| SP_EL0 | 保留sender的304ce0 |
| 当前SP | 切换到目标init产生的SP_EL1=eba70 |
| PC | 同EL使用SP0的同步异常向量VBAR+0=92800 |

架构步骤先完整验证profile、向量对齐及bank状态，再更新所有异常状态和Frame。不是只改PC的普通跳转；缺SP_EL1例验证异常寄存器和Frame均保持不变。SVC不写通用寄存器和SIMD，正常例也检查这些字节完全保留。

## 向量真实执行和输入来源

显式架构输入包括TPIDRRO_EL0=360000及其348字节有限context RAM、CPACR_EL1=300000（FPEN）、FPSR=0、FPCR=0、FAR_EL1=0。TPIDRRO对象来源仍是外部输入，未认作目标当前硬件值。

92800..9284c实际读ESR/TPIDRRO/SP_EL0；92bcc..92c88实际保存31个GPR、原SP_EL0、ELR/SPSR、CPACR、FPSR/FPCR及全部32个Q寄存器。context布局是GPR+0..f0、SP+f8、ELR+100、SPSR+108、CPACR+110、FPSR+118、FPCR+120、Q0..31从+128起共512字节。测试逐项比较目标写入和原checkpoint。

向量按真实ESR.EC=15的分支BL947ec，停止PC947ec、LR92c80、SPeba70、X0=context360000、X1=15、X2=0。sender等待栈、barrier节点、reply event与blocked状态均保留；worker尚未消费barrier。`runs/ane-exception/checkpoint.json`保存这份新Frame、完整架构状态及有限RAM。

下一函数947ec读取ready mask50a5a8，按最高有效priority选择50a5b8的链头，加载next_thread+48保存的context，写current-thread global d9e28及TPIDRRO_EL0。当前checkpoint的ready mask=0；下一次需要明确完整的worker就绪节点和saved context，或继续目标空就绪路径。该函数的目标字节及直接依赖已保存于discovery.json，当前未执行它。

## 重现

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_exception/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-scheduler/map --output runs/ane-exception/map
$PY -B research/ane_exception/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-exception
$PY -B research/ane_exception/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-scheduler/checkpoint.json --artifact-root "$P" --map-directory runs/ane-exception/map --output runs/ane-exception
```
