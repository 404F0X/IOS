# 同 Bus worker 真实入口与startup握手

执行前实验/输入见 `Q/ane-bootstrap-worker/experiment.json`。
恢复bootstrap_svc的真实worker context，不执行旧前缀；先保存完整
ERET严格Frame，再复用现有arch.eret。独立C核对实际返回字段，后继
原字由Unicorn比较完整Frame/RAM/有序写；每段完整target先于checker
落盘，修checker时读取缓存。

目标分段是实际trampoline/38738/23C84、startup signal、worker gate
wait及其真实SVC/vector，直到实际选择旧有限bootstrap时的native
context依赖。完整64个ready head、3个节点/state变化和348B worker
context均作独立C对照。原config/factory live栈和挂起Frame保留；
原VBAR块初始化/首次selector组件入口及旧bootstrap context保存
缺口继续注明。

`restore_checkpoint(payload,artifact_root,directory)` 返回
`saved,bus,arch,frame,engine`，完整同Bus现场guest0。

```text
python -B research/ane_ap_notify/bootstrap_worker.py
```

## 实际结果

**4348条新原字/Unicorn PASS**，分段 **3571/388/389**；另有
1次复用ERET和1次SVC架构语义。旧前缀执行0，新增外部输入0，
allocation/free/base-return服务0。ERET独立C核对通过；真实返回
**PC9C254、SP78135610、EL1t/SPSEL0、DAIF0**。

3571条实际执行trampoline→38738→23C84，包括真实owner slot查找：
wrapper **7813A938** 是native owner池的slot1，+48 handle为
worker **D89D0**，+58 callback为23C84，+60参数是实际返回的
manager **7815A358**。没有把该manager地址当原factory receiver。

**23CB8→9A97C** 对manager+78的实际startup event **78176988**
signal，真实唤醒原bootstrap：state **3→0**，清其+18等待record
指针，startup event清为0，实际9B66C入队priority0，ready count
**1→2**、mask **2000→2001**。`native-startup-acknowledged.json.gz`
保存该原字执行后的完整现场。

随后 **23CDC→9AB1C** 等待manager+80的真实gate **781769A8**。
该gate由目标写为worker handle D89D0，worker state **0→3**，
真实移除priority13节点，ready count **2→1**、mask **2001→1**，
到9B764 SVC。独立C按进入本分支前的64个head/3个节点/state种子，
先执行wake再执行block，对两阶段完整结果逐字节核对，均PASS。

使用已经生产的VBAR和既有SVC规则，真实投递到92800 vector。
原目标context-save实际写worker的完整348B context，独立C用SVC前
完整Frame和原context种子比较全部348B，PASS。独立C也由缓存中的
SVC前输入计算ELR/SPSR/ESR/SP/vector，核对架构投递结果，PASS。
继承的有限单调LAB counter本次新增30次实际读取，没有新设备采样。

## 当前精确依赖

真实scheduler发现唯一ready线程是原有限bootstrap **7C300000**。
**94874 `LDR X21,[X10,#48]`** 实际读到 **7C300048=0**；在
**PC94878** 保存组件依赖现场，error0。这是实际缺context对象的
边界，尚未执行94884的current发布。当前仍为worker D89D0，
X10=7C300000、X21=0；bootstrap state0，TASKTERMINATOR/worker
state3。没有给factory wait返回值，也没有把旧Frame手工切回CPU。

下一依赖是有限bootstrap缺失的真实context分配/保存生命周期。
producer接好后应重试原 **94874** 读取，而不是补X21。原factory
Frame仍保存在 `saved['check']['suspended_factory_frame']`；整个
config/factory live栈逐字节保持，startup signal仅修改实际线程/
event对象，没有覆盖原factory等待栈。

`native-worker-ERET-boundary.json.gz` 保留原ERET严格Frame；
`native-worker-gate-SVC.json.gz` 保留实际worker SVC Frame；
`native-ready-bootstrap-missing-context.json.gz` 和 `checkpoint.json`
保留当前完整Frame/RAM/架构。各stage的 `-target.json.gz` 在checker
前写出，包含初末Frame、RAM、全部有序访问；对应PC序列独立保存。
一次host checker误把TASKTERMINATOR的TLS用法套到worker，修正后
仅消费这些缓存，guest重跑0；真实worker来源由owner slot/handle/
callback参数核对。

`restore-check.json`：**guest0、2,174,709B、PASS**。独立C完整
head/node/state、worker SVC、348B context均通过；factory尚未返回。
恢复API给出当前94878 Frame及同Bus架构；原初始化块/首次selector
组件ABI、native IRQ/旧bootstrap context保存的上游缺口保持注明。

```text
python -B research/ane_ap_notify/bootstrap_worker_check.py
```
