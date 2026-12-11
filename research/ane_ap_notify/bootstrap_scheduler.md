# 有限 bootstrap 线程的实际 ready 生产者

执行前假设和 ABI 见 `Q/ane-bootstrap-scheduler/experiment.json`。
旧 registry 分支的 `9BA6C` 完整严格 Frame 保存在本目录
`native-incomplete-bootstrap-wait.json.gz`，旧已完成输入不重跑。

目标 `9B224` 完整线程创建函数中，先 `9B280..28C` 清 record，
初始化 context/优先级等字段，再 `9B3DC` 检查 ready 初始化标记；
首次执行 `9B5F4..61C` 初始化64个 head，并回注册扫描。随后
`9B468/46C` 登记 ID，`9B530` 检查 state，state0 在
`9B538..540 ->9B66C` 入 ready 队列，最后 `9B584` 才发布首次
current。原有限线程组件只清 record/登记/current，漏了 ready 阶段。

本新功能分支恢复同 Bus 的有序祖先
`ane-registry-bootstrap/clock/factory-bound-original-9ba40.json.gz`，
PC9AB1C，此时 factory 尚未执行失败的 unlink。ready heads 已由
真实后继构造，bootstrap 软件 record 的优先级+28为0、state+2A为0。
以明确组件 ABI 执行它漏掉的真实 `9B530..544` caller及完整
`9B66C`，W20来自已有 record+28；这是有限 bootstrap 组件的新增
输入，原生启动者的完整 constructor/初始优先级仍未提供。

原 config/factory 栈保留；ready 组件使用独立软件栈
`7D800000+10000`。入队后恢复同一个 factory 原 Frame，执行实际
semaphore wait 和 ready unlink。没有手写链接、清锁或 wait 返回。
独立 C 对照整个64个head、bootstrap节点、mask/count的入队和出队。

`restore_checkpoint(payload,artifact_root,directory)` 返回
`saved,bus,arch,frame,engine`，恢复本新组件完整末尾现场，guest0。

```text
python -B research/ane_ap_notify/bootstrap_scheduler.py
```

## 实际结果和 CPU 返回边界

主 checkpoint 路径共 **892条新原字/Unicorn PASS**。实际入队23条：
ready count **2→3**，mask **4000000000002000→4000000000002001**，
bootstrap +0/+8 为 **0/50A5B8**，全部来自 `9B66C` 的原写者。
随后真实 semaphore wait 212条实际移除该节点，count **3→2**、
mask恢复，写 bootstrap state3 和 wait-record **7D50FCD0**，再由
`9B75C` 发布 scheduler request **50AC28=1**。独立 C 比较全部
64个head、节点和mask/count的入队/移除，均PASS。

这份有限 bootstrap 架构继承明确 LAB **EL1h/SPSEL1/DAIF80**，
原 record+48 仍为0。一个独立的不中断软件控制流诊断执行334条，
在243C0代码边界停止：真实分支没有执行SVC，且阻塞线程仍state3。
该诊断保存于 `original-factory-semaphore-wait-with-produced-bootstrap-ready-node.json.gz`，
不作为唤醒/调度完成结果。主路径在 `9B760` 保存独立
`scheduler-request-boundary.json.gz`，保留原 factory live Frame，
再进入明确的 **scheduler-selector组件 ABI**；没有提供 IRQ 到达、
异常保存旧 bootstrap context 或 wait 成功返回。

组件以独立栈实际调用完整 **947EC** selector，真实消费上述 request。
它选择最高 ready 优先级 **62** 的 **TASKTERMINATOR=D92C8**，
而非优先级13的worker，真实 `94884` 发布 current，返回1，并将
request清为0。选择依据由独立 C 的63→0线性优先级查找核对，PASS。
所选真实构造器已经生产的 **348B context=D8F78**，由原 `948AC`
写入 TPIDRRO_EL0，`948BC` 写 CONTEXTIDR_EL1=1。

selector 新进入的 accounting 方法 `A4BA8` 及依赖执行完整目标体；
缺失的 S_ZEROFILL 库字段在严格读取 Frame 后单列cold输入。每个新
架构操作也先保存严格 Frame，再按 `ane_thread_switch.machine`
既有精确规则开放：DAIF操作仅改变软件mask，MSR仅采用目标实际GPR
操作数，MRS TPIDRRO仅读取本路径之前的实际MSR结果。没有导入该模块
的架构上下文或 fixture RAM。沿用的有限单调LAB counter本路径新增
2次读取；读数不是设备样本。

随后实际 **92C90..92D5C** 从上述native context恢复全部31个GPR、
32个SIMD及6个系统寄存器；原字/Unicorn一致，独立 C 根据context布局
解码全部字段也一致。末尾为严格未实现的 **92D60 ERET**，原字
`D69F03E0`；没有将其替换成返回成功。目标生产值为：

| 寄存器 | 值 |
| --- | --- |
| TPIDRRO_EL0 | D8F78 |
| CONTEXTIDR_EL1 | 1 |
| ELR_EL1 | 9C254 |
| SPSR_EL1 | 4（目标constructor生产的EL1t返回模式） |
| SP_EL0 | 78138000 |
| CPACR_EL1 | 300000 |
| FPCR/FPSR | 0/0 |

`restore-check.json`：host-only guest0、恢复 **2,109,149B**、PASS。
主路径892条及独立诊断334条合计 **1226条新guest执行**，旧父输入
执行0。原9BA6C严格Frame、config live stack及挂起factory live stack
均完整保留。factory尚未返回3D2B4。

下一依赖是实际ERET/所选线程执行。selector组件上游的native IRQ
到达与旧bootstrap context保存仍需真实入口或明确软件异常ABI。
恢复API给出完整末尾Frame/RAM/架构；挂起factory Frame保存在
`saved['check']['suspended_factory_frame']`，相应RAM/架构还保存在
`scheduler-request-boundary.json.gz`。每段 `.json.gz` 有初末Frame、
RAM和有序访问，对应 `-pcs.gz` 有完整PC序列。

```text
python -B research/ane_ap_notify/bootstrap_scheduler_check.py
```
