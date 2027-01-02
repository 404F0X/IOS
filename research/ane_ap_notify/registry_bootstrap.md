# 原生 thread registry 首次分配生命周期

执行前假设及输入见 `Q/ane-registry-bootstrap/experiment.json`。旧
`ane-owner-clock-chain` 的 221070 条现场保留。本分支从有序祖先
`ane-cold-heap-context/fresh-bootstrap-thread-record-clear.json.gz` 恢复，
这个时点只完成原线程 record 清零，尚未接入有限两项 registry；祖先
guest 重放0。后继使用这里改变后的输入，不导入其他 Bus RAM。

## 原生入口和来源

`50AE10/50AE18` 为目标 S_ZEROFILL 的 pointer/capacity，冷初值0。
真实 `9B3E0` 注册扫描读到 capacity0，`9B41C` 产生 `0+8`，调用完整
`9B170`。它使用 `9F4A0 ->9A3C4` 分配64B，copy0、清零64B，由
`9B1D8/1E0` 发布 pointer/capacity；旧 pointer0 经真实 `9F7AC` 的
CBZ 跳过释放。`9B468/46C` 随后真实登记原 bootstrap 线程为 ID0。

runtime heap 在这次分配中通过 `9F300` 真正初始化，使用目标静态
区域 `D8900+1000`。初始原文件字节0和 LAB guard 都单列为软件 cold
输入。首表 **D98A0** 由真实 malloc 返回，分配 header **4A** 由
allocator 原指令产生；原有限数组 **7C301000** 从未加载到本分支。

为覆盖首表的真实迁移和释放，新增明确的 capacity-reserve 组件调用：
`9B3E4..3F4` 实际读到容量8，再以组件入口 `9B41C` 执行实际 `8+8`
与 `9B170`。这是显式 reserve 输入，不声称扫描到了满表。新表
**D9818** 为128B，原代码 copy64、zero64、发布容量16，再完整执行
`9B1E8 ->A58B8 ->9F7AC ->9A4BC/9A17C` 释放首表。

独立 C 复用可读 boundary-tag allocator/free 模型，仅代码复用，
对首64B分配/ID0登记、扩至128B/释放首表分别比较**整个4096B**及
free-list head。两个检查均通过。原生首表/扩容/free及随后完整
`93DB8` 双heap helper 共 **2125 条原字/Unicorn PASS**，无
allocation/free/base-return 服务。`93DB8` 扩展同一个 runtime heap，
保留真实 registry，再产生 method heap。

## 改变输入后的同链后继

`registry_bootstrap.run` 把 `prepool/` 作为同链父 checkpoint，复用
现有 pool/factory/owner/clock 的实际实现代码，输出分别位于本 Q 目录
下的 `pools/`、`factory/`、`owner/`、`clock/`。这些路径的输入 RAM
包含原生首表及真实 allocator 历史，因而是新输入执行。

clock 的 owner C 检查仅把旧容量2断言适配为本分支真实生产的16；
旧四文件不修改。原 config、factory 独立 live stack 由相同原实现
保留。最终执行数和严格 Frame 见根 `checks.json` 及 `clock/`。

`restore_checkpoint(payload,artifact_root,Q/ane-registry-bootstrap)` 返回
`saved,bus,arch,frame,engine`；恢复最终同链分支，guest0。软件
thread/region/guard/DAIF及后继软件时钟仍为明确 LAB 输入。

```text
python -B research/ane_ap_notify/registry_bootstrap.py
```

## 本轮结果与下一个真实边界

目标 UUID `CCDF9835-1B7B-3E14-B2F9-A57ED24F0167`。改变输入的
完整后继共 **2,504,532 条原字/Unicorn PASS**，分段为：bootstrap
2125、pool 1,943,195、factory4749、owner332,792、clock221,671。
分配、释放、base 返回服务均0。运行命令第二次默认只读已完成结果；
`--continue-clock` 从新分支自己的末尾继续，不重放旧父输入。

registry 当前真实 backing **D9818**，capacity16：ID0 为 bootstrap
软件线程 **7C300000**，ID1 为原 TASKTERMINATOR **D92C8**，ID2
为 factory 新产生的线程 **D89D0**。ID2 由实际注册写者登记，已越过
旧有限表的释放故障。owner 已由 `37C7C` 发布至 `5087A0`，当前
对象 **78142130**。credit1024、dispatch64 的真实生产/取用由同链
后继代码继续执行。

新增原函数绑定 `9BA40..9BAA8` 和 `9AAAC..9AC74`。优先级继承
链 head `D9E08` 的原文件初值0在真实缺失 Frame 后单列为 cold
输入。Unicorn 的既有 serial CAS hook 在 `CAS X9,XZR,[X0]`
暴露了 register31 查表错误；本模块局部复用 oracle 时按体系结构把
desired XZR 读为0、compare XZR 写入丢弃、base31 按 SP 解释，
原目标指令与旧模块均保持原样。

factory 现已执行到真实 semaphore wait：
`23AD0 ->9AB1C ->9ABFC ->9AC34 ->9BA40`。`9AC24` 保存当前
等待 record 到 bootstrap thread+18，`9AC2C` 写 state3，然后
`9BA40` 移除 runnable 节点。当前 bootstrap 是明确有限软件线程
record，其 +0/+8 仍为0，因此 **9BA6C `STR X8,[X10]`** 在
**X10=0** 严格停止。`9BA68` 的前序实际写也保存在 Frame/RAM/
写序列；没有补 runnable 链、虚构调度完成或让 factory 假返回。
下一依赖是该 bootstrap 线程的原生 scheduler/runnable-list 生产
上下文，之后才可继续其 semaphore 阻塞/线程切换。`3D2B4` 尚未
返回，`508878` 尚未由这条 factory 完成发布。

结果索引为 `Q/ane-registry-bootstrap/checkpoint.json`；完整当前
Frame/RAM 在 `clock/checkpoint.json`。每个 stage 的 `.json.gz`
同时保存初始/末尾 Frame、RAM、体系结构和有序访问；对应
`-pcs.gz` 保存全部实际 PC。末尾严格现场为
`clock/factory-bound-original-9ab1c.json.gz`。原 config 的独立 live
stack `7D200000+10000` 保留，factory 使用 `7D500000+10000`。

`registry_bootstrap_check.py` 的 host-only 恢复检查执行 guest0，
核对真实首表分配/增长/free 的 C 结果及 PC、三个 registry ID、
同 Bus owner 和末尾 NULL unlink 边界；结果 `restore-check.json`
为 PASS。独立 C 对照源码是 `registry_bootstrap.c`，复用
`method_heap_lifetime.c` 的完整可读 allocator/free 模型。

```text
python -B research/ane_ap_notify/registry_bootstrap_check.py
```
