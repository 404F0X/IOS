# 真实owner生命周期与当前线程查找

新增1239条目标指令，复用6279条既有提升；一个新增owner-first接入案例通过。
`owner_windows.py`包括完整37680..37d30 owner构造、38088..38268查找、
3bad0..3bcfc mutex guard、9dd6c..9defc TASKTERMINATOR入口、TLS key初始化，
以及它们必需的完整资源队列/任务注册辅助函数和返回thunk。
机器字、反汇编和目标UUID见`runs/ane-owner/map/source-receipt.json`。

## 目标生产的对象

37680接受X0=owner storage、X1=name、X2=parent（本例0）、W3=slot count（本例2）。
真实构造器分配count*F0的wrapper池、free-index数组/队列、统计对象、trace区及两个mutex。
slot0名为TASKTERMINATOR，priority62，拥有实际分配的1000字节stack；
其任务对象通过9c5b0/9dcec/9b224构造并发布于50aa08。
free-index队列只填1..count-1。真实worker factory取出index1，填slot1，
再由9b224构造实际线程、348字节saved context并发布ready。

本例目标结果：pool61fd08，slot1/wrapper61fdf8，worker thread61be50，
context61bb00，owner mutex711020；slot0从未被搬到slot1。
owner singleton5087a0由目标构造器发布为3e0000。

38088的X1是**thread handle指针**，数值0表示调用9c040读取当前thread handle。
它持owner+68 mutex，搜索slot1..count-1的+48 handle，返回匹配slot的+60 callback参数。
slot+50的数值registry ID供其他查询使用；A4490采用数值ID，38088采用handle。
`owner_model.py`对保留slot、free-index集合、handle查找作可读模型对照，
模型只读实际结果；目标服务和对象写入均由原指令执行。

## 连续执行与显式输入

旧accounting checkpoint中的owner count1/slot0缺少构造生命周期。
新案例从已采信的blocked sender/barrier RAM建立一个新的creator调用，
先真实构造owner，再真实构造worker。它不把旧worker的slot或context搬动。
从creator开始始终使用同一个Frame、RAM、架构状态，执行真实ready与SVC/ERET。
creator真实阻塞，priority62 TASKTERMINATOR运行、注册TLS key0、进入实际wait，
随后priority5 worker运行，消费自己的startup signal，进入23c84。
23ca8实际调用38088(owner,0)，通过真实current handle找到slot1，返回manager200000。
`lookup-checkpoint.json`保留23cac返回点。

输入包括完整creator/stack、有限heap空闲块、count2/name、资源池descriptor/queue/free objects、
未初始化owner storage/全局once/TLS状态、关闭可选trace、25MHz合成timer初态。
资源池是预先存在的上游输入；目标3464c/34a70实际出队，结果通过真实STR发布。
原blocked sender的线程尾部/stat对象补为明确有限初态，原wait descriptor和queue状态保留。
这些值来源于本地fixture，不是当前设备观测。

## 当前准确边界

worker随后真实signal manager+78，继承fixture中该字段指向342000，
其中仍挂着旧barrier sender310000。因此这次**startup acknowledgement**真实唤醒旧sender，
sender state3→0，ready mask28、count2；队列read0/write1，barrier节点尚未消费。
这里不能把信号唤醒记成barrier消费完成。

真实23cd4加载manager+80，其值仍为继承fixture的aaaaaaaaaaaaaaaa。
23cdc调用9ab1c，严格RAM在**PC9ab40**读取该指针时停止（error1）。
完整可恢复现场为`runs/ane-owner/checkpoint.json`，没有为该输入填最终signal或wait返回。

下一个最近生产者已保存原始字节在`runs/ane-owner/next-producer.json`：
235dc/235e4经3464c出队并写manager+80；235f8/23600写+78；23614/2361c写+70；
23b74/23b78从manager+80读出gate并调用38994发startup release。
还需接这条manager初始化/creator握手生产链，再让worker消费现存barrier。

## 运行

在现有WSL Python环境运行，不重跑旧模块检查：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_worker/build_owner.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-worker-accounting/map --output runs/ane-owner/map
$PY -B research/ane_worker/check_owner.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-exception/checkpoint.json --artifact-root "$P" --map-directory runs/ane-owner/map --output runs/ane-owner
```

`checks.json`为PASS、1项；`trace.json`保存实际访问/event和最后fault；
`owner-checkpoint.json`为owner完整构造后，`constructed-checkpoint.json`为worker完整构造后。
