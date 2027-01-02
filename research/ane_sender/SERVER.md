# AneServer 的真实分配与 constructor 依赖

本段从已通过的 `runs/ane-command-return/checkpoint.json` 保留原407c8请求Frame，
在同一live RAM执行缺失的server生产者。新内存输入是800000..a00000的2MiB未使用RAM，
初始字节CC。完整99f98真实登记region、写free block和free-list，再交原heap600000使用。
目标把heap+80写1、heap+88写200000；没有预填allocator header或allocator返回值。

`build_server.py` 私有扩展完整99f98、88030/87ba4及其新依赖，
新增零MOVI、87e78的D1立即数和9a088 CCMN原字特例；共享builder保持原接口。
原指令940b4随后真正分配server9fa518，3d3ac清controller+178，3d3b0写+24c=3。

## 缺失启动生产者

未映射的50a310/508798/5087b0使用原Mach-O对应的zero-fill BSS初态。
真实37378以明确capacity16建立quota6108f8并发布508798；
真实3ac14/3ab3c以明确capacity16建立事件资源池610840并发布5087b0，
所有对象、队列及resource存储均通过目标分配器和34478生产。
容量16是本段显式有限输入，目标boot默认见下文。

原controller fixture的+10仍AA，server的323c4/32e04会把它当父descriptor使用。
先用真实323c4为现有controller220000建立base identity，明确输入parent0和
辅助标签743800的`CANEController`；再执行3ccdc..3cce8真实派生vptr发布块。
controller+10最终为610350，活跃字段+40以后的请求状态继续保留。
此为依赖constructor分阶段接入，原请求Frame不参加辅助constructor，也没有被改写。

## Registry capacity 的来源

旧`check_owner.py`明确把W3=2交给37680；2来自fixture。
目标固件唯一实际caller是1dd24 BL37e98（37e98是B37680），其1dd14为
`LDR W3,[X19,#f0]`。启动constructor在1cba0加载B02E0的Q1，
1cbb0写入boot对象+f0，原16字节为两个QWORD **128、64**。
因此默认owner registry容量128，事件资源池默认64。

同一constructor的1cb84..1cb98产生+d0=1024、+d8=1024、+e0=2028、+e8=1024；
其中B02D0原QWORD为2028、1024。1dc44把+d0交341a0，
1dc9c..1dcac把+e0交34bf8（semaphore pool），1dcc4把+e8交37378，
1dcec把+f8交3ac14。现有semaphore16和owner2均为早期有限fixture输入。

旧有限输入的owner3e0000、pool61fd08：slot0保留TASKTERMINATOR，50aa08=61d308；
slot1+48为原worker handle61bcf8。38268/383a0从同一owner+80 free-index队列取槽，
当前2槽全占用，真正返回0。完整server constructor已到23b34的line106诊断；
server+108=0，controller+178仍0，done244仍0。
保存的严格现场是`runs/ane-server/producer-checkpoint.json`（291a4、LR23b38），
原407c8请求Frame与同RAM在`request-checkpoint.json`。

## 新默认资源案例：完整88030返回并发布+178

`check_server_boot.py`是**独立的新boot-input case**，采用既有`ane_worker/check.py`的
明确creator/thread/stack/初始heap、blocked sender和timer输入。此前cap2 registry和原407c8
请求Frame继续保存在旧案例；本例创建新的registry、terminator、server worker和资源身份。

真实1cb78..1cbb4在boot对象750000产生64/1024/1024/2028/1024/128/64参数，
依次交给完整341a0、34960、34bf8、37378、2af1c、3ac14、37680。
这次真实资源结果为：

| 全局 | ctor | 容量 | 对象 |
|---|---|---:|---|
| 508748 | 341a0 | 1024 | 61ff18 |
| 508758 | 34960 | 1024 | 9f59c8 |
| 508760 | 34bf8 | 2028 | 9eb4e0 |
| 508798 | 37378 | 1024 | 9d6f08 |
| 5086f8 | 2af1c | 64 | 9d6e48 |
| 5087b0 | 3ac14 | 64 | 9d5b00 |

完整37680创建registry9cd130、capacity128，真实free-index队列供server factory取slot1。
新增controller base identity来自323c4，随后3d3a4真实分配server9c3408并调用88030。
23564真实分配全部gate/queue，创建worker9b30c0、context9b2d70；creator实际阻塞，
terminator及worker经真实SVC/selector/ERET运行，startup ack/gate与dispatch-3完成。
两次110b4/10f40及33330建立buffer/event资源；20944派发两条-7，由worker2401c实际绑定。
87e84发布50a310=9c3408，完整constructor返回，**3d3cc实际发布controller+178=9c3408**。
最终PC3d3d0、SP3d9000，server+5ac0=000000ff000000ff；+5a50/+5a58/+5a60/+5a68
分别为9b21b8/9b2b28/9b1888/9b0dc0。

内存池对齐输入也经过真实2b86c→3b590→9595c→2b874，读取原DATA D9D7C=8，
发布508710=8。新增buffer descriptor全零/全一SIMD初始化均执行原指令语义。
`runs/ane-server-boot/checks.json`新增接入1例PASS；完整checkpoint含新Frame/架构/RAM，
各已完成resource/owner阶段也分别保存。继续缺口是从这个新registry重建SET2所需
manager/queue/sender调用链；原407c8请求尚未接入，controller+244保持新对象初态0。

`runs/ane-server-boot/boot-oracle-checks.json`新增一次原字对照PASS：
完整15词boot参数块和C3BC全一MOVI。全部GPR/SIMD/SP/PC/NZCV、8B规范化写beat序列
及最终写入内存一致。旧已过5片段oracle直接保留。

## 新检查与重现

`runs/ane-server/oracle-checks.json`为新增1次针对性原字对照PASS：完整99f98新增region
及36次写序列、server D1 MOVI、base Q0 MOVI、CCMN两个条件分支；比较全部
GPR/SIMD/SP/PC/NZCV、写序列和最终写入内存。旧barrier/dispatch/failure检查直接加载。
`map/source-receipt.json`列出新原字及复用依赖；`trace.json`保存最近恢复段访存和边界，
checkpoint中的observations保留各构造阶段及中途未实现入口。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/build_server.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-companion/map --output runs/ane-server/map
$PY -B research/ane_sender/continue_server.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-command-return/checkpoint.json --artifact-root "$P" --map-directory runs/ane-server/map --output runs/ane-server
```

继续点加载相应`--resume-checkpoint`；资源constructor中途停止另带`--resource-checkpoint`，
同一RAM继续，避免重复分配。`arena-checkpoint.json`和`resources-ready.json`保存已经完成的依赖。

独立默认参数案例：

```sh
$PY -B research/ane_sender/build_server.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-companion/map --output runs/ane-server-boot/map
$PY -B research/ane_sender/check_server_boot.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-exception/checkpoint.json --artifact-root "$P" --map-directory runs/ane-server-boot/map --output runs/ane-server-boot
$PY -B research/ane_sender/check_server_oracle.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-exception/checkpoint.json --artifact-root "$P" --map-directory runs/ane-server-boot/map --output runs/ane-server-boot --boot-words-only
```

本轮新增3273词，复用10009词。新case中未实现入口逐个扩展后由保存PC继续，
已完成的constructor没有因续跑重复分配；`--resume-checkpoint`可继续中断的新case。
