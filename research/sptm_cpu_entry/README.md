# 真实 CPU 初始化、event0 状态发布与 TXM 入口

本模块在既有完整 Frame、CompletionMemory、同一串行 domain、PAC 和 fetch epoch 上执行目标函数。
原始来源为外部 P 的 `reconstruction/monitors/sptm-complete.asm` 与
`firmware/sptm.t8132.release.im4p.payload`；`words.py` 固定368条原始指令，检查逐条绑定 payload。

## 实际执行

- **89d5c..89ed4完整本地函数**：由输入CPU index实际计算`B+9c030+index*e40`，
  检查CPU+1，89d9c清CPU+410、89da0清CPU+438。
  按59268的物理arena及a5a58/a5a60区域表完成实际地址匹配，写CPU+e38；
  保存常量结构、读取MPIDR，89e64执行实际16位LDSETH，写CPU+2，恢复完整callee现场并RETAB。
  不匹配的映射仍按目标分支到8d558，该外部callee未在本模块展开。
- 本案例index0得到CPU=`fffffff02709c030`。**该地址在初始化、寄存器绑定、event0与TXM入口中一致**。
  CPU+438初始A5，89da0实际写0。
- **60de0..60e14完整非返回调用者**：SPSel选择bank1、从真实CPU+428加载monitor SP，
  生成X0=0的event0并分支8e918。
- **8e918..8ec60完整事件调度本地body**：读取真实CPU+438=0；按目标表state0/event0选中59af8，
  读取next-state2、context-kind0、flags0和action。
  8e98c实际写CPU+410=0，**8ec48实际写CPU+438=2**，8ec5c以APIA/modifierd7e1认证BRAA。
- 表项原始action fixup=`8040d7e10008ad10`，目标**8ed10**。
  **8ed10..8ed20完整包装**真实签名LR、保存FP/LR，再BL60ab8。
- **复用已确认的60ab8..60b60语义**，由目标指令设置monitor SP、保存CPU+960..980五字段，
  写入显式架构寄存器存储bank。最终原PC **60b60 ERET** 停止
  `NEED_EXPLICIT_GXF_ERET_TRANSITION`，CPU+438保留2。

架构存储投影直接复用`research/txm_sptm_panic/projection.py:RegisterProjection`。
SPRR/SCTLR/GXF寄存器访问保留具体寄存器值和顺序；实际权限及世界切换由ERET边界承接。
PAC复用`research/sptm/owner_pac.py`和`event5.py`，采用明确guarded-EL1、QARMA5/base实验配置。
真实M4的EL、有效key和硬件转换状态仍未知。

## 显式输入和调用边界

检查复用`prepare_owner_return`构造既有合法完整Frame/backing/fetch epoch，随后调用新的目标函数；旧案例不重跑。
89d5c的LR采用其实际调用点896bc的继续地址896c0；函数真实返回该PC。
随后以独立完整函数调用边界进入60de0，896c0之后的启动分配循环尚未执行。

完整CPU初始RAM、CPU index、MPIDR、区域映射表、有效实验key、CPU寄存器绑定和loader发布属于显式输入。
CPU+438没有host输入覆盖；两次目标写入及其PC全部保存在checkpoint中。
authenticated fixup在实验loader输入中签名并发布，目标8e97c从59b00实际LDR消费该值；真实loader尚未执行。

**monitor stack的CPU+428仍为明确boot RAM输入**，本案例`fffffff0270c9000`。
最近真实写者为8985c，它位于较大启动函数的87334分配/区域转换路径之后。
89d5c实际生产的是CPU+e38及状态字段；60de0/60ab8实际从CPU+428加载live SP。

LDSETH采用同domain锁保护的同步RMW，旧值从同一backing读取，实际写入2字节，再返回旧值。
它是relaxed操作，失败写保留CompletionMemory的未决partial-write门限。

## 新增结果与消费checkpoint

[3 PASS，uid1001](../../runs/sptm-cpu-entry/20261209T231805.429285Z/checks.json)：

1. 缺MPIDR时停89e4c，保留真实CPU初始状态0及此前输出；补足后原PC恢复，完成RETAB。
2. event0实际发布状态2，缺SPRR源寄存器时停60af8，状态2和真实monitor SP保留。
3. 原PC补足源寄存器，五字段真实保存，执行到60b60 ERET并保留现场。

可消费产物：

- `runs/sptm-cpu-entry/20261209T231805.429285Z/checkpoint.json`：实际CPU地址、完整GPR/SIMD/PC/SP/NZCV、
  当前world/SP banks、架构存储值、fetch token和pipeline、状态0/2的目标写入来源。
- 同目录`checkpoint.ram.bin`：同backing的连续内存快照，基址/长度列于JSON的`ram`字段。

已有Bus可用`bus.put(int(snapshot['ram']['base'], 16), ram_bytes)`安装同一快照，
随后将CPU寄存器绑定到`snapshot['cpu']`，以原有TXM panic Frame提供显式FE接收现场。
不得将它搬到旧180000 CPU对象；后续panic应在同一真实CPU对象消费438=2。
输入的TXM panic寄存器、异常PSTATE/ESR和接收stack切换仍由原有分阶段接口承接。

```sh
/home/researcher/apple-research/.venv/bin/python -B research/sptm_cpu_entry/check.py \
  --artifact-root "$APPLE_RESEARCH_ROOT"
```

依赖外部P、既有sptm模块和已用于原60ab8路径的Capstone；新输出在`runs/sptm-cpu-entry/`。

## 真实 CPU checkpoint 与 staged FE panic 集成

`staged_panic.py` 恢复上述CPU producer的RAM和已保存的真实TXM SVC Frame，
通过既有`receiver_adapter.run`、`txm_panic_translation.resume.run`、
`txm_panic_dispatch.dispatch_runtime.resume`执行接收端、地址转换和panic owner分派。
原TXM checkpoint来自`runs/txm-relocation-panic/checks.json`，没有重跑producer或旧案例。

两个checkpoint逐字节合并：重叠字节必须相同；本例相等重叠字节0。
CPU始终为`fffffff02709c030`，CPU+438=2和CPU+960的五个保存环境字段贯穿接收、转换与panic分派。
原producer的区域表首行保留；显式增加第二行覆盖真实panic消息VA，由完整87a74函数实际转换并写回记录。
新增owner初值、当前CPU-id、panic record/translation stack及loader签名均在输出`explicit_inputs`记录前后值和来源。

ERET/GXF异常投递仍使用明确stage：保留原TXM的GPR/SIMD，只安装64400接收PC、从真实CPU+428读取的SP、
EC15/ISS0与选定SP banks。后续各阶段使用**同一native Frame、RAM字典、串行domain和寄存器存储projection**。
`FrameView`直接代理该native Frame，供既有sptm指令执行器继续，不复制寄存器现场。
原epoch作为显式staged compiled stream输入消费，每条仍核对同backing目标字；硬件fetch/context-sync状态保持未知。

[新增1 PASS，uid1001](../../runs/sptm-cpu-panic/20261209T232359.741174Z/checks.json)：

- 64400→61904/FE恢复真实五字段→60fa4→87a74实际区域转换→61008→8e918。
- panic的**8e944实际读取真实CPU+438，顺序事件的值为02**；state2/event9读取真实59f18行。
- 8ec48实际发布next-state15，8ec5c真实APIA/BRAA认证后到**612c8 action入口**停止。
  此时CPU+410=2；CPU+960五字段保留，action尚未执行。

同目录`checkpoint.json`保存最终native Frame、实际读取/认证事件和RAM overlay。
恢复该结果时，先装入`overlay_base_checkpoint`所指producer RAM，再应用`blocks`；
无需旧180000 CPU对象。命令：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/sptm_cpu_entry/staged_panic.py \
  --artifact-root "$APPLE_RESEARCH_ROOT"
```

另需已有`runs/txm-sptm-panic/map`、`runs/txm-panic-translation/map`、`runs/txm-panic-dispatch/map`编译产物。
