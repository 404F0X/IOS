# Real root-mount defaults, locks and queue producers

目标为21G101 kernel XNU10063.142.1。公开基线为
[XNU10063.141.1 vfs_rootmountalloc_internal](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L1125)
及 [vfs_busy](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L1044)。
已定位的原字和源码直接采用：`runs/vfs-mount-association/rootmountalloc.asm`、
`8198a0c.asm`、`802dcbc.asm`、`8707c90.asm`、`871703c.asm`、`vfs_subr.c`。
本段仅增加 `root_alloc*`，复用已经通过的association/VM Frame、Bus、target map及原字runner。

## 入口与显式输入

真正的 **vfs_rootmountalloc_internal=81a21fc..81a23dc** 全函数已纳入新map，
同时绑定完整 `mount_lock_init@8198a0c`、`vfs_busy@81a20ac`、
`lck_rw_lock_shared@802dcbc`、`mac_label_alloc@8707c90`、
`mac_mount_label_associate@871703c`、`zalloc_flags@80275fc`、`zalloc_id_flags@808de5c`。
共572条scope原字，其中487条为基线map之外的新地址；新增ISA语义0。

函数调用使用有限输入：vfstable **140000**（name=`apfs`、vfc_flags=`00200080`、refcount0、
raw ops pointer=`142000`），device-name **141000**（`root_device\0`），以及独立64KiB LAB栈
**370000..380000**，入口SP=`37ff00`、LAB LR=`90000`。
vfstable和ops存储属于显式fstype ABI；APFS实际registration仍在上游。
AP thread/CPU上下文沿用原VM snapshot，preemption入口为3。
指针认证沿用该组件已有的 **SoftwarePAC identity ABI**，其token属于软件实验模型。

首先实际执行真正入口，**81a2228 BL80275fc** 自然产生
X0=**7ad8fe0 mount_zone view**、flags=**4 (Z_WAITOK|Z_ZERO)**。
原zone view的zone/stats为0，真正allocator在
**8027628 `LDR W9,[X9,#1c]`** 读取 **1c** 严格停止。
`root-entry-missing-zone-state.json` 和对应boundary保存该Frame；这个分配尚未返回。

第二个案例是明确的 **post-allocation function ABI**，入口 **81a222c**、
X0=外部分配并清零的mount storage **108000..108a20**。
它从已比较的真实root prologue调用现场分叉，保留目标产生的stack save area、X20(devname)、X21(vfsp)。
post-allocation入口与原blocked allocator各自保留独立Frame，storage/fstype/stack均是该案例入参。

## 目标实际产出

以下字段均由原字写入，零storage中没有预先放置队列尾、锁、defaultIO或认证指针：

| 字段 | 实际产出 / writer |
|---|---|
| mount+900/904 | maxread/maxwrite各65536，81a2238 |
| +908/90c | segment count各32，81a2238 |
| +910/914 | max segment size各65536，81a2244 |
| +918/91c | alignment mask3fff、device block size512，81a2244 |
| +920/924 | IO queue depth32、ioscale1，81a2250 |
| +928/+9d0/+9e0/+990/+988 | ioflags0、realrootvp0、TTL2、throttle-mask63、devbsdunit0 |
| +18/+a00/+970 | 真实mutex type22000000及group属性，8198a28/3c/54；owner清零 |
| +960/+96a | rw type33000000、属性42，8198afc/8198b04 |
| +968 | 实际vfs_busy取得shared rwlock，计数1，802dd24 |
| +40/+48 | vnode queue `(0,108040)`，81a2284/288 |
| +50/+58 | worker queue `(0,108050)`，81a2290/294 |
| +60/+68 | new-vnode queue `(0,108060)`，81a229c/2a0 |
| +30 | 实际PACDA发布vfstable140000，modifier为field-address/discriminator fb4a，81a22b0/2b4 |
| +28 | 实际PACDA发布ops142000，discriminator5942，81a22c8/2d0 |
| +70 | **204081 = 4001 \| (00200080 & dff0b7fe)**，81a22d8/2f4 |
| +38 | vnodecovered0，81a22dc |
| +d4/+e4/+4e4 | `apfs\0`、`/`、`root_device\0`，真实strlcpy及copystr循环 |

静态group属性从原image实际初值读取。真实LDADD将 **ab41b34→3**（三个mutex）、
**ab41b38→1**（一个rwlock）；rw共享获取将thread+204递增1。
真实mount-list CASA/CASL操作 **ab86a90**，保护vfstable+1c的 **0→1**。

随后真实 **81a2380→8707c90→808de5c** 为MAC label请求 **zone ID4、flags4**。
其zalloc fast prefix看到cache0，将preemption **3→4**，进入
**8089564 zalloc_item_slow**。当前停点是尚未纳入本组件map的真实callee入口（error2），
不是label分配成功；zone4的z_self/stats/cache/lock在原冷image中均为0，后继需要该zone的真实初始化/资源。
mount+9c8 label尚未发布，mac_mount_label_associate及root函数最终return尚待执行。
`post-allocation-production-state.json` 保存此完整调用现场，下一步可从8089564接zone4 producer/allocator。

## 同mount消费与新检查

从上述保存Bus再分叉独立helper ABI，使用64KiB栈 **380000..390000**，
将同一个mount **108000** 交给实际 `insmntque@81a03e8`。
它消费本段原字生成的空队列头，写出vnode+d8认证mount指针和双向链接，
普通队列变为 `(vnode=b0000, tail=b0020)`，vnode hold和mount reference各为1。
该helper实际preemption **4→5→4**；原label-allocator pending Frame保存在结果checkpoint的
`pending_constructor`，真实entry的mount-zone失败现场也继续链接。
该消费是独立function ABI，完整mount构造仍停在上述分配依赖。

`runs/vfs-root-alloc` 的新增结果：

- `checks.json`：3个新原字/模型比较PASS：真正入口到allocation-call、真实零view失败、post-allocation字段生产。
- `readable-checks.json`：新增独立可读C与已保存post-allocation结果比较PASS；全persistent RAM/image overlay和顺序写字节一致。
- `association-checks.json`：新输入下的同mount insmntque原字比较及可读C比较PASS。
- 全部target比较包含GPR/SIMD/SP/PC/NZCV、完整RAM/image overlay及顺序读写beats；C排除实际compiler save bytes。

root constructor结果保存后直接用于C和新输入helper检查；旧association/VM/APFS检查均未重跑。
复现命令只涉及本段：

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
OUT=runs/vfs-root-alloc
$PY -B research/vfs_mount/root_alloc_build.py --artifact-root "$P" --run-root "$OUT"
$PY -B research/vfs_mount/root_alloc.py --artifact-root "$P" --run-root "$OUT"
$PY -B research/vfs_mount/root_alloc_check.py --artifact-root "$P" --run-root "$OUT"
```


## Root mount 到真实 pageout / swap 错误回滚

`root_pageout_check.py` 接受上面的同mount结果，保留其目标生产的flags、锁、三个队列、引用及签名关联。只引入既有有限FSNODE/VOLUME、锁组、vnode参数和decoded inode输入；不引入旧mount/vnode字节或PAC tokens。实际vnode-private发布及vfs_setfsprivate将这些对象绑定到新mount，然后恢复原APFS pageout入口Frame。原MAC allocator Frame继续单列保存。

这次产生真实行为差异：root constructor写出的flags=`204081`含`MNT_RDONLY`。目标`818de6c`读mount+70，`818de70`按bit0进入只读分支；cluster_pageout返回**EROFS30**并触发UPL清理。公开XNU10063.141.1 `bsd/vfs/vfs_cluster.c:2288..2292`有对应的MNT_RDONLY/UPL_ABORT_FREE_ON_EMPTY/EROFS分支。新路径不再经过旧有限mount的extent/ERANGE34路径。

第一次停8500cc4的RETAB时，恢复已由`apfs-swap-error`实际BL/PACIBSP生产者确认的同一caller身份（SP33f90/token5fc62d534a4ce47b）。`root_pageout_finish_check.py`只导入这项已验证PAC元数据，不改guest栈/PC/LR；同image的原chained-rebase解析waitq-table初始指针。真实RETAB→80b773c及swap error tail随后完成：vnode iocount3→2、swap I/O1→0、bitmap6→2、CSEG slot2清零、file/global used2→1。最终停真实invalid-waitq panic入口873166c；原root label allocator仍pending，mount ref/hold1、只读flags及preemption4均保留。

`runs/vfs-root-alloc/root-pageout-checks.json`记录3个新输入原字比较；`root-pageout-finish-checks.json`记录其唯一新错误尾段。全部GPR/SIMD/SP/PC/NZCV、RAM/overlay和有序读写一致。已接受的root创建、insmntque、旧ERANGE34及原PAC生产者不重跑。现场为`root-mount-pageout-state.json`、`root-pageout-swap-rollback-state.json`。

```sh
$PY -B research/vfs_mount/root_pageout_check.py --artifact-root "$P" --run-root "$OUT"
$PY -B research/vfs_mount/root_pageout_finish_check.py --artifact-root "$P" --run-root "$OUT"
```
