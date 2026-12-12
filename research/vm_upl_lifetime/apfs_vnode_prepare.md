# APFS source inode → 新 fsnode 的实际准备路径

目标是 M4 iPadOS 17.6.1/21G93 的 `A709054`。实现使用同一个 PC-aware
`mapper_bus`，接在 `apfs_fsnode_initialize_reference` 实际产出的 fsnode 后面。
本轮新增 **408 条原指令**：首轮三个新 scope 共389条，随后两个真实 allocator
续段共19条。constructor 的145条原target通过相同入口CPU与有序read-proof复用，
C在每个新recipient Bus重新执行constructor；没有重跑旧guest。

## 已实现的连续路径

`A709054` 的实际函数序言、workspace清零和 `IOMalloc@85ED4C4`；后者沿真实
`85ED4F0 → kalloc_ext@8026C54` 进入已有 `iomalloc_allocator.c`。
原生scratch分配当前停在 **8026C78读取7AD5E74/2B**，缺实际heap hash/header。

另一个明确的raw scratch分配后component ABI从 `A7090B8` 开始，依次执行：

- 实际allocation accounting、参数区清零、created byte写零，读取constructor在SP+28发布的node。
- 两个真实volume/thread缓存选择器 `A738670` / `A738704`，通过真实
  `current_thread@815B5A0` 查询TPIDR；没有缓存时执行 `vnode_fsnode@81D10B0`。
- 实际从source inode读取并写入新node：objectid+8、mode+88、flags+7C、
  状态+70、+28、+68、+98、+74等。样例实际产出mode=`81A4`、
  +68=`2B008`、+98=`120001080000`。
- 真实credential比较。缺GOT输入的scope保留 **A7091F0读取7F64F38/8B**；
  明确声明相同software credential的scope走原代码的相等分支。
- `A709250 → lck_rw_lock_exclusive@802DC10` 直接复用现有C，在本Bus实际修改
  source inode锁及thread计数，不返回服务化的成功值。
- `A7092B0 → A79E658` 实际metadata helper序言、strlen、清空输出及按文件名
  长度计算variable key大小；沿 `85ED560` 的真实tag和tail-B进入已有kalloc。
  当前停在 **8026C88读取7F70F78/4B**，即descriptor `7F70F30` 的+48 flags。
  tail-B的PC=`85ED574`，继承返回地址=`A79E6DC`。

这些步骤已经更新constructor产生的新node。source inode/volume/thread仍是显式的
调用者软件输入；scratch分配后入口接收raw CC-filled 0x400 storage。
native分配前scope单独保留，分配后component ABI没有宣称allocator原生完成。

## 接口与输入

接口沿用 `apfs_vnode_prepare.h`，profile=7明确serialized LSE、PAuth inactive和
opaque return ABI。`params`记录实际workspace地址，`prepared`保持0，尚未写VREG。

完整函数入口 `A709054`：X0=volume，X1=source vnode，X2=NUL文件名，
X3=fsnode指针槽，X4=empty vnode输出槽，X5=objectid，X6/X7=原参数；
入栈+0=flags，+8=credential/context，+10=created-byte指针。

内部入口 `A7090B8`：X0=raw scratch，X19=objectid，X20=volume，X21/X23=原flags，
X22=empty vnode输出槽，X25=source vnode，X26=SP+F0参数区，X27=constructor发布槽，
X28=created-byte指针，X29=原FP；SP+80是原文件名参数。栈workspace及上述carrier是
明确的函数component ABI，没有从外部Bus或旧完成对象移入状态。

GOT值及strlen mask table来自本KC的原数据；GOT所指的credential全局值是独立标记的
software caller dependency。未知policy predicate/共享volume锁路径保留真实callee边界。

## 验证与证据

`Q/apfs-vnode-prepare/checks.json` 保留最初389条指令的通过结果。
`Q/apfs-vnode-prepare/allocator-tail/checks.json` 是当前实现的两个实际allocator
continuation，通过19条新增原字，比较包含原先constructor与prepare的全部有序访问。
两条连续路径分别比较111/184个有序访问和12924/12972字节适用RAM，
包括逃逸的临时fsnode指针、整个参数workspace、source inode锁与thread状态。
strict、architecture事件、设备访问和pending ABI一起比较；callee-save/PAC栈槽为private。

原target均先于C执行保存。首轮扩展allocator时，组合比较漏加了继承的3个architecture事件，
修正的是harness的前缀事件组合；原target和C缓存保留，没有重跑guest。

当前入口：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/vm_upl_lifetime/apfs_vnode_prepare_check.py
```

已有检查通过且输入未变时直接使用保存结果。首次生成前缀receipt用`--targets-only`，
生成新allocator续段用`--allocator-tail-only --targets-only`。

## 尚未到达的真实依赖

`A79E658` 在key分配之后调用 `A79E7B8`；后者还需要真实zone `AE14D28`、
查询context和B-tree/磁盘metadata。该路径会先于name formatter及vnode参数完成执行。
因此尚未执行 `A709410 → snprintf@8497994`、`A709458` 的VREG写者和
`A709498 → vnode_initialize@81A9158`，vnode+E0发布也仍在其后。

现有 `typed_heap/data_heap_init.c` 与 `ane_sender/initializer_format.c` 中的snprintf
是特定host格式化逻辑，不能直接作为本目标的PC-aware snprintf原实现。

后续参数writer实际读的是 **AE14880**；它由APFS operation descriptor `7F6A2A8`
的注册项发布，对应第4个vector，pageout仍为 `A74492C`。
依据是已有 `Q/vfs-vnode-ops-initialize/output-slots.json` 与目标 `A709464` 原字。
不能把另一个global `AE14DD8` 直接代入。
