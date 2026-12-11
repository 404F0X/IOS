# 同一 ANE method heap 的真实释放、双向合并与再分配

从 `Q/ane-method-heap/checkpoint.json` 恢复已经实际生产的 heap、mutex、
RTKit 线程和资源对象。新增独立调用栈，原 `8570c` caller Frame 保持原值。
软件 region、guard、thread/DAIF 沿用父组件的明确 ABI。

新增 **1184 条原指令 PASS**，依次执行真实方法：

1. `93b4c` 释放父组件申请的 88B：形成独立 96B free block，按大小插入链首。
2. `93b4c` 释放相邻 32B：实际合并前、后两侧 free block，库存恢复 1048512B。
3. `940b4` 再申请 88B：实际搜索、分割并返回先前地址 `7817ff68`。
4. `93b4c` 释放新块：库存再次恢复 1048512B，method mutex 已释放。

所有释放都经 `93974` 原生 ownership 检查和实际 mutex，进入
`9a4bc -> 9a17c`。保存的 PC 轨迹中，第二次释放各执行一次 next/previous
neighbor unlink；未进入 runtime-free fallback。

独立 `method_heap_lifetime.c` 以 boundary tag 和按大小排序的 free list 建模。
每一步比较完整 **1MiB heap** 和 context 的 free-head，目标执行另与原字
Unicorn 比较全部寄存器、完整 RAM 和有序写。分配与释放返回服务均为 0；
父级资源对象及其余已知 RAM 保持，父输入重跑 0。

`restore_checkpoint(payload,artifact_root,directory)` 返回
`(saved,bus,arch,frame,engine)`，仍保留原 `8570c` Frame。
`Q/ane-method-heap-lifetime/` 保存 checks、四段 target/oracle、轨迹和完整现场。

这条分支完成上述有效指针的堆生命周期。原生启动 region/熵、线程调度、
其他 heap/fallback 及并发争用路径继续保留为未完成项。
