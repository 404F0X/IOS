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
opaque return ABI。`params`记录实际workspace地址，分配与元数据前驱的`prepared`为0。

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

## 从扩展字段到 XNU 普通文件 vnode

独立入口 `A70938C` 从元数据决策之后开始。此时 `A709190` 已将 X25 换成源 inode。
读取 +148 的 16 位计数，按 +150 指向的四字节描述符顺序找类型 4。每个前置字段的
长度分别向上取整至 8 字节，累加位置以 +158 指向的数据为基准。第一个类型 4
长度小于等于 1、字段表为空或遍历未找到时，直接选用 KC 的 `NO-NAME`。
五例共 150 条原指令、83 次有序访问，完整内存及调用参数一致。

下表按每个调用阶段列出动态原指令数。各侧从自己的上游记录取得内存及参数。
进入格式化器时保留 X0–2、X19–30 和 SP，易失临时寄存器、SIMD 与标志显式置零。
实际 `snprintf`、`_doprnt` 和 `putc` 返回到 `A709414`，长度按 UTF-8 字节计算，另写末尾 NUL。

| 名称 | 格式化 | 返回字节 | 参数写入与锁 | XNU 发布 |
| --- | ---: | ---: | ---: | ---: |
| `NO-NAME/..namedfork/rsrc` | 936 | 24 | 71 | 62 |
| `笔记.txt/..namedfork/rsrc` | 1020 | 27 | 71 | 62 |

参数写入复用各侧 `81D0458` 对 `AE14880` 的注册写入（descriptor `7F6A2A8`，
零起算索引 4）和 fsnode 构造器对锁的 16 字节初始化。挂载点、线程由软件提供。
`A709498` 以 flavor 0、size 0x58、参数区及输出槽调用 `vnode_initialize`。
在该函数 ABI 补入显式空 vnode 后，XNU 取走并清空槽，持锁清除 `VL_DEAD`，
解锁后在 `81A3F8C/94/9C` 依次写入 +D0 的 v_op、+70 的 VREG、+E0 的 v_data。
两例各有 33 次参数阶段和 20 次发布阶段可见访问，比较排除被调用者的私有保存栈。
参照 xnu-10063.141.1 `bsd/vfs/vfs_subr.c:6981,7318` 与 `bsd/sys/vnode.h:239`。

按顺序运行 `apfs_name_select_check.py`、`apfs_name_handoff_check.py`、
`apfs_vnode_publish_check.py`。原码及 C 结果在
`Q/sptm-boot-region-transition-live/{apfs-name-select,apfs-name-handoff,apfs-vnode-publish}`。
独立格式化器用例见 [apfs_resource_name.md](apfs_resource_name.md)。

原生前驱仍缺 scratch、key 分配、`A79E7B8` 的 zone `AE14D28`、查询上下文、
B-tree 元数据及 `vnode_create_empty` 的产物。发布阶段停在 `81A3FA0`，后续还有
`vnode_initialize` 返回与 `A709690` 写回 fsnode+20。
