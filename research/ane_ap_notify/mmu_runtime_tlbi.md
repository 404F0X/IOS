# Same-runtime TLBI continuation checks

检查前假设：root在map277条后的同Bus96640接显式closed single-PE uncached EL1NS域，
真实mapper继续写其余七个32MiB block，DSB完成原TLBI请求。C从初始RAM/真实Frame独立
计算剩余PTE，原字UC检查全部CPU/RAM/stack/有序写。原native严格TLBI Frame保持在父map。

本模块只消费root先保存的targets，不写targets/source/experiment。
TLBI/DSB/ISB经明确软件架构回调，UC执行普通原字并核对完整domain；不把它说成UC真实TLB探测。

## 结果

`Q/ane-mmu-runtime-tlbi/checks.json` 为 **PASS_RUNTIME_TLBI_MAP_CONTINUATION**，
新增 **47,715条原字/Unicorn通过**。六个先保存target的原字数依次为1、23,740、
6、26、6、23,936；具体以checks.stages为准。父277字及其他父链重放0。

C算法从首段initial RAM和真实96640寄存器构建自己的可写内存模型，执行剩余首范围、
原资源表后续四项、context选择、critical锁、block递归、真实95dc4表页分配公式、
完整9633c初始化、原生页表转PA及发布。C所有非stack物理RAM字节及4,124项有序
非stack写与target一致；Unicorn另外覆盖全部Frame和stack写。

完成的资源映射：

| VA范围 | 实际结果 |
|---|---|
| f0000000..100000000 | 256MiB，8个32MiB L2 block，首个PTE由父277字生产 |
| 500000000..502000000 | 32MiB L2 block |
| 48d668000..48d66c000 | 16KiB L3 page，经实际split/allocator |
| 380000000..388000000 | 128MiB，4个L2 block |
| 302668000..30266c000 | 16KiB L3 page，经实际split/allocator |

实际95dc4从当前arena产生两张16KiB表：f8000、fc000，50bf18由0变2；
9633c完整初始化4096个描述符，再由原AT查询自己页表生产的PA后发布，
最后一次parent slot=f4c08、descriptor=fc403。没有allocator-return成功服务或新RAM输入。
15个VAALE1IS及2个VMALLE1IS共17个请求均由实际DSB SY完成，所有domain cache/access
清单始终为空，来自明确uncached软件profile。当前50a548已解锁0，50aae0由原caller写2。

新增直接负例在恢复的新Bus调用 `translate(f0000000,'x')`，准确抛
`KeyError(('architectural translation fault','permission',2,14,'0xf0000000'))`。
Frame、RAM、architecture/domain、walk_count及accesses均不变；guest执行0。

## 原字与回调边界

每个UC原字调用使用真实Xt作为TLBI/AT输入，并在原oracle恢复现场之前比较完整domain。
历史code-gap最终PC临时从oracle.code inventory移除，保持当时普通4B读取与bound fetch
的区别；不会因后续补窗口改变原target的取指/页表walk统计。
已缓存oracles再次只读。检查入口支持 `--oracle-only`，供root仍追加target时提前缓存新原字。

source中的profile明确是non-native closed EL1NS单PE/uncached域；PAR的NS UNKNOWN=0、
实现bit10=0、fault高16位=0也来自该明确profile。原AT967e8缺adapter及VMALLE96320
严格Frame作为历史target保留。

最终严格 **95eb4/error2/detail95eb4** 是下一原函数尚未绑定的入口，heap尚未进入。
后继通过root的 `mmu_runtime_tlbi.restore_checkpoint(payload,artifact_root,directory,stage=None)`
恢复完整当前Bus/架构/Frame，不需要迁移本checker的C预期内存。

```text
python -B research/ane_ap_notify/mmu_runtime_tlbi_check.py
```
