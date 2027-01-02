# Same-reset-Bus runtime mapping

执行前假设：从同Bus95e20严格代码边界接完整实际映射链，其context、表页、CPU bank及
arena来自当前reset祖先。预期原字产生PTE/allocator输出或严格停在新架构/物理输入。
新输入为代码绑定；不增加RAM、CPU或PAR值。实验先存Q/ane-mmu-runtime-map/experiment.json。

只运行新增后继，目标完整Frame/RAM/architecture/写序列先保存，随后独立C和原字检查。
父regions检查现为PASS_ORIGINAL_PAGE_REGIONS_AND_MAPPING_CALLER_BOUNDARY。

新增 **277条原指令/Unicorn通过**，`checks.json` 为
`PASS_RUNTIME_MAP_STRICT_TLBI_BOUNDARY`。C从首段initial RAM和真实caller参数
独立计算context选择、critical锁及首个block descriptor，核对完整非stack物理RAM；
Unicorn另核对全部GPR/SIMD/SP/PC/NZCV、stack/所有RAM和有序写字节、系统寄存器历史。
三个target均先于checker保存；补code window只恢复当时Frame，前段不重跑。

## 实际链与当前状态

输入是原9da28 caller到95e20的真实Frame：X0=3c000、X1=3c000、X2=4000、
W3=21b。实际锁链95e00→968a4→94660读取同Bus DAIF2c0，原968d4将50a548
由0写1。95d68实际选50bf20 context，9638c完整属性分支将21b转为60000000000445。

964c8沿已生产context及root递归表指针找到L2；9663c在物理/虚拟f43c0写
**600000f0000445**（旧值0）。这是第一个32MiB L2 block，覆盖
VA[f0000000,f2000000)→PA[f0000000,f2000000)，完整请求为256MiB。
这个相同VA/PA关系来自caller及目标原字；没有输入identity-PAR结果或新增数据backing。
本段没有表页分配，也未进入heap/configuration。

当前严格 **96640，原字f68308d5 / D50883F6，error3**：
`TLBI VAALE1IS,X22`，X22=f0000，对应f0000000 VA编码。
需要EL1 stage1、all-ASID、last-level、Inner Shareable无效化语义。
50a548仍持锁1，DAIF2c0、SPSel0及父明确CurrentEL4全部保留；没有清锁或maintenance NOP。
先前两个code-gap Frame968a4/a5638及其完整target继续可恢复。

## 恢复接口及后续

```python
from mmu_runtime_map import restore_checkpoint
saved, bus, arch, frame, engine = restore_checkpoint(payload, artifact_root, directory)
# directory=Q/ane-mmu-runtime-map；frame.pc=96640，无guest重放。
# stage='actual-runtime-map'或'actual-runtime-map-code-*'使用source.mapping_stages内准确名称。
```

`source.json.mapping_stages` 给出精确stage名称；本轮为actual-runtime-map、
actual-runtime-map-code-968a4、actual-runtime-map-code-a5638。
扩code时同输出目录必须先build再restore，避免dlopen缓存旧map.so。
本模块的restore沿父接口恢复同一份RAM、bank、source及code map，不引入别的组件状态。

下一步先实现真实TLBI架构操作后恢复96640。后续实际访问新block时，还需要将当前
table-only `BootMemory.translate` 扩为L2 block语义：旧walker目前要求每级descriptor
低2位为3，新block低2位为1；不能把它报成目标无效PTE，也不能绕过翻译读取PA。
F0000000数据区的物理backing尚未由本段提供，之后真实heap读写若缺字节应继续strict。
AT adapter未安装，若后续实际遇AT，其显式profile及block支持仍需另行提供。

运行命令：

```text
python -B research/ane_ap_notify/mmu_runtime_map.py
python -B research/ane_ap_notify/mmu_runtime_map.py --resume
python -B research/ane_ap_notify/mmu_runtime_map_check.py
```

完整目标已存在时前两命令拒绝重放；checker消费缓存target和oracle结果。
