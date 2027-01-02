# AT S1E1R 的同Bus L2 block 后继

`mmu_at.translate_s1e1r/install_s1e1r` 接口保持原样。新增路径接受
L1 table → L2 32MiB block（16KiB granule、T0SZ24、IPS40），以同Bus实际
描述符产生PAR。L1 block仍保持 unsupported；缺描述符字节保持 MissingInput。

`mmu_at.py` 的改动仅为识别L2 `01` leaf、验证block输出地址低25位对齐、
AF fault按leaf level编码，以及将VA block内offset带入输出PA。
原 L1 table→L2 table→L3 page 的分支条件、属性和PAR实现选择保持原逻辑；
现有 `mmu_at.md` 中“不支持block”的历史范围由本文更新为“支持L2 block”。

共享既有ClassicEL1NS输入验证、MAIR/SH及SCTLR.C处理：Device与Normal NC
强制SH10；C0将Normal属性报告为44；其他合法Normal属性使用实际SH。
PAR输出保留block内VA offset[24:12]，bit11=1；显式NS/实现选择沿用既有profile。
AF0产生level2 FSC10，即实现高位为0时PAR=815；OA超过IPS40产生FSC2/PAR805。
block RES0/对齐、扩展descriptor/不支持regime保持strict。

ATAccess_Read的pan=FALSE。该路径没有调用普通访存walker，也不读取PAN；
AP只读、PXN以及表层级属性不阻止这项EL1读查询。它不会对输出PA进行数据读取。

## 已保存结果

`Q/ane-mmu-at-block/checks.json` 为 **PASS_AT_S1E1R_L2_BLOCK**：24个新增
软件block输入、4个同reset检查点调用，全部与独立 `mmu_at_block.c` 一致。
guest执行、原67项重放、同Bus RAM修改均为0。

来自 `Q/ane-mmu-runtime-map/checkpoint.json.gz` 的真实
`600000f0000445 @ PAf43c0` 被原Bus物理读取：

| 输入VA | PAR（本次显式软件profile实现位为0） |
|---|---|
| f0000000 | f0000900 |
| f0012345 | f0012900 |
| f1ffffff | f1fff900 |

第四项通过原 `install_s1e1r` handler调用 `967e8/D5087808`，发布同样的
PAR=f0000900并保存一条AT事件。父Frame仍为96640严格TLBI边界。
本次没有执行该Frame；TLBI可见性由主线的架构库存管理。

软件输入覆盖非identity/末尾offset、AF0、OA40越界、RES0、扩展编码、
缺字节、invalid descriptor、C0、Normal NC、Device、SH、非法MAIR、
PAN1用户映射、AP只读/PXN、层级属性、缺寄存器/profile及显式PAR实现位。
实验假设先存 `experiment.json`，输入存 `input.json`，完整Python结果先存
`target.json`，然后编译C比较。再次运行只消费保存target并运行C比较。

```text
python -B research/ane_ap_notify/mmu_at_block_check.py
```

依据沿用 `Q/ane-mmu-at/sources/` 的 Arm DDI0601(2024-03-26) 原始
S1Translate、CreateAccDescAT、EncodePAR、EffectiveShareability 与PAR_EL1
定义；原始来源索引见 `mmu_at.md`。新增C独立完成两级table/block查找、
fault和PAR计算，不调用Python walker或旧C实现。
