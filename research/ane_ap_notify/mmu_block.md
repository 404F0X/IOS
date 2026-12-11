# 同Bus 16KiB block/page 与实际访问权限

`mmu_block.walk_s1e1(bus, arch, address, kind)` 完成一次不缓存的 EL1
stage-1 普通访存翻译。输出 `pa/va_base/pa_base/size/level/descriptor_address/
descriptor` 全是整数。调用方继续负责 TLB 库存、屏障、跨页访问拆分和输出物理
backing；本模块不替换既有 `BootMemory.translate`。

```python
from mmu_at import ClassicEL1NS
from mmu_block import walk_s1e1, TranslationFault

# 明确的软件 CPU 执行域契约；source 写调用方实际声明的来源。
arch.inputs['mmu_at_profile'] = ClassicEL1NS(
    source='explicit closed EL1 NS stage1 software execution profile',
    ns_unknown_bit=0, success_impl_bit10=0, fault_impl_high16=0).input()
mapping = walk_s1e1(bus, arch, address, 'w')
# 仅在调用方真正需要该次物理访问时，由原Bus提供相应backing：
data = bus.physical(mapping['pa'], width)
```

复用 `ClassicEL1NS` 的 regime/feature 验证；PAR 的 UNKNOWN/实现位字段只用于
既有 profile 格式验证，walker 不报告 PAR，也不以这些位替代硬件观测。
`arch.values` 优先 `arch.inputs`，消费 `sctlr_el1/tcr_el1/ttbr0_el1/mair_el1`；
EL0 可访问的数据映射额外消费已知 `pan`。所有 descriptor 均由传入对象的
`bus.physical(address, 8)` 读取。没有 identity fallback、额外页表或默认寄存器。

## 支持和故障

范围是明确 EL1&0 Non-secure、stage1-only、classic 64位描述符，MMU开启、
小端表、低40位VA、T0SZ24、TG0=16KiB、IPS40；L1 table→L2 block(32MiB)
或 L1 table→L2 table→L3 page(16KiB)。根表16项、128B对齐，TTBR上半
ASID不作为PA。描述符输出地址超过40位产生 address-size fault。

真实权限包括 AF、AP、各层 APTable、PXN/PXNTable、SCTLR.WXN 和数据访问
PSTATE.PAN。按 Arm S1DirectBasePermissions，EL0 可写映射拒绝 EL1 执行；
APTable 移除用户访问或写访问后，再求有效权限。UXN/UXNTable限制EL0，
不会单独拒绝此接口的EL1执行。NS执行域中的NSTable不切换物理安全域。

`TranslationFault` 携带 `status/level/reason/address/descriptor_address/
descriptor`，FSC 为 address-size=level、translation=4+level、
access-flag=8+level、permission=12+level。它与 `MissingInput(KeyError)`
及 `UnsupportedRegime(ValueError)` 分开：缺任一描述符字节保持缺输入，
不会被转为 translation fault。该纯函数不发布异常寄存器或投递异常。

不支持 MMU关闭、EL2/stage2、安全世界、L1 block、TBI/EPD0、HA/HD、HPD0、
CnP、EPAN、D128/LPA2、AIE/PIE/POE/XS/MTE及扩展描述符；保留字段编码保持
strict。若 Device 映射已被PXN等确定拒绝，报告权限fault；否则 Device取指
需要调用方的 INSTRDEVICE 实现选择，本模块保持 unsupported。

## 新结果

`Q/ane-mmu-block/checks.json`：**PASS_SAME_BUS_BLOCK_PAGE_WALK**，30个
新增软件权限/缺项输入、4个同reset检查点访问，独立 `mmu_block.c` 全部通过。
原guest前缀、既有67个AT输入重放均为0，同Bus RAM改动为0。

- 原 `9663c` 写出的 `0x600000f0000445 @ PA0xf43c0` 由同检查点实际描述符
  walk取得：VA `f0012345` → PA `f0012345`，范围32MiB，L2，读写允许。
- 同一block执行访问产生L2 permission FSC14，PXN来源保留在真实descriptor。
- 请求该block输出PA的4B数据时，原Bus保持 `missing physical backing`；未给
  MMIO加入数据或硬件完成。翻译成功与设备输入可用是分别保存的结果。
- 同检查点的代码VA `9663c` 通过L3 page执行权限检查，真实物理读取得到
  `a87a3af8`，与现有绑定原字相同。

新增软件输入覆盖 block 非identity/末尾offset、AF、AP/两层APTable、
PXN/PXNTable、WXN、PAN、UXN区别、NS表属性、输出地址大小、缺字节和
不支持regime。完整输入先存 `input.json`，完整Python结果先存 `target.json`，
随后编译和消费独立C。已保存target再次调用只运行C比较，不重新读取父现场。

```text
python -B research/ane_ap_notify/mmu_block_check.py
```

## 原始定义

沿用 `Q/ane-mmu-at/sources/` 已保存的 Arm DDI0601(2024-03-26) 原文：
`shared_pseudocode.txt:23347` S1CheckPermissions，`:23482` 起
S1DirectBasePermissions（AP/APTable、PXN/UXN、PAN、WXN）；
`arm-tfa-xlat_tables_defs.h` 提供 classic descriptor 类型及属性定义。
原文入口：[Arm 原始 ASL 镜像](https://df.lth.se/~getz/ARM/A64/shared_pseudocode.html)。
固定 m1n1 TCR/PTE 源码位域接口见已有 `mmu_community_registers.md`，
UAT 专用权限语义未套用到此EL1 walker。
