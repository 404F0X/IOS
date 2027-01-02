# 同Bus AT S1E1R/PAR

执行前假设：只使用传入Bus的physical descriptor和该架构bank/显式输入，
可以为当前16KiB/T0SZ24低VA regime产生规范PAR。已知invalid descriptor
产生translation fault；缺物理字节、未知reg和未支持features保持strict。
假设已在 `Q/ane-mmu-at/experiment.json` 保存，完整软件输入先存
`input.json`，70次API/adapter完整target结果先存 `target.json`，之后运行C checker。

`checks.json` 为 **PASS_SAME_BUS_AT_PAR**：67个新软件AT输入及3个原指令
adapter调用与独立C通过；原guest指令执行/旧输入重放均为0。

## 接口

```python
from mmu_at import ClassicEL1NS, translate_s1e1r, install_s1e1r

# 这是调用方声明的有界软件CPU profile；source需写其实际来源。
arch.inputs['mmu_at_profile'] = ClassicEL1NS(
    source='caller-owned explicit software EL1 NS classic profile',
    ns_unknown_bit=0, success_impl_bit10=0, fault_impl_high16=0).input()
par = translate_s1e1r(bus, arch, va)
# 或接既有archop：实际967e8传入X8，967f0 MRS从arch.values读取PAR。
install_s1e1r(bus, arch)
```

纯函数读取 `arch.values`，其次读取 `arch.inputs` 的 `sctlr_el1/tcr_el1/
ttbr0_el1/mair_el1`；每项都必须已知。实际MSR产生的values优先。
物理描述符仅通过调用方自己的 `bus.physical(address, 8)` 读取，按小端解析。
纯函数不写RAM、架构bank或事件；adapter成功计算后才发布 `par_el1`，
缺输入时旧PAR和事件完整保留。输出PA不需要数据页已背书，AT仅访问描述符。

支持EL1&0、NS、stage1-only、64位classic descriptor、16KiB、T0SZ24、
IPS40、低40位VA、L1 table→L2 table→L3 page。首表只有16项，TTBR需128B
对齐；测试显式使用10080根表及非identity PA123400000，并覆盖最后根项、
TTBR上半ASID和非零页内offset。纯函数不要求旧configuration或其他Bus存在。

`install_s1e1r`只匹配已绑定PC967e8/原字D5087808；现有
`config_native_chain.build` 已将该字的真实X8传入 `arch.operation`。
MRS967f0原字D5387408沿原架构bank读取；该模块不修改既有emitter/父模块。
地址重定位的调用方可直接在自身archop路由调用纯函数，成功后写自己的PAR。

## 编码及实际验证

成功PAR：Attr[63:56]、OA[47:12]、RES1 bit11、显式实现选择bit10、
显式UNKNOWN选择NS bit9、SH[8:7]、F0。16KiB页的VA offset[13:12]
真实进入OA[47:12]。原967f4消费的是 **[49:12]** 掩码3fffffffff000；
967f8检查F，967fc失败返回-1。对应7条目标原字保存在input的source_binding。

已知invalid L1/L2/L3分别产生PAR **80b/80d/80f**，AF0且HA0产生817，
超40位根地址801、三级描述符OA分别803/805/807；这些示例的显式实现高位为0。
缺任一级的单个描述符字节抛 `MissingInput`，不会变成这些fault。

Device四种MAIR与Normal iNCoNC44强制SH10；Normal其他有效MAIR保留描述符SH。
Arm S1Translate规定SCTLR.C0时Normal变44/SH10，C1时使用有效属性；两个分支均通过C。
ATAccess_Read的 `pan=FALSE`，EL1读AP四种组合均通过，包含只读及EL0可访问叶项。
字段0..7的AttrIndex、只读、NS UNKNOWN选择、实现选择位、invalid高位忽略、
未知寄存器、缺profile、unsupported regime等都在67个保存输入中逐例列出。

## 权威来源与范围

Arm DDI0601原文寄存器参考版本2024-03-26，Lund University镜像保留Arm版权和
构建标记；完整原文、源码URL和receipt在 `Q/ane-mmu-at/sources/`。
developer.arm.com官方页面本环境返回403，web工具返回500；编码来自Arm原文。

- [Arm PAR_EL1原文镜像](https://df.lth.se/~getz/ARM/SysReg/AArch64-par_el1.html)：
  success/fault位、FST、SH、Attr及UNKNOWN/IMPLEMENTATION DEFINED规则。
- [Arm MAIR_EL1原文镜像](https://df.lth.se/~getz/ARM/SysReg/AArch64-mair_el1.html)：
  Device/Normal属性；XS/MTE专属编码保持拒绝。
- [Arm AT S1E1R原文镜像](https://df.lth.se/~getz/ARM/SysReg/AArch64-at-s1e1r.html)
  及 [Arm原始ASL镜像](https://df.lth.se/~getz/ARM/A64/shared_pseudocode.html)：
  CreateAccDescAT、S1Translate、EncodePAR、EffectiveShareability等准确原函数
  摘出为 `sources/used-pseudocode.txt`；核对了PAN、AF及SCTLR.C的处理。
- [Arm TF-A v2.11.0](https://github.com/ARM-software/arm-trusted-firmware/blob/v2.11.0/include/lib/xlat_tables/xlat_tables_defs.h)：
  descriptor类型、AP/SH属性位；原头文件已保存。
- 固定 [m1n1 sysreg.py](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/sysreg.py)
  的原DABORT_DFSC AST被真实执行，XLAT1/2/3=5/6/7、AF3=11、ASIZE0/3=0/3。

profile明确选择effective PAR属性报告，并要求调用方显式提供NS UNKNOWN、
成功bit10及fault高16位的有限实现选择，未将这些位称为设备值。
不支持EL2/stage2、安全世界、D128/LPA2/RME、AIE/PIE/POE/XS/MTE、
硬件AF更新、block映射、MMU关闭、big-endian表、TBI/EPD0/HPD0、CnP等，
遇此抛 `UnsupportedRegime`。未给这些分支猜返回值。

已有configuration在967e8的native严格Frame继续等待其自身MMU祖先；本目录
不恢复或修改它。后续reset/runtime主线在自己的MSR与页表producer完成后接此API。

新增检查命令（首次target已缓存；再次只消费缓存并运行checker）：

```text
python -B research/ane_ap_notify/mmu_at_check.py
```
