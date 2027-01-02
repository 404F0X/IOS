# TXM SVC 异常入口 ABI

新增组件从调用者传入的同一 Frame/Bus 消费 `TXM+5805c` 的实际 `SVC #0`
（`d4000001`），生产异常寄存器及活动 SP，再执行真实 SPTM 向量。
缺少架构绑定时，`deliver_svc` 在原 SVC PC 抛出 `EntryStop`，现场保持原值。

目标 UUID 复用 `txm_sptm_panic.panic_target.images` 的两份严格绑定。
目标中找到的 VBAR_GL1 写者为：

| PC，SPTM 相对地址 | 实际操作 |
| --- | --- |
| 6b8bc | ADRP X2, SPTM+64000 |
| 6b8c0 | ADD X2,X2,#0 |
| 6b8c4 | MSR S3_6_C15_C10_2,X2 |

新增 map 包含上述三词、`64400 B 61904` 和 `61904..6194c`，共22词。
VBAR 来自这段目标生产者的实际执行及寄存器写入事件，入口据此计算 `VBAR+400`；
没有目标写者绑定时停在 `NEED_TARGET_VBAR_WRITER_BINDING`。

`LabContext` 显式绑定 SPTM 世界中的 AArch64 EL0 用户态、完整源 PSTATE、
SCTLR、PAN/SSBS 开启且 MTE/NMI 关闭的功能组合、SP bank、同 Bus 的有限取指视图，
以及原有 MMU/key bank 的身份。检查使用独立声明的 LAB Frame，X16=FE00000000；
它没有替换已保存的真实 fatal 现场。实际 M4 的这些上下文仍需由运行来源绑定。

该有限架构组合下，异常服务生产：

- SPSR_GL1 = 源完整 PSTATE；ELR_GL1 = 实际 SVC PC+4，即 TXM+58060。
- ESR_GL1 = EC15、IL1、实际 immediate0，即56000000；ASPSR_GL1 保留原位并置 guarded。
- 进入 EL1h，DAIF 全屏蔽；PAN 和 SSBS 按显式 SCTLR 计算。
- 保存工作 SP 到 SP_EL0，选择显式 SP_EL1；GPR/SIMD/RAM 保留至真实向量执行。

PSTATE 入口采用 [QEMU v9.2 AArch64 exception 实现](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/helper.c#L11554)
的确定性投影，入口 NZCV 为0。后续真实比较指令生成的 NZCV 由
`resume_receiver` 写回完整 PSTATE。guarded 异常 bank、用户态向量槽和保持 SPTM
世界的路由依据 [固定 m1n1 vector_enter](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1919)，
编码依据同提交 [cpu_regs.h](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/cpu_regs.h#L723)。
有限 LAB 取指视图由调用者提供，真实 SPRR shadow 重建、PAC 控制及 M4 硬件投递仍待接。
本段目标在 PAN 清除、scratch X8/X9 保存及真实 ESR 分派后停619a4，尚未重跑旧 FE body。

一次新增检查覆盖显式绑定入口及缺上下文、缺 VBAR 写者两项保持现场的停点。
原始机器码对照由 Unicorn 实际执行 SVC 触发 interrupt2，独立 `reference.c`
从该 trap 的 next-PC 计算异常寄存器，然后执行原始 SPTM 向量；
完整 GPR/SIMD/PC/SP/NZCV、寄存器 bank、RAM 和访存顺序与新组件一致。
Unicorn 的 GXF 部分由上述显式架构 hook 提供。

产物：`P/runs/txm-exception-entry-lab/{map,checks.json,experiment.json}`；
固定参考源保存在 `P/runs/txm-exception-entry-source/`。

```sh
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/txm_exception_entry/build.py --artifact-root "$P" --output "$P/runs/txm-exception-entry-lab/map"
$PY -B research/txm_exception_entry/check.py --artifact-root "$P" --output "$P/runs/txm-exception-entry-lab"
```

随后直接恢复上述 Frame/RAM/异常寄存器，新增执行11词 FE selector 到619d0，
原字对照通过；可恢复现场在 `P/runs/txm-exception-entry-dispatch/checkpoint.json`。
CPU+960..987 仍是原 LAB CPU 的 A5 初始填充，缺进入 TXM 前60ab8实际保存环境的
历史，因此在首次读取前保留 `NEED_ACTUAL_PRE_TXM_ENVIRONMENT_SAVE`。
FE 的实际后继是60fa4；60ab8是进入 TXM 前的环境生产者，FE 分派不会回到该处。

用当前可用寄存器 bank 开始一次明确的新 pre-TXM LAB 函数调用，复用实际
60ab8..60b60保存段；原字对照在60af8的 `MRS SPRR_PERM_EL0` 一致停止。
该 bank 尚缺五个源寄存器，首次保存60afc尚未执行，CPU+960..987保持原值。
`P/runs/txm-exception-entry-pre-txm/checkpoint.json` 保存这次新调用的完整停点及
每项所需源寄存器、MRS/store PC；早先异常现场单独保留。
实际读取的文件全局586e8为0，目标已将其写入ELR_GL1，并实际写SPSR_GL1=13c0；
后续还需要该全局的运行时TXM入口发布来源，不能把旧SVC地址填作入口。

新同启动Bus调用见 `startup_pre_txm.py`：复用同CPU及真实启动writer生产的
SPRR值，23条新原字对照通过，60afc已实际保存CPU+960；当前停60b14读取
MDSCR。APCTL/SCTLR的早期来源约束保存在该模块，未知入口位仍保留。
输出为 `P/runs/txm-exception-entry-startup-pre-txm-20261210/continued.json`。

`txm_entry_publisher.py`绑定实际75084写者，计算
`phys_to_va(TXM-ro) + TXM-entry - TXM-virt`，而非直接安装入口常量。
目标Mach-O入口为fffffff017058000，入口偏移54000。2045条新指令定位到
loader属性命名缺陷：下划线应按固定m1n1 ADT规则序列化为连字符。
旧DT和全局0的现场保留于 `P/runs/txm-exception-entry-publisher-20261210/`；
修正的新DT需由真实72924生产，再继续物理区域查询。

命名修复现已执行通过：`fresh_loader_publisher.py`从首次DT发布前的同Bus
生产新300012B DT，BootArgs复制/发布11019条、publisher后继1996条原字
全Frame/backing/栈一致。实际查询已找到`TXM-entry/TXM-ro`，停87314：
现有两条区域不覆盖LAB布局的810000000，586e8仍0。该地址保留LAB来源，
原生物理布局需要宿主BootArgs等输入。新现场位于
`P/runs/txm-exception-entry-fresh-loader-20261210/continued.json`。
