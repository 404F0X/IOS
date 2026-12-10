# 86eb0 / d50893a9 来源核实（2026-12-09）

**结论：该编码有公开的 Arm 架构名称 `TLBI VALE1ISNXS, X9`，属于
FEAT_XS；“Apple 私有 SYS”的前提应修正。** 判定依据是字段编码逐项匹配，
与操作数是否像虚拟地址无关。来源核对与下述有限模型分列，真实目标的 TLB 运行状态仍需提供。

## 名称与确切来源

1. 既有社区笔记固定的 m1n1 提交
   `1c6e5d8914628250709350418546f6bdc426f8cd`：
   [`src/hv/hv_sprr.c:1171–1177`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1171)
   将同一个 TLBI 宏同时展开为 CRn=8 和 CRn=9，明确标注后者为 FEAT_XS 的 nXS 变体；
   [`:1205`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1205)
   的 `(CRm=3, op2=5)` 对应 VALE1IS。因此 CRn=9 对应其 NXS 变体。
2. [Arm DDI0601，2025-12，TLBI VALE1IS / VALE1ISNXS](https://developer.arm.com/documentation/ddi0601/2025-12/AArch64-Instructions/TLBI-VALE1IS--TLBI-VALE1ISNXS--TLB-Invalidate-by-VA--Last-level--EL1--Inner-Shareable)
   的 **Executing / When FEAT_XS is implemented** 编码表为
   `op0=01, op1=000, CRn=1001, CRm=0011, op2=101`，逐项匹配本目标。
   正文通过 [Arm 官方内容 API](https://documentation-service.arm.com/documentation/ddi0601/2025-12/AArch64-Instructions/TLBI-VALE1IS--TLBI-VALE1ISNXS--TLB-Invalidate-by-VA--Last-level--EL1--Inner-Shareable?lang=en&rev=1)
   成功读取；浏览器入口本身是 JavaScript 壳。定位段为 Purpose、Field descriptions、Executing。

## 当前操作数的地址编码

Arm 同页 Field descriptions 定义以下字段；当前 X9=`0x00000fffff0270a8`：

| 字段 | 位范围 | 当前值 / 含义 |
|---|---|---|
| ASID | 63:48 | `0`；非 global 项按此 ASID 匹配，global 项不受 ASID 字段限制。 |
| TTL | 47:44 | `0`；未给出翻译粒度/叶级提示，不表示“level 0”。 |
| VA[55:12] | 43:0 | `0xfffff0270a8`；它携带地址字段，不是完整64位 VA。 |

已有软件运行的 `86b54→86c4c` 调用明确传入 x1=`0xfffffff0270a8000`；
外部 `P/reconstruction/monitors/sptm-tlbi-cache-r180/tlbi.py:51` 按
`(x20 >> 12) & ((1 << 44) - 1)` 构造该字段，与 X9 相符。
调用证据沿用 [既有 checks.json](../../runs/sptm-barrier/20261209T201908.990567Z/checks.json)，
未重跑。VA 高位、有效地址宽度与翻译粒度仍由相应翻译上下文决定；
Arm 同页说明16KB粒度忽略地址字段低2位、64KB粒度忽略低4位。

## 公开副作用与可建模范围

- Arm Purpose：针对指定 VA 的 stage-1 **叶翻译缓存项**失效；non-global 项还须匹配
  ASID，global 项按 VA 匹配；广播范围是同一 inner-shareable domain。
  适用 regime、VMID、安全状态由当前执行上下文决定，不能从 X9 补造。
- nXS 的完成条件等待使用旧翻译且 XS=0 的相关访问完成；XS=1 项是否也被失效是
  implementation-specific。模型需要显式给定 XS、翻译缓存与在途访问的状态/策略，
  才能计算失效集合及完成条件。可实现为相应缓存项失效和完成性门限，不能用普通写屏障代替。
- m1n1 [`hv_sprr_handle_tlbi:1189`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1189)
  实际在宿主 CPU 重放原 SYS 和原操作数，未提供这个地址操作的软件 TLB 模型。
  本操作也不命中其 VMALL 表回收分支或 ASIDE 的 shadow-ASID 删除分支
  （同文件1181–1183、1229–1247）。
- [`hv_sprr_handle_msr:1263–1271`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1263)
  还要求 m1n1 的 SPTM_EMULATION/SPRR 模式；这段 Mac 实现没有提供目标 iPad 的
  当前 FEAT_XS 配置、regime/VMID、安全状态、TLB 内容和 XS 在途访问。

## 阅读范围

读取既有社区 README 中固定的 m1n1 引用，以及该提交的 `hv_sprr.c` 相关函数、
`hv_sprr.h`、`proxyclient/m1n1/hv/__init__.py` 的相关名称检索；随后按编码核对
上述 Arm 官方单条指令说明。该来源核对阶段没有扩大到全网搜索或修改模型。

## 有限模型增量

[`tlbi_va.py`](tlbi_va.py) 的 `FiniteTLBIArch` 接入现有 `system_instruction`
接口；其他架构操作仍由显式原 provider 提供。`adapter.py` 暴露模块并将其输入拒绝转为
原 Route stop。输入及限制如下：

- 明确 EL1、EL2启用、非secure EL1&0、8位VMID、8/16位ASID、48位canonical IA、
  无TBI、16KB granule/页条目，以及 issuer PE→inner-shareable domain 成员表。
- 明确 AA64/XS/TTL 特性、关闭 RME/FGT/NV3/D128、SCR.NS、HCR.E2H/TGE、
  HCR.TTLB/TTLBIS。只支持所列上下文；已置位 TTLB/TTLBIS 时报告 EL2 trap 边界。
- 调用者明确声明有限 TLB inventory 完整，提供非空条目及旧翻译访问列表。
  条目含 regime/VMID/security/PE、stage/leaf、16K页基址、ASID/global、XS/valid；
  访问含原条目绑定、XS及完成位。未知输入先拒绝，随后才修改任何 valid 位或 request。
- TTL只支持0；16K地址字段低2位忽略。匹配时包含同域其他PE，global项忽略ASID；
  不同VA/VMID/security/regime/domain、非叶和stage2兄弟保持原值。
  该最小边界要求实际选中非空失效集合；不以空TLB/零效果进入成功路径。
- XS1必须选择 `retain` 或 `invalidate` 策略。两者都不等待XS1访问完成；范围外XS0访问
  也不阻塞本请求。发行时记录失效集合及匹配旧XS0访问，二者均来自输入状态。

**发行、旧访问完成、DSB等待分开：** SYS发行修改选中条目并保留 request。
尚有旧XS0访问时 request 为 `issued-pending-old-accesses`；provider返回表示发行，
并不报告维护完成。调用者显式更新旧访问的完成位后，`observe_completions()` 可独立观察
完成，保留原访问绑定且不修改CPU Frame。前置 `86b38 DSB ISHST` 继续只处理其同步
backing store/RMW完成契约。该TLBI增量当时在后继 `86b5c DSB ISHNXS` 停止；
后续屏障的有限等待/恢复实现见 [dsb-nxs-source.md](dsb-nxs-source.md)。

新增检查由普通WSL用户执行：

```sh
python3 -S -B research/sptm/tlbi_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[5例PASS，uid1001/gid1002](../../runs/sptm-tlbi/20261209T204001.968177Z/checks.json)：
真实owner→callback→acquire→PTE→DSB→86eb0传递原始operand=`00000fffff0270a8`，
修改匹配的本PE及广播global叶项，保留XS0 pending，随后停在 `86b5c`。
另验证XS1另一策略、16K低2位忽略、范围外条目/访问，以及缺策略、EL2 trap、最后一个
条目未知时的整次拒绝。模型另行观察显式旧XS0完成，不消费后继DSB停止条件。

这些 EL/EL2、控制寄存器、TLB/XS条目均为实验输入；目标实机绑定继续未知。
本增量沿用缓存的 Arm JSON/HTML 和此前通过证据，旧检查直接复用。
