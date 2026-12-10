# Event 5：8e918 → 60eb4 → 75cc8

`event5.py` 接在 `caller_after_owner.resume_60324` 的真实 `8e918 PACIBSP` 边界。
使用原 Route/Frame、CompletionMemory backing、串行 domain 和已建立的 ISB fetch epoch，
每条新增指令先消费当前 fetch token，再核对同 backing 中的目标字。

## 目标证据和范围

原始目标是 `P/firmware/sptm.t8132.release.im4p.payload`；
`P/reconstruction/monitors/sptm-complete.asm` 的对应位置为：

- `47687–47719`：8e918 的 PACIBSP、四组真实 STP、CPU 选择及表索引。
  表基址 `fffffff027059af8`，每状态 `0x180`、每事件 `0x20`。
- `47896`：`8ec5c d71f0ae8 BRAA X23,X8`；前一条 MOV W8 给出 modifier `0xd7e1`。
  既有实验 checkpoint 的 current_state=2、event=5，得到行 `59e98`、action slot `59ea0`。
  该行 next_state=0、domain=0、flags=0，实际 action 是 **60eb4**。
  `event5_checks.source_binding` 直接读选中的 Mach-O 表项和新增代码字；17 个 event5 静态行的 flags 都是0。
  dispatcher 实现 flags[1:0]=0 路径及越界/空 action 诊断；运行时非零相关 flags 在真实分支目标停止。
- `942–957`：60eb4 的16条可达指令全部执行。读取 CPU+428 的 SP，恢复 CPU+448..480
  中的 X0..X7；读取 CPU+420，实际 SPSel#0 保存/切换显式 SP banks，再 MOV SP；
  X29=0、X30=61ec4，真实 B 到75cc8。调度器栈由此被目标代码主动切走。
- `22323–22331,22368–22370`：75cc8 完成 PACIBSP/保存现场后，75ce4 用真实 LDAPR
  读取同 backing 的 a53f8；bit14 清零时实际进入75d7c，X0 指向6ab4的
  `TXM not yet fixed up`，BL94a44。
- `53906–53913`：94a44 完整 varargs wrapper，包含真实 PACIBSP、栈保存和 va_list 建立；
  94a60 BL947d4，X30=94a64，PC 保留在947d4，停止为 `NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4`。
  75cc8 的 bit14-set 初始化体在75cec处保留明确本地代码边界。

bit14 的最近直接发布者是目标函数76300：同文件 `22723–22741`，
76314 ADR X19,a53f8；7631c LDAPR 检查旧值；76334 BL884c8；
76338 MOV W8,#0x4000；7633c LDSETL X8,X8,[X19]，随后检查旧 bit14 并正常恢复/RETAB。
本次沿既有 checkpoint 的当前值0x100执行诊断分支，76300发布者是后续可定位的独立调用边界。

## PAC 与发布输入

slot59ea0 原始 arm64e authenticated fixup 为 `0x8100d7e10005ceb4`：
image base=`fffffff027004000`，target=`image_base+0x5ceb4=fffffff027060eb4`，
key selector=0（APIA）、addrDiv=0、diversity=`0xd7e1`。
这是文件 fixup 描述。既有 normal-before.bin 在该位置保存解析后的 canonical 指针；
新增检查以单独标记的 **实验 loader 输入**，使用显式实验 APIA key 计算签名并经同一
CompletionMemory 写入该 slot。发布事件 `target_loader_executed=False`，写入 provenance PC=0。
dispatcher 随后真实 LDR 到 X23，BRAA 重新计算认证，直接消费目标指令产生的 X8。

APIA 认证沿用 [QEMU v9.2.0 pauth_helper.c:388–448](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/pauth_helper.c#L388)
的 original_ptr/compare/XOR；同文件
[:464–485](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/pauth_helper.c#L464)
给出当前 EL 的 HCR.API/SCR.API trap，
[:535–547](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/pauth_helper.c#L535)
给出 APIA enable、keynumber=0 和 combined 认证。
这些源段已从既有缓存
`P/reconstruction/firmware-runtime/apfs-vnode-pagein-r77/qemu-v9.2.0-pauth_helper.c` 读取。
base 失败候选的 bits62:61 使用 APIA error_code=1；失败分支/异常投递在原 BRAA PC 明确停止。
LGPL-2.1-or-later，许可见 [COPYING.LESSER](../txm_pacia/COPYING.LESSER)。

新函数帧8e918、75cc8、94a44/94a84的 PACIBSP 使用与已有 caller 完全相同的显式有效 APIB 配置，
在入口 SP 上真实计算 QARMA；其签名 LR 被对应 STP 保存。这些非返回函数没有伪造 RETAB。
APIA 是独立有效 key 输入，共享 algorithm/version/VA/EL/trap/feature 上下文；
支持范围沿用 VA48/TBIoff、QARMA3/5、base/v2、明确关闭 FPAC/BTI/GCS 等的有限后端。
缺失 APIA 在8ec5c停止，之前的寄存器保存、domain/state STRB 和已签名 LR 全部保留。

## 新增结果与运行

[3 PASS，researcher uid1001](../../runs/sptm-event5/20261209T221412.720172Z/checks.json)：

1. 缺 APIA 在8ec5c停止，重复恢复保留同一 Frame 和先前写入。
2. 错误有效 APIA key 拒绝真实加载的签名，保留原 PC/Frame，QEMU APIA 错误码1。
3. 为同一 state 补足 APIA 后，认证实际60eb4、恢复8个返回寄存器、执行 SPSel#0和SP bank更新，
   75ce4读取当前0x100，经过真实诊断 wrapper 到947d4；fetch epoch、backing/domain连续。

输入是明确 EL1 guarded 实验、现有 checkpoint 的状态2、PSTATE/SP完整双bank、CPU pointer和mode=1，
以及公开 QARMA5/base 实验有效 APIA/APIB key。真实 M4 世界/寄存器/key 与 loader 发布绑定仍未知。
原有 owner/caller/TLBI/PAC 案例结果直接复用；检查只调用已有 checkpoint 构造函数作为新路径前缀。

```sh
python3 -S -B research/sptm/event5_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

外部依赖为参数指定的 P 中冻结 monitor 模块、normal-before.bin 与原始 payload；
QARMA primitive 从同仓库 `research/txm_pacia/qarma.py` 只读导入。
