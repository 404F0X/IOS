# SPTM class3 / request9 ERROR 状态处理

`error_status.py` 恢复本轮 `dart-context-handoff/request9-error-register-frame.json` 的同一 Bus，实际执行目标 SPTM 指令。`error_status.c` 是独立的行为实现：处理 revision mask、单 bit 校验、secondary、两次 primary 清除、DSB / CPU feature 检查及 DIAG_LOCK 分支；通过服务参数提供寄存器行为。

新增 **17 项 PASS、975 次原字访问、5 条正常返回路径**，其中 4 条从完整函数 prologue 开始；旧 19/10/14 项执行数为 0。结果在 `Q/dart-error-status/checks.json`。

## 真实函数与参数

入口 `fffffff02707c190`；`7c4b8` 是下一个 `PACIBSP` 函数入口。绑定区间 `[7c190,7c4b8)` 共 202 个原字，包含内联错误诊断分支；外部 assert helper `94a44/94a64/94a84` 未纳入本体。正常返回 `7c2dc RETAB`；DIAG_LOCK 分支经 `7c2f4` 尾调用 `7aa9c`。

入口实际将 `W0` 作为 registry 的 handle/index 查询 `58cb8+W0*2`，再经 `8dd0c` 获取 record，`7c1d0` 读取 record+10 得到 IOMMU context。`W1` 是 DART instance index，`W2` 是待清除 ERROR mask。后续 MMIO 地址取自 `context + instance*70 + 8`。

这里的完整入口软件 ABI 明确提供 handle7 的 registry slot→index0，并把 `8dd0c` 作为有限解析服务，返回**同 Bus 已有 record `78003080`**。该 record+10 原已指向 context `78000000`。目标 `7c190` 的 prologue、查表、上下界/掩码校验、寄存器读写和 epilogue 均实际执行；registry helper 与 PAC 入口/返回采用既有方法 ABI，GENTER 未执行。

## 还原语义

1. 拒绝 registry sentinel `ffff`、instance≥count、revision≥`202`。
2. 读取 instance `ERROR(+100)`。ERROR bit19 为 secondary 标记；context+a58 不支持时进入错误分支，否则读 `ERR_SECONDARY(+1c0)`，将原值写回，再 DSB 并检查 CPU feature bit36。
3. `revision & fffe == 100` 时允许 mask=`7fd`；其他已接受 revision 的允许 mask=`7fff`。
4. **先把 W2 与允许 mask 相与，再要求 popcount=1**。例如 W2=`80000004` 的有效 mask 为 4，实际接受；W2=0 或两个有效 bit 时拒绝。
5. 写有效 mask 至 ERROR，DSB，检查 feature bit36；读回 ERROR 后再写一次相同 mask、DSB、检查 feature，再次读回 ERROR。读回的数值被丢弃，函数未轮询“错误已清除”。
6. revision family100 直接返回；其余读取 `DIAG_LOCK(+210)`，bit1 清零时返回，bit1 置位则尾调用真实恢复函数 `7aa9c`。

m1n1 的固定版本 `1c6e5d8914628250709350418546f6bdc426f8cd` 中 `proxyclient/m1n1/hw/dart8110.py:41` 定义 `R_ERROR`，`:139` 定义 ERROR 偏移，`:154` 定义 ERR_SECONDARY。软件 W1C 服务是明确的功能 ABI：写入使当前值 `&=~written_mask`；该硬件副作用在实机上仍缺观测输入。

## 原严格现场与功能分支

原 `request9-error-register-frame.json` 在 `7c20c` 缺 ERROR，继续保留。新增两条分支均直接从该 Frame 恢复：

| 分支 | 明确输入与结果 |
| --- | --- |
| `retained-strict-first-readback` | ERROR=`80000024`，有效 mask4。实际 `7c264` 写4，执行 DSB / feature 检查后，在 **`7c28c` 首次读回**严格停住，缺写入后的真实硬件状态 |
| `retained-W1C-complete-return` | 相同 ERROR，加显式软件 W1C 服务、DIAG_LOCK=0；实际两次写4并返回，软件 ERROR 最终=`80000020` |

原保留 Frame 来自上轮的 post-registry 方法 ABI，其栈为已有软件调用栈；本分支沿用该 Frame。另 15 项是新的完整函数 ABI 输入，实际执行 `7c190` prologue 写入调用者保存寄存器，并由真实 epilogue 恢复。

全部输入在对应 `*-input.json`，均标为非设备观测。测试包含 family100/101 的排除位、201 的 bit11、过滤额外位、零/多 bit、instance=count、revision=202、invalid handle、secondary 支持/不支持、两处 feature bit36 和 DIAG_LOCK 恢复边界。

## 对照与恢复

每个 `*-target.json` **先保存目标执行**，包括全部已有 RAM 来源、GPR/SP/NZCV Frame、暂停调用栈、原字访问、MMIO 服务状态和调用次序，再运行独立 C。C 对照完整 MMIO read/write、DSB、CPU feature 序列、语义状态和软件 W1C 最终值。软件方法 ABI 固定本次调用的 context metadata / CPU feature；不模拟并发修改。

恢复接口 `ErrorMethods.restore(kernel, saved_target['state'])`；严格读回可通过 `provide_readback(address,value,origin=...)` 显式提供新观测，再 `resume()`。每次新的写入都会重新使严格读回状态失效，不沿用旧 ERROR 当硬件完成值。已通过项以同名 `.json` 缓存，不重跑目标。

尚缺原生 instance registry / 保护世界进入、实际 MMIO ERROR 与写后状态。DIAG_LOCK=2 的分支实际停在 `fffffff02707aa9c`，保留恢复函数及其锁/硬件输入依赖。

运行：

```bash
/home/researcher/apple-research/.venv/bin/python -B research/dart/error_status.py \
  --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" \
  --sptm "$P/firmware/sptm.t8132.release.im4p.payload" \
  --parent "$Q/dart-context-handoff/request9-error-register-frame.json" \
  --output "$Q/dart-error-status"
```

`Q=C:/Users/Color_Fox/apple-research-generated/20261210`；`P=Q/source-recovery/recovered-artifacts`。命令在现成 WSL 环境执行，路径使用 `/mnt/c/...`。
