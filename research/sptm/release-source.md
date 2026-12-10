# 8fbd0 STLRH：同域锁释放与 owner 尾声

目标原文为外部 `P/reconstruction/monitors/sptm-complete.asm:48885–48892`：
`8fbd0 7ffe9f48 stlrh wzr,[x19]`，即指令字 `0x489ffe7f`；
随后五组 LDP 恢复 X19–X26、FP/LR，8fbe8 恢复 SP，8fbec RETAB。
冻结 `sptm-svc-route-r175/owner.py` 对应尾声已有相同地址、操作数和恢复顺序。

`CompletionMemory.release_store(pc,address,2,0)` 接受这个明确操作，通过原有
`_call('write',...)` 将两个零字节写入同一个 backing；调用者传入当前 Frame 的 X19。
接口要求显式同一 serial domain、自然对齐地址、`synchronous-return` backing，
以及该代理没有 pending/unresolved 调用。成功写入后发布 `completed-release-store`，
保留先前同域顺序位置及实际普通 write 事件，且计入已有 completed_stores。
这是有限串行子集的 release 发布，DSB 完成状态仍由独立屏障操作处理；
此事件不生成 reads-from 或跨域传播关系。

失败写入沿用 `_call` 的 `unresolved-partial-write`，发布 fault 并停在 8fbd0，
不发布 completed-release-store、不推进寄存器恢复。底层故障是否已经改动内存保持实值，
不根据读到零值裁定 release 已成功。

`owner_after_metadata.release_and_return` 消费现有 ISB fetch token，执行真实 STLRH、
每组恢复、SP 调整及 RETAB 架构接口。缺 owner RETAB/PAC 权威时停在 8fbec；
保存的实际 LR 在本次显式实验 Frame 中为 `fffffff027060324`。

## 新增直接案例

```sh
python3 -S -B research/sptm/release_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[20261209T211152.940962Z，2 PASS](../../runs/sptm-release/20261209T211152.940962Z/checks.json)：

- 同 backing/domain 的 owner→callback→metadata→TLBI/DSB→ISB→STLRH 路径，实际 X19
  为 `fffffff0270b0000`，锁值从 1 写为 0，kind 字节为 19；依次执行完整寄存器/SP 恢复，
  最终停 `8fbec NEED_OWNER_RETAB_PAC_AUTHORITY`。ISB epoch 1 被每个后继块/依赖准入消费。
- 明确注入底层首字节写后 OSError：锁内存已经变零，但 release 未完成；保留一项
  unresolved-partial-write、原 Frame/栈和停止 PC，不执行后继恢复。

这些是有限软件状态的新增案例，沿用显式实验 TLB/控制上下文及先前非 owner PAC fixture；
owner RETAB 权威在本次案例中明确缺失。真实目标的运行时 CPU/PAC 状态仍未知。
既有检查结果直接复用。
