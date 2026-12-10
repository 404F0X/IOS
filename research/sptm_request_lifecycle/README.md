# SPTM 请求入口与返回

目标是 21G101 的 `sptm.t8132.release`。本实现连接完整的
`6088c → 8ee70 → event2 → 6021c → 8efc8 → 602cc → 76300`
和同一请求的 `caller → event5 → 60b64`。

`6088c` 真实保存 X0..X7、X19..X30、D8..D15 及三个体系寄存器字段，
把 CPU+440 的 nesting 从 0 增至 1。event2 按原始静态表选择 state2→3、
domain2 和 action6021c；flags1 路径实际检查运行时请求表的 domain mask，
取得 8efc8。6021c 切换 SP bank，再调用真实 decoder。

76300 完成已有 owner/PTE/TLBI 链并发布 bit14 后，602cc 保存结果，
caller 发起 event5。此次 CPU state 为 3，原表选择 state3→2/action60b64。
该动作恢复 X0..X7、X19..X30 与 D8..D15，nesting 回到 0。
下一边界是 **60be0 的 `MSR S3_6_C15_C10_3,X10`**，随后还有
SP_EL0/ELR_GL1 写入与 ERET，需要 GXF 返回架构模型。

旧 `research/sptm/dispatch_checks.py` 直接从 state2 进入 decoder，
其 event5 选择启动返回 action60eb4/75cc8。本次带 event2 的请求选择另一
返回动作。启动直调的上游和物理 first_avail 生产者仍待接；两条入口分开续跑。

## 执行与证据

```bash
python -m research.sptm_request_lifecycle.check --artifact-root "$APPLE_RESEARCH_ROOT"
```

`runs/sptm-request-lifecycle/20261210T084944.933335Z/checks.json` 为本轮
一例、两阶段结果。
420 个新增原字全部绑定目标固件。每阶段检查全部 GPR/SIMD/SP/PC/NZCV、
DAIF、全 RAM、顺序数据访问及 SP banks，与 Unicorn 原字运行一致。
独立 C 按实际 CPU 布局保存上下文、读取原始状态表、覆盖已破坏的寄存器
并恢复上下文；完整 CPU 数据及恢复结果一致。

明确输入是实验 guarded EL1 世界、有效实验 APIA/APIB keys、编译取指库存、
原有 region/PTE/TLB prestate、三个保存寄存器值，以及实验 loader 的签名发布。
运行时请求表 `59508=8efc8, mask4` 复用已有 fixture；其注册生产者待接。
本实现没有把上述快照当作设备采集值。
