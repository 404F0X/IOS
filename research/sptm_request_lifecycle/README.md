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
该请求检查的运行时表 `59508=8efc8, mask4` 复用已有 fixture。
新增[实际注册实现](REGISTRATION.md)已在保存的 boot RAM 上由750dc/8ed24
生产三个 handler/mask；完整启动至请求入口的连续交接继续接入。
本实现没有把上述快照当作设备采集值。

## 返回寄存器尾段

`ReturnRegisterArch` 在明确的guarded寄存器存储bank上执行实际60be0..60bec：
恢复SPSR_GL1、SP_EL0、ELR_GL1，随后停在60bf0 ERET。
寄存器存储的参考为固定[m1n1 VREG_STORED实现](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1645)。
该尾段的世界/MMU/PAC切换继续由显式GXF ERET架构接口接入。

`runs/sptm-return-registers/20261210T091511.040393Z/checks.json`：3个新例，
保存的60be0数据Frame/RAM实际恢复SPSR=13c5、SP_EL0=B+c6000、ELR=B+6093c；
原字、全部Frame/RAM、两次数据读、三次寄存器写和独立C一致。
缺guarded bank在第一条MSR停止且Frame不变。已完成的请求check直接复用。

此尾段采用新的有限取指/架构库存，SP bank由前一检查保存的两阶段结果重建，
不是旧请求架构环境的完整捕获。continued.json保留本次实际Frame、寄存器bank、
SP banks、有限TLB/取指库存及RAM，供后继架构实现继续使用。

原始60be4 LDP第二拍未映射时，Unicorn保留X10/X11。共享startup执行器和可读C均改为两次读取完成后提交目的寄存器；新故障例对齐全Frame/RAM并确认后续SP0/ELR不发布。


[ERET模式分派](ERET.md)已接上原始ERET字。保留的LAB输入13c5选择CL4并严格要求其上下文；独立虚拟EL2t/h样例支持同SPTM返回。实际异常来源和跨世界MMU/key/SP仍待接。
