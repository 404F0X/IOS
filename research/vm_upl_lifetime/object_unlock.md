# UPL abort 的真实 VM object rwlock 解锁

`object_unlock.c` 恢复 **21G93 `fffffe000802E72C..802E8AC` 的
`lck_rw_done`**。公开实现对应
`P/sources/xnu-xnu-10063.141.1/osfmk/kern/lock_rw.c:2117..2261`；
目标字段、条件、访问顺序、CASL 和 callsite 均取自本次 kernelcache
原字。对象传入的 lock 是 `vm_object+8`，状态位于 **lock+8**，owner
位于 **lock+C**。

`upl_object_unlock_reference(bus,lock,return_pc,profile,invoke,opaque,result)`
实际执行共享计数递减、exclusive/upgrade 清位、一次 owner 清零、等待者
位更新、CASL 重试、唤醒分派及 can_sleep 的 thread 计数收尾。CASL 的
独立软件 ABI 显式选择 serialized single-PE profile1，使用当前 Bus 的
真实读值比较并条件写入；profile0 在 CASL 原 PC 严格停。

TPIDR_EL1 通过原 `802E840 / D538D080` 的 MRS 接口读取。interlock
自旋的 WFE 通过动作13、原字 `D503205F` 请求；缺接口停原 `802E774`。
writer/reader wakeup、thread 计数下溢、优先级恢复和未持有锁的 panic
均以真实参数进入 pending invoke，默认严格停实际 callee，不供应成功。
PACIBSP/RETAB 采用项目既有 opaque caller-return ABI，未引入原生 PAC 值。

`upl_abort_object_unlock_reference` 在同一初始 Bus 调用已恢复的
`upl_abort_finish_reference`，由真实 invoke 桥连接上述解锁函数，可执行
shadow 与 map object 两次解锁。它准确停在 **810050C 之前**，后续 UPL
mutex/释放/返回由独立 `abort_return` 组件负责。旧 `abort_finish` 未修改。

## 新原字与首次 C 结果

`Q/upl-object-unlock/experiment.json` 在运行前保存。每条续接都使用旧
`Q/upl-abort-finish/*-target.json.gz` 的 **实际 callee Frame**；旧
fetch-unmapped before-Frame 仍在 caller BL，不用于续接。先验证旧 caller
全部成功读，再应用其原写入，旧 caller 指令执行为0。C 从原始初始 ABI
实际执行 caller 和新解锁，输入中不导入 target 的完成 RAM。

`C/checks.json`：`PASS_REAL_VM_OBJECT_UNLOCK_AND_ABORT_CALLER`，
**7个新 ABI，275条新退休原词；7个完整组合 C 首跑全部通过**。比较完整
非私有 RAM、全部有序非私有读写、精确 strict 和 pending 参数；原目标
另外保留全部31 GPR、SP、NZCV、SIMD 和实际栈。仅省略 C 的 callee 私有
spill 区间 `STACK..原abort SP`。Unicorn 显式使用 MAX 执行实际 LDXR/CASL，
该 emulator 选择不作为 M4 CPU 观测。

| 新 ABI | 退休词 | 实际结果 |
| --- | ---: | --- |
| 原非空 UPL Bus、无新输入 | 27 | 状态 `CCCCCCCC→CCCCCCCB` 后严格 `802E840 MRS TPIDR_EL1` |
| 原其他对象 Bus、无新输入 | 27 | shadow 状态同样实际递减，随后相同 MRS 缺失 |
| 显式软件共享计数2 | 37 | 实际 `2→1`，返回 caller，抵达 `810050C` |
| 显式软件双对象 exclusive/shared | 104 | shadow 实际清 exclusive 与 owner，object 实际 `1→0`，两次返回至 `810050C` |
| 显式软件最后 reader+waiter | 38 | 状态 `300001→0`，实际 pending `8047C54(lock+1,0,0)` |
| 显式软件 interlock | 17 | 原两次 LDXR 后严格停 `802E774 WFE` |
| 显式软件未持锁状态 | 25 | 实际 pending `872D078` panic，未造解锁成功 |

前两例保持旧 UPL Bus 的全部输入，包括原 CC lock 字节；真实算法首先
提交计数更新，再暴露未知 current thread。其余五例单列为新的锁状态
内部 ABI，仅改变已有 object/lock 字节。新增字节与旧 caller 成功读无
交集，未声称由原生锁生命周期产生。

初始 raw harness 在最后-reader wakeup 的 BL 已退休、目的取指未映射时
抛出 Unicorn 异常；现保留实际目的 PC/Frame 并按 pending 处理。
`raw-harness-initial-failure.json` 保留该失败。仅这段未完成的新38词
重执行一次；此前保存的新例及旧 caller 均未重跑。所有原字目标在首次
C 前已保存，C 无失败重跑。

## 下一个真实依赖与交接

当前原 Bus 精确缺 **TPIDR_EL1**，原字 `D538D080`；thread+204 的
rwlock 计数、thread+1E9 的优先级标记都还没有被读取。wakeup、WFE、panic
路径也各自保留严格现场。没有提供 thread、CPU、原生锁库存或唤醒成功。

可供 `abort_return` 使用的实际返回 Frame 在：

- `Q/upl-object-unlock/software-shared-two-to-caller-suffix-target.json.gz`；
- `Q/upl-object-unlock/software-dual-exclusive-shared-to-caller-suffix-target.json.gz`。

两者的 PC 都是 `fffffe000810050C`，均保留同 Bus RAM 和 GPR/SIMD，
输入性质仍为各自明确的软件锁状态 ABI。
