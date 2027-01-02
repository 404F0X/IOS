# 当前 MMU 同 reset 的首 SVC 对照

`runtime_thread_svc_transition` 使用当前 Frame 和显式 known-mask 架构 bank，
复用 `bootstrap_svc_reference` 的 SVC0 算法，生成 ELR/SPSR/ESR、保存 SP_EL0，
切换至当前已知 SP_EL1/VBAR，设置 EL1h 与 DAIF=3C0。FAR 的未知状态保留。
GPR、SIMD、内存不由异常投递改写；缺 bank 或 regime 不符时原子停止。

`runtime_thread_svc_context` 实现真实 `[92800,9284C)` vector 及 `92BCC` 的保存
前缀，通过当前 mapper_bus 读写和 `MAPPER_MRS=8` 获取各寄存器。上下文地址
来自原 TPIDRRO；其为0时使用原 vector scratch stack，不使用旧worker。

原 `92C20 MRS X3,FPSR` 缺 bank 时，之前的31个GPR、SP_EL0、ELR、SPSR、CPACR
写入均保留，context+118 的FPSR与后续字段不被提前写入。若FPSR/FPCR均已知，
继续实际系统/SIMD保存，到 `92C70` 返回 context_complete，后续调度器另行连接。

代码仅复用旧C的算法，旧 target、worker bank、constructor对象或最终RAM都不
作为新输入。以下结果均消费主线先保存的新实际 scope。

首次实际 scope 已通过 `Q/ane-mmu-runtime-thread-svc/C/checks.json`：
SVC真实产生 ELR=9B768、SPSR=80000284、ESR=56000000，进入92800/SP=EBA70。
原 SUB348 后 SP=EB728；首条 STP 在92804因 EB728 无 backing 严格停止。
C 完整停止Frame及6,414,000字节RAM与target一致，成功访存/写0次，FAR仍未知。
这次只消费2条已保存原指令，guest/Unicorn新增0；FPSR尚未执行。

C接受92804的原Frame作为续接入口，checker的 `--resume` 仅消费新stage自己的
initial RAM，不重新执行先前SVC transition或SUB。后续结果另存独立目录。

准入明确CC的本镜像异常栈后，新 `actual-SVC-vector-irq-stack.json.gz` 从原
92804/SP=EB728 续接。其单次 C 对照结果保存在
`Q/ane-mmu-runtime-thread-svc/C-actual-SVC-vector-irq-stack/checks.json`，状态
`PASS_SAME_RESET_SVC_CONTEXT_CONTINUATION`：

- 真实上下文地址 `2000572110` 由本Bus TPIDRRO 读出。
- 严格停 `92C20 / D53B4423`，缺当前CPU的 FPSR bank；FPCR尚未读取。
- context此前 `0x118=280` 字节 GPR/SP/ELR/SPSR/CPACR 写入全部保留。
- 37次8字节有序写（含异常栈scratch）、2次读、6次成功架构读的原PC/地址/
  宽度/值及顺序一致；完整6,418,096字节RAM、停止Frame、架构/domain/Device一致。
- 消费36条新保存原指令；guest/Unicorn新增0，旧SVC转换/缺栈scope/ABI均未重跑。

原FPSR未知现场保留；本实现未从constructor上下文或旧worker恢复其硬件值。

新增 `92C20` 续接入口接受真实停点的X0/X4/X19/X20及SIMD Frame，通过当前Bus
读取显式FP bank，按原指令写FPSR/FPCR及SIMD，到92C70保存边界结束。该入口
不重新执行SVC、SUB或此前280字节写入。原布局实际写到context+0x328；分配的
完整0x348（840）字节中，最后0x20（32）字节是本窗口未改写的区域，对照时
连同旧前缀一起完整比较。新增写入为0x210（528）字节。

后继为**显式软件FP状态支线**：FPSR=0x11、FPCR=0x01000000，原硬件值仍未知。
新 `actual-SVC-vector-fp-state.json.gz` 的92C20→92C70 scope 单次C对照通过，
结果在 `C-actual-SVC-vector-fp-state/checks.json`：20条已保存原指令、66次
8字节有序写/528字节、2次架构读取及完整停止Frame一致。整个840字节context、
此前280字节和末32字节保持正确，完整6,418,096字节RAM与架构/domain/Device一致。
旧SVC及保存前缀未重新执行。

## 实际 ERET 架构交付

`runtime_thread_eret_transition` 复用 `bootstrap_eret_reference` 的 EL1h→EL1t
规则，仅使用新 before-ERET Frame 与 known-mask bank，生成 PC/SP/NZCV、
SPSel/DAIF，保存当前SP到SP_EL1；31个GPR、32个SIMD及其它bank保持。
它读取的返回地址/栈/PSTATE都来自实际selector恢复后的bank，不设置worker入口。

`--eret --before before-ERET.json.gz --target actual-ERET-transition.json.gz`
的单次C对照结果为 `C-ERET/checks.json / PASS_SAME_RESET_ERET_TRANSITION`：
原92D60 ERET返回PC=9C254、SP=2000583C80、NZCV=0、EL1t/SPSel0/DAIF0。
完整Frame、known-mask与全部bank、inputs/domain、6,418,096字节RAM和Device
均符合新target，FAR保持未知。没有执行worker指令，没有新增RAM或寄存器输入，
guest/Unicorn新增0；其它SVC/context检查未重跑。

## 同Bus最终停点与保存

真实selector/context restore的独立实现见 `mmu_runtime_thread_schedule.md`，
698条原指令、167规范非栈读/32写及完整Frame、非栈RAM、26架构动作均一致。
原vector/context/selector累计754条指令通过Unicorn；5段独立C均通过后，
`Q/ane-mmu-runtime-thread-svc/checks.json` 汇总为
`PASS_SAME_RESET_FIRST_CONTEXT_SWITCH`。当前实际ERET后停9C254 worker入口，
SP2000583C80，当前thread D8AC0/context2000583C90；worker指令执行0。
counter position6/7，100000600尚未消费，原生FP未知分支另存。

`recovery-data/20261211-ane-first-svc-dart-segment.tar.gz` 含101文件、
25711608B原始/2502184B压缩，相对Q解压；依赖0ff30c8的上一恢复包及更早父包。
新增target、准入输入、原字对照、C输入/输出均保留；so/o/pyc不入包。
