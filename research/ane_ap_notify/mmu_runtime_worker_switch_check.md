# 第二次 SVC 的当前 Bus 交接

`mmu_runtime_worker_switch_check.py` 仅包装既有 `mmu_runtime_thread_svc_check.py` 与 `mmu_runtime_thread_schedule_check.py`。C 算法直接复用原来的 SVC transition、context save、scheduler selector/context restore 和 ERET 实现。

输入根默认 `../../ane-mmu-runtime-worker-switch`，每段只读取该目录新增 target 自己的 initial Frame/RAM/architecture。输出分别为 `C/svc`、`C/schedule`、`C/eret`。已通过的本批子目录直接消费原检查结果，不重新调用 C；尚未保存的原词 target 标记 pending。

SVC 与向量段检查完整 Frame、RAM、有序访存及架构状态；selector 段沿用函数 ABI 的非栈 RAM/访存检查及完整选中 context 恢复 Frame；ERET 段检查完整 GPR/SIMD、PC/SP/NZCV、known-mask banks 与其他 Bus 状态。实际选中线程由当前 ready inventory 与 context 字节决定。

本文件不生成 RAM、CPU bank、计时器读数或 callee 返回。各段 target 由主线先保存后执行新 C 比较。原 worker after-transition 的 A3F24 入口尚未实际到达，另行保留静态实现。

第二次 SVC / 完整 context 已对照通过，证据为 `../../ane-mmu-runtime-worker-switch/C/svc/checks.json`：当前 worker context `2000583C90`、56 条原词、103 次标量写、2 次读、8 次架构读、完整 6,418,096 B RAM 及停止 Frame 相等，返回到 92C70。SVC 产生 ELR=9B768、SPSR=80000084、ESR=56000000，FAR 维持未知。新增 RAM/寄存器输入、guest、Unicorn、旧 C scope 执行均为 0。

selector 的 9C49C 可选时间片分支已由 scheduler 组件实现。本包装器通过 `--last-stage actual-SVC-schedule-code-9c49c` 直接转发其新检查接口，第一次运行合并的本批新输入，结果为 PASS：54 次非栈读、24 次写、13 次架构动作、完整 6,348,464 B 非栈 RAM 与架构状态相等，证据在 `C/schedule-actual-SVC-schedule-code-9c49c/checks.json`。

本段真实选中 D8948 / context 2000572110，原 counter 位置从 13 消费至 15 后，在 94644 严格缺下一条 CNTPCT 样本。context 尚未恢复，C 保留函数 ABI 的输入 Frame，并单独报告准确停止点；未声称完成 ERET。下一次只处理后继新 target，已有 SVC 和 selector 前缀结果继续使用缓存。

随后新增的完整 selector case 已通过，证据 `C/schedule-actual-SVC-schedule-counters-4/checks.json`。它保留最初 CPU bank，仅在真实 94644、ledger position15 与此前严格现场架构完全相等时，准入主线保存的 16 条有限显式软件 counter 输入。该新完整 case 消费至 position17，剩余14条；完成真实时间片入队、timer arm/寄存器编程和选中 context 恢复。200 次非栈读、45 次写、38 次架构动作、完整 6,348,464 B 非栈 RAM、31GPR/32SIMD/SP/PC/NZCV 全部匹配，末92D60。

新 ERET 独立 C 亦通过，证据 `C/eret/checks.json`：PC9B768、SP EA7F0、NZCV8、DAIF280、SPSel0；完整 31GPR/32SIMD、known-mask banks、6,418,096 B RAM、架构 inputs/domain 与 Device 相等，FAR 维持未知。该段不增加输入。

`C/checks.json` 汇总已保存的 SVC、严格前缀、新完整 case 及 ERET 结果，注明中途 counter 准入。完整 case 是带新明确中途输入的新实验；先前严格缺项 case 未重跑。检查器预处理曾因 initial snapshot 的 fetch/walk/MMIO 元数据额外键而失败，修正该比较后才第一次调用新 C，算法执行结果一次通过。
