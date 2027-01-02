# makeMapping 实际状态生产

实验假设：物理描述符的真实 makeMapping override 跳过 CopyOnWrite 准备，进入 IOMemoryDescriptor::makeMapping；同 Bus 实际 map 字段初始化以后，第一项共同依赖应是 gIOMemoryLock 的运行态对象。目标应保留初始地址 0，不能把物理资源地址或未返回的 VM 调用当成 VA。另一明确方法 ABI 检查 offset 累加写入。缺标志输入必须在首次实际读取停止。

依据：目标 21G93 KC，虚表槽 K+7a9b680 的 format8 auth/key/addrdiv/diversity 与原 makeMapping 地址 K+8661a04 匹配；公开 XNU 10063.141.1 `IOMemoryDescriptor.cpp:4855` 是 override，`:5862` 是基类实现，`:5687` 在 `IOMemoryDescriptor::initialize` 发布 `gIOMemoryLock=IORecursiveLockAlloc()`。

可执行范围：完整 override 的目标词已绑定；可读 C 覆盖直达基类的分支和基类至运行态锁读取的前缀。CopyOnWrite 缺 memRef 路径在实际 K+8661a6c 留为未支持代码续接，尚未把 memoryReferenceCreate/CAS/free 当成完成。新的 descriptor vptr 和槽 PAC 是明确的方法入口 ABI；descriptor 构造并未完成。

运行：WSL venv Python 执行 `research/sep_ap/make_mapping_check.py --artifacts <P> --q <Q>`。新案例通过后各自保存 checkpoint，下次直接复用已通过阶段；不调用旧 mapping/send/receive 测试。

首次结果：三个新增方法上下文分别执行 10/64/45 条原字，完整 Frame/RAM/顺序访问和独立 C 的持久 RAM/顺序访问通过；实际初始地址仍为 0，实际 base 累加 offset 40→60。两条有效输入均停 K+865c570 读取未生产的 gIOMemoryLock。

下一实验：依据实际写引用确定独立 initializer K+86685b8 在 K+86685d4 调 IORecursiveLockAlloc K+85edf24，K+86685d8 才发布；IOKit 全局初始化另有 K+85ef2e4 的内联写。独立冷全局生命周期 ABI 给尚未初始化的 gIOMemoryLock 存储 0，预期走真实分配器并停锁组全局 K+aba20b8；不把这个独立 Bus 的 RAM 接到已暂停映射 Bus。

结果：该 initializer 新上下文执行 13 条原字并通过同样的三方检查，在 K+85edf38 读取锁组 K+aba20b8 停止。真实分配器后继使用 typed view K+7ae54a0；尚未发布锁，没有借用其他 Bus 的运行态对象。累计四组新上下文 132 条实际原指令；绑定 124 词，含复用的 19 词 map 初始字段窗口。先前已通过的三组在第二次执行中直接恢复结果，未重跑目标字。`make_mapping.restore` 可原样恢复每一份现场。

当前边界：有效 VA 未生产，IORecursiveLock 与锁组启动仍缺；真实 CopyOnWrite 准备、基类锁获取之后及 VM 映射尚待继续。原有 initializer-to-VA-getter 现场仍停 descriptor vptr，本轮使用新的明确 descriptor 方法 ABI，没有填改原停止现场。
