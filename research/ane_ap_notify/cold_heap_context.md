# 资源池之前的全新线程与双堆上下文

旧资源分支跳过 `323c4` base 构造，再由真实 `33098` 登记 callback。
后续完整 factory 进入首次 registry 构造时，`50858c` guard 缺生产历史；
给它 0 会清已有 callback，给它 1 则遗漏生产者。

本分支从**全新空 RAM Bus**开始，先执行实际 thread publisher 和双堆 helper，
给后继完整资源构造提供真正可用的分配器。复用代码，不导入旧 Bus RAM。
按 Claude 的一次事实摘要咨询选择这条初始化顺序，不修改旧严格现场。

新增 **1308 条原指令 PASS**：

- `9b28c` 实际清除新 bootstrap record；`9b468/46c` 登记 thread/ID0。
- `9b584` 实际发布 current thread `7c300000`。
- `93db8` 完整执行并返回 0，发布 runtime heap `50ad40` 和 method heap `50a460`。
- 实际完成 helper 内部 4B 预留分配；method 可用空间为 1048512B。
- 结束时 registry guard、四个 callback 全局、mutex/semaphore pool 全局均未出现。

独立原字 Unicorn 比较全部 Frame、RAM 和顺序写；复用独立 region/split C
核对 method region 边界、free header 和预留块。没有 allocation/base-return 服务。

明确的软件 bootstrap 输入：0xb0 record backing、两个 entry 的线程 registry、
注册后的 runtime callback 边界、冷 mutex owner0、DAIF80、1.5MiB CC region、
调用栈和 LAB guard。原生 entropy 读停在 `9f328` 的 Frame 单独保留。
这套输入没有还原原生线程栈/调度器和真实 boot region ownership。

新顺序使 `9bae8` 先成功读取三次，第四次才缺 method mutex owner。
对照器此前按首次相同 PC 停止；`resource_pool_thread.original` 新增可选
`stop_pc_visits`，重复 PC 时由 code hook 控制终点，避免 Unicorn 隐式 end
地址提前结束。这里只对保存的新 target 结果续做对照，未重跑 target。

`restore_checkpoint(payload,artifact_root,directory)` 返回
`(saved,bus,arch,frame,engine)`，不依赖旧资源 checkpoint。
后继应在这个 Bus 执行真实 base/首次 registry 初始化，再登记 callback，
使用已经生产的 heap 构造 mutex/semaphore 池。
