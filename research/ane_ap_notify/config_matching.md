# 同一 ANE 配置 Bus 的真实匹配字典

`config_matching.py` 从已保存的 sensor-table 前缀返回现场继续，将实际
`IOService::nameMatching("AppleT8132ANEHAL", NULL)` 接回原 caller。
输入为 21G93 kernelcache；本轮没有重跑旧 24/169/922 条输入。

## 已执行的行为

- 原失败分支保存在 `Q/ane-config-matching/factory/`。当时元类只有基类
  vptr，slot `7a90b68` 的目标是 `__cxa_pure_virtual`。
- `metaclass_continuation.py` 在同一 memory 中续原构造 Frame，实际执行
  `preModLoad` 发布、基类返回和 `85c03dc` 派生 vptr 写入。其 91 条结果
  按已保存输入要求恢复，没有重跑。完整静态构造仍在 `85c03e4` 等待 zone。
- 新工厂执行实际 derived slot `7a92c20 -> 85bfe90`，保留其原生
  `OSSymbol_zone` 缺失 Frame，然后由明确的 fresh32B allocator-return
  服务从 `85bfeb0` 继续同一 virtual caller。child counter 保留目标写入的
  初值 0，首次实例的父类计数传播也由真实 LDADD 执行。
- 工厂及新读/同值替换消费者共 953 条原字；真实返回 `8eb228c`，该指令
  将新字典 `a00000` 写至 driver `290000+388`。配置后缀再执行 145 条，
  目标执行器与原字 Unicorn 的寄存器、完整 RAM 和有序访问一致。
- 独立 C 比较完整 96B sensor table、所表示的整个 `e128` 字节 driver
  窗口，以及字典字段、符号字符串和引用。结果为 PASS。

原生配置当前停在 `8eb2ff0`，缺 driver `290000` 的 vptr。该旧实例仍需
真实 ctor/init/start 生命周期；另一个 fresh driver 的完整 init 在
`driver_registry.py` 中继续。此处的 allocator、intern、序列化 class-load
临界区及 detached accounting 都是明确服务 ABI。

## 保存与继续

结果在 `Q/ane-config-matching/checks.json`。`initial-bus.json.gz` 保存一份
完整基底，阶段保存相对基底的 delta。`checkpoint.json.gz` 同时保存 caller
Frame、error/detail、统一 AP LAB PAC profile 和全部待继续 native Frames。

`load_checkpoint(path)` 返回 `(saved, memory, compact_frame)`，仅恢复宿主
数据。新恢复检查读回 2,561,734 个有效字节、实际发布字典及 pending zone
Frame，guest 执行次数为 0，见 `restore-check.json`。

运行入口需要 `--kernel --payload --artifacts --q --output`；CLI 在已有
`checks.json` 时拒绝重新执行完成输入。后续应直接恢复 checkpoint。
