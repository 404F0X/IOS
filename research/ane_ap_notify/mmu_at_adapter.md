# AT adapter through the real Native ctypes callback

执行前假设及两个新负输入先存Q/ane-mmu-at-adapter/adapter-negative-experiment.json。
原生未知967e8 Frame保留，两个负分支各自恢复同Bus的历史待执行Frame，不修改原运行现场。

旧unsupported_HPD0-input/target只读消费：TCR.HPD0先使取指walker严格失败，error1，
不是进入AT adapter的证据。该历史输入不重跑。

新unsupported_AT_VA_width保持取指MMU输入，单独把AT操作数X8设1<<40；真实967e8原字
经Native.run进入C的archop及原CFUNCTYPE callback。新missing_MAIR_callback在独立恢复
分支移除MAIR，并直接通过同一个Native.arch_callback的C函数指针进入其真实closure，
避免先依赖MAIR取指；不替换KeyError-only catch代码。

ABI来源：research/ane/handler_adapter.py:11的load_abi装入已存在adapter.py，
再按原AST装入apfs-vnode-pagein-r77/engine.py:305的Native。
其arch_callback在330..333行捕获KeyError、设置strict并返回0；C map的archop在返回0后
设置Frame error3/detail=原字。直接调用closure时没有C map改写Frame诊断字段。

结果为 `Q/ane-mmu-at-adapter/checks.json`：**PASS_AT_NATIVE_CALLBACK_STRICT_STOPS**。

- unsupported_AT_VA_width：真实967e8 AT尝试1次，实际archop callback1次，
  Native.run1次；返回strict unsupported AT regime / outside low40-bit VA scope。
  完整800B Frame只有error=3/detail=D5087808两个诊断字段变化，所有架构字段不变。
- missing_MAIR_callback：真实Native CFUNCTYPE closure调用1次、返回0，
  strict原因为missing register/mair_el1；目的返回值sentinel未被写，完整800B Frame不变。
- 两例原PAR均保持显式诊断输入13579bdf，完整RAM及architecture/domain不变，MMIO无变化。
  RAM由原checkpoint.ram_overlay及保存的空变化/删除列表、相同字节总数完整绑定。
- 新guest指令退休0；父前缀、旧67/28案例及已保存HPD0输入重跑均0。
  首次保存两个完整target后修正checker的JSON tuple/list形状，后续直接消费两个缓存结果，
  没有重新调用原AT或closure。

结果各存`unsupported_AT_VA_width-{input,target}.json`和
`missing_MAIR_callback-{input,target}.json`；原HPD0两份历史文件保持原样。

```text
python -B research/ane_ap_notify/mmu_at_adapter_check.py
```

已有target时只加载结果做比较；已有input但缺target时拒绝静默重跑。
该检查覆盖负例异常适配，真实设备未知的CurrentEL/MMU/寄存器输入仍由各自原生Frame等待。
