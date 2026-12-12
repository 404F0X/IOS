# 配置的 GPIO 构造与发布

范围为当前 reset 的原 7C34 至 7CA4。入口保留真实配置对象 X19，原字段/SIMD 默认值随后由指令和 B0150/B0160 literal 产生；7C8C 调用实际 940B4 分配 50hex 字节，8874 将名称 GPIO、配置父对象及 opaque 构造参数8传给2205C，然后写派生 vptr D41B0 与 +48 字段501880020，7CA0 发布至 config+140。

通用对象、父子 registry 和2205C算法由 object_registry 组件直接提供；本组件调用相同 mapper_bus 上的实际 C，不选择分配地址、callee 返回或最终 RAM。函数 ABI 排除私有栈暂存，比较全部其他 RAM、有序访存、返回对象与架构/Device。

原词 target 先保存于 `../../ane-mmu-runtime-gpio/actual-config-GPIO.json.gz`，随后只执行一次整体 C。`../../ane-mmu-runtime-gpio/C/checks.json` 记录 PASS：695 条原指令对应行为，89 次有序非栈读、77 次写、完整 6,348,464 字节非栈 RAM、全部架构 bank/events/inputs/domain 与 Device 相等。

实际配置对象 D9638；3 次分配均沿当前真实 method heap/对象 registry 算法产生，最终 GPIO 地址 20006BA6F8，发布到 D9778（config+140）。首940B4与构造内940B4/93AC8均由 object_registry C执行，没有以9F4A0 fallback替代当前 method heap。

该整体 case 同时覆盖 outer caller、8874 wrapper、2205C、323C4、32E04、BC60、父 registry 节点和原2CF5C setter，无额外 constructor 独立 C 实验。counter 保持18/31，新增 RAM/寄存器输入、guest、Unicorn、旧 C case、分配返回服务及 callee 写回放均为0。
