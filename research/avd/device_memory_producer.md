# IODeviceMemory 的目标创建、发布与动态 range

本轮新增 **182 条目标 A64 指令，7 个组件现场，检查 PASS**。实际物理 range 工厂的动态类型已由原构造代码和两次虚调用认证绑定为 **IOGeneralMemoryDescriptor**；全原生 AVD 属性中的最终对象类型还取决于实际 parent range：`IODTResolveAddressing` 先尝试 `IOSubMemoryDescriptor`，失败或无 parent 才进入已执行的 IOGeneral 工厂。原 provider Frame 继续保存在 `pending-provider-frame.json`。

PC 省略 `fffffe0000000000`。适用于现有 T8132 21G93/21G101 AP 实现与 revision `0x198`。产物在 `Q/avd-device-memory-producer/`。

## 原生创建与发布链

- `861a574..584`：目标 `IODeviceMemory` 字符串 `70a368d` → `OSSymbol::withCStringNoCopy@85c17b0` → `STR X0,[gIODeviceMemoryKey@aba23d0]`。本轮真实执行 strlen 得到 14，进入 interner 后严格停于运行时 stack guard `ab4d000`；symbol 和全局写入均待完成。
- AppleARMPlatform 中三个直接 BL：`88aff98`、`88b1060`、`88b45d4` → `IODTResolveAddressing@85f4278`。原调用者均以 `reg@711489d` 为 X1，以此前真实 `getDeviceMemoryWithIndex(0)` 返回值为 X2。`target-bindings.json` 保存三个调用窗口；该 fileset 没有 LC_FUNCTION_STARTS，未伪造函数边界。
- 本轮执行原 caller block `88b1054` 的 ADRP/ADD/MOV/BL，再进入 resolver，在 `85f42b4` 读缺 `gIODTPlane@aba4208`。registry 标识 `580000` 无对象正文；未捕获的 parent range 用明确 canary 保留，读停前未消费。
- resolver `85f44e8` 调 `IODTResolveAddressCell`，`85f4528/4540` 尝试 parent physical segment 与 subrange；`85f4564` 的 fallback 调物理工厂 `866708c(PA,length,0x800,NULL)`。
- `86670d8` 认证调用 IOGeneralMemoryDescriptor metaclass alloc；`8667130` 再认证调用实际对象 `initWithOptions@8664120`。目标 vtable=`7a9b580`、metaclass=`aba2bd0`、size=`b0`；getMetaClass 方法 `8664bd8` 返回同一 metaclass。
- range 成功后，`85f44a0` 执行 OSArray::setObject；`85f4444` 经 registry `setProperty(gIODeviceMemoryKey,array)` 发布。上轮已绑定的 `8601324` 消费同一 key。原生 array、property table 和发布尚缺。

公开源码对应现有 pin `xnu-xnu-10063.141.1`：`IODeviceTreeSupport.cpp:1379..1430`、`IODeviceMemory.cpp:43..50`、`IOMemoryDescriptor.cpp:1745..1774`、`IOSubMemoryDescriptor.cpp:66..74`。目标原字保存在 `target-bindings.json`。

## 真实物理输入与执行边界

归档 `/device-tree/arm-io/avd` 的 `reg` 只有一段：bus address=`1a0000000`，length=`1404000`；父 `arm-io/ranges` 加 `200000000`，得到 **PA=`3a0000000`**。解析记录及原属性字节保存在 `archived-avd-resources.json`。它作为明确有限工厂 ABI 的 PA/length 参数，由原 `86670ac STP X0,X1,[SP]` 保存；DT registry resolver 尚未实际返回这对值。

实机归档 topology 将 avd 绑定为 **AppleARMIODevice**；该次 properties capture 没有查询 avd。相邻 arm-io 的 `IODeviceMemory[0]` 为 PA=`210f00000`, length=`2000`，其完整 12 项仅作为元数据保存，未充当原调用者选中的 parent 对象或任何 Bus 内存。

|新组件|退休指令|状态|
|---|---:|---|
|key symbol producer|70|`85c0858` 缺 runtime guard `ab4d000`, 8B|
|原 platform caller → DT resolver|19|`85f42b4` 缺 `gIODTPlane@aba4208`, 8B|
|物理 range 工厂前缀|11|`86670b8` 缺 metaclass vptr `aba2bd0`, 8B|
|原 post-base/zone metaclass vptr writer|7|`8666788` 真实 PACDA/STR，边界 `866678c`|
|精确恢复该新工厂 Frame|14|DA/IA 认证通过；`8665630` 缺 zone/cache `7a9a9a0`, 8B|
|postallocation descriptor constructor 前缀|15|原 store 写 vptr/+8=1/+18=0/+90=0；`8666d74` 缺 counter `aba2bf4`, 4B，LDADD 发射前停|
|原工厂 postallocation tail → 实际动态 init|46|认证进入 `8664120`，原代码产生 options=`820`；`86641dc` 缺 descriptor `+8c=57008c`, 1B|

metaclass vptr 来自目标 `8666770..788`；该组件以 base metaclass 与 zone 初始化阶段尚未完成为明确边界。descriptor 标识 `570000` 的 `b0` 字节存储初始无有效内容，vptr 完全由目标 constructor 产生；未将独立 postallocation 组件冒充 native allocator 返回。`+8c` 的 allocation-zero 生命周期缺失，因此没有提供源码预期的初始 0。

工厂尾部在同一 sparse Bus 中认证真实 constructor vptr，并将原 PA/length 栈地址作为 X1 传入实际动态 init。init 尚未读取 range 数据便停于缺失的 +8c 状态；随后 OSArray::setObject、registry 发布、getDeviceMemoryWithIndex 返回仍需原生对象。mapped VA、provider+10 和硬件地址保持缺失。

## 执行与检查

使用现有 WSL venv，将以下参数放在同一行：

```text
python -B research/avd/device_memory_producer.py
 --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload
 --dt ../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload
 --provider ../../avd-community-provider/resumed-helper-provider.json
 --topology ../../device-readonly-21G93-20261210T213116Z/device-tree-topology.json
 --output ../../avd-device-memory-producer
```

`results.json`、`check.json` 为 PASS。`--resume-new-stages` 可恢复本轮已保存且 Frame、ABI、原字及读取依赖匹配的组件，只恢复其实际写入；不导入其他组件 RAM。检查额外执行 guest 指令 0，旧 reset/IRQ/packet/provider/mapping 案例执行 0。每个组件 JSON 保存读前完整 Frame、访问、原指令 trace 和架构认证事件。

下一依赖是原生 OSSymbol/SMR 状态、registry 的 DT plane/parent/OSData 对象、descriptor 的 zone 与 zero-allocation 生命周期和 metaclass counter，以及真实 array/property 发布。实际 native parent 返回后，才能确定该属性最终走 subrange 还是已绑定的 IOGeneral fallback。
