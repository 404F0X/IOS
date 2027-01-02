# 新分配 IOSubMemoryDescriptor 的完整功能分支

执行前假设：以原DT caller已经产生的 parent=590000、offset=4000、length=1400000，在独立清零70字节postallocation对象上执行目标constructor正文和完整initSubRange，能实际认证parent getLength/retain/getTag并返回；child getPhysicalSegment将offset加_start后交给同一parent已生产物理range，并截断返回长度。公开IOSubMemoryDescriptor.cpp作为独立C实现依据，parent segment方法复用现有general_descriptor/general_descriptor_dma C。

保留866c024/kt_size原分配Frame；新对象是明确postallocation ABI，不给原allocator返回值或runtime kt_size。软件PAC及软件guard/opaque cached-mapper沿用同功能分支；parent retain优先执行原方法/CAS，只将独立C模型的retain写成明确有限引用计数契约。覆盖child完整段、非零offset、末尾/越界，以及parent末尾的零长度和超长拒绝；若第一真实缺口阻止初始化则保存Frame并收束。

## 结果

**新增1073条原指令，PASS。** 新主对象 `5b0000` 完成完整 fresh `initSubRange`，其112字节与公开源码 C 结果一致。目标实际执行并认证 parent `getLength`、`retain→taggedRetain` 和 `getTag`；引用计数由原 **CASAL@8580934** 增加，未用预填返回替代retain。主对象成功后，精确恢复的原factory尾部返回 `5b0000` 到原DT caller `85f4544`。

主对象字段由目标原指令产生：

|字段|目标结果|写者PC（省略fffffe0000000000）|
|---|---|---|
|vptr +0|目标IOSubMemoryDescriptor vtable `7a9b080` 的PAC值|866c09c|
|refcount +8|1|866c07c|
|tag +58|parent实际getTag返回0|866b364|
|parent +60|590000|866b368|
|start +68|4000|866b368|
|length +50|1400000|866b36c|
|flags +20|100000 = ThreadSafe，direction=0|866b378|

实际动态 init 方法 `866b270` 由目标 vtable+128/div002e 认证进入。主厂组件构造正文13条、完整动态init与调用block117条、原factory返回7条。`factory-return-to-real-dt-caller.json` 是仅主请求完成后的可恢复现场，parent refcount=2。

## 边界与实际segment委托

公开 `IOSubMemoryDescriptor.cpp:65..107` 的 fresh 初始化和 `:123..146` 的完整 getPhysicalSegment 语义分别实现于本轮 `subrange_memory.c`；parent segment回调直接复用现有 `general_descriptor.c/general_descriptor_dma.c`，没有抄写父方法或重跑旧例。C的正常live-retain增量契约与原CASAL的父对象完整176字节变化逐字节一致。

|初始化输入(offset,length)|实际bool结果|parent retain|
|---|---|---|
|(4000,1400000)，恰好到父末尾|true|1→2|
|(4000,1400001)，超父末尾1B|false，对象正文未初始化|2→2|
|(1404000,0)，父末尾空范围|true|2→3|
|(4000,8000)，短子范围|true|3→4|

上述对象均来自本轮明确清零allocation ABI，各自执行目标constructor；未对失败初始化对象作release/allocator完成声明。原parent除引用计数1→4外，其余字节保持原值。

|子对象查询|实际PA|实际length|
|---|---|---|
|主child offset=0|3a0004000|1400000|
|主child offset=8000|3a000c000|13f8000|
|主child offset=1400000（末尾）|0|0|
|主child offset=1400001（超界）|0|0|
|末尾空child offset=0|0|0|
|短child offset=0|3a0004000|8000|

非空查询实际执行 `IOSubMemoryDescriptor::getPhysicalSegment@866b59c` → parent真实vptr `+98/div649a` → `IOGeneralMemoryDescriptor::getPhysicalSegment` →实际DMA physical walk；子对象使用 `min(child剩余, parent实际段长)` 截断结果。主child和非零查询各199条，短child截断查询199条，三个空返回各21条；全与C结果一致。

## ABI与保留的原生缺口

`allocation-abi.json` 明列：新对象size=70、16B对齐、初始全零；父对象与物理range来自本线完成的fresh分支；主参数直接取原DT factory暂停Frame的X22/X21/X20/X19；新验证对象分别使用5b1000/5b2000/5b3000。PAC、软件guard和opaque cached-mapper继承原功能分支。新的直接方法查询栈为764e00；主factory continuation继续使用原保存栈与原签名返回地址。

每个constructor正文在 **866c0ac** 的metaclass counter `aba2b7c` LDADD前停止；随后进入明确post-constructor-body功能组件。原计数和 **runtime kt_size@7ae6a0c** 都保持缺失。原 `866c024` 分配暂停Frame及全部RAM原样保存在 `native-allocation-stop.json`；未给原allocator假返回。

本轮只消费已明确的功能parent/request pair。原IORegistry的parent选择、OSArray/property发布、原allocator与metaclass历史仍待各自producer。输出继续为PA/length，DART IOVA与映射VA尚未产生。

## 运行与产物

在现有WSL venv将参数放在同一行：

```text
python -B research/avd/subrange_memory.py
 --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload
 --previous ../../avd-device-memory-segments/dt-parent-subrange-connection.json
 --bindings ../../avd-device-memory-segments/target-bindings.json
 --descriptor-library ../../avd-descriptor/general_descriptor.so
 --dma-library ../../avd-descriptor-dma/general_descriptor_dma.so
 --dma-map ../../avd-descriptor-dma/map
 --output ../../avd-subrange-memory
```

`results.json`、`check.json` PASS；每个 `*-init.json` / `*-segment.json` 保存完整Frame、原指令trace、实际访问及架构认证。`target-bindings.json` 绑定subrange类型、两个虚方法和parent retain/tag方法。旧594/191/182及旧五例执行0次；检查额外guest指令0。适用当前revision198。
