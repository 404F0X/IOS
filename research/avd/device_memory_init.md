# 新分配对象的完整 physical init 实验

执行前假设：目标 allocator 的 zone 分支传 `Z_ZERO=4`，与公开 `zalloc.h` 的返回内存清零契约一致；原生分配历史仍缺，因此保留 `570000/86641dc` 原 Frame，另建明确的 `590000,size=b0,zero allocation` 组件 ABI。对新对象执行目标 constructor prefix 和完整 `initWithOptions` 的单 physical range 路径，以公开 `IOMemoryDescriptor.cpp:1978..2348` 实现为主要依据编写可读 C，并与原指令返回及整个对象逐字节比较。

预期：原程序复制已保存的真实 AVD PA/length，生成 `_ranges/_length/_pages/_highestPage/_wireCount` 并返回 true。若所选 physical/MapperNone/count1 路径读取 runtime backing，则保留该读前 Frame；不提供 zone、kernel_map、原生 registry 或映射 VA。原生属性对象仍由未完成的 parent/subrange 分支决定。

ABI：新对象地址 `590000`，大小 `b0`，16B 对齐，分配返回存储全部为零；PAC 使用现有明确软件 key；物理参数来自本线旧工厂实际写下的 range 栈；count=1、offset=0、task=NULL、options=820、mapper=NULL；新组件独立栈与返回地址。native allocator/metaclass计数及 registry 发布保持未完成。

## 执行结果

**PASS：新增 191 条原指令；目标完整 physical init 与公开源码 C 均返回 true，176 字节对象逐字节一致。** 目标 constructor body 在新对象上执行15条；`8664120` 的完整初始化执行164条，经真实 memcpy 和认证 RETAB 返回；原 map 方法的虚拟 getLength block 执行12条，DA/IA认证成功并实际返回 `1404000`。旧182条案例执行0次。

|目标初始化字段|结果|实际写者 PC（省略 fffffe0000000000）|
|---|---|---|
|initialized +8c|1|8664254|
|flags +20|920 = Physical / MapperNone / AsReference|8664320、8664404|
|task +70|NULL|8664324|
|dmaReferences +34 / reservedA/B +a0/+a4|0|8664328..330|
|ranges +60|590078，指向自身 singleRange|866440c|
|singleRange +78/+80|PA=3a0000000, length=1404000|866457c 调实际 memcpy 7fc0a50|
|rangesCount +68|1|8664584|
|length +50|1404000|86646e8|
|pages +98|501，目标14-bit页计算|86646ec|
|highestPage +9c|e8500|86646d8|
|wireCount +88|1，physical descriptor 固有 wired 状态|8664700|
|memoryEntries +90 / prepareLock +a8|NULL，由新allocation ABI提供并维持|此physical路径无需分配它们|

`device_memory_init.c` 依据公开方法组织完整的 fresh Physical/count-one 路径：初始化、MapperNone、inline range copy、地址溢出/页数/最高页计算、length/pages/wireCount 和成功返回。它以目标 constructor body 输出作为初值，独立执行上述初始化；`source-target-result.json` 保存字段、返回及全对象比较。C入口对 count≠1、offset≠0、非NULL task/mapper、options≠820 或重初始化明确返回 ABI 不支持，不将其他 codec/UPL/virtual 分支伪装为完成。

## 分配来源与原生边界

目标 `866563c` 将 allocator flag置4，`8665640` 调实际zone allocator；fallback `8665658..664` 的 flag=`41004` 同样包含 Z_ZERO。公开 `osfmk/kern/zalloc.h:381..383,447` 规定 Z_ZERO 返回已清零存储，`OSObject.cpp:295..310` 以 Z_WAITOK_ZERO 分配，`IOMemoryDescriptor.cpp:2049..2053` 明示 `_initialized` 依赖该保证。原 zone/cache 返回和计数历史仍缺，本轮没有补写原对象 `57008c`。

新功能分支逐项 ABI 保存在 `allocation-abi.json`：

1. 新地址590000、size=b0、16B对齐，分配结果存储全零；单独于原 native 对象570000。
2. 原目标 constructor prefix 写PAC vptr/refcount等正文；在缺失 metaclass counter `aba2bf4` 的 LDADD 前停，不宣称计数生命周期已完成。
3. buffers=`7608c0`，16字节PA/length来自本线旧工厂的实际 STP；count=1、offset=0、task=NULL、options=820、mapper=NULL。
4. 完整init是独立 post-constructor-body 方法组件；stack=`761e00`、return=`7fff9600`，使用既有明确软件PAC key与本线保存的GPR/SIMD状态。
5. getLength 使用真实vptr和目标fixup `7a9b630→865e84c/divb392`，在原 map 中 post-kernel-task 的调用block `865e3c0` 进入；原 kernel_task 仍未提供。

`retained-native-frames.json` 保留 native init、旧provider及旧map getter Frame。所有旧 AVD Bus 字节均保持原值。原生 IORegistry 的 parent/subrange 选择、OSArray/property 发布、原allocator返回及 metaclass计数仍待补齐；新对象完成的是明确 ABI 的 physical descriptor 初始化。随后映射 VA 仍需 kernel_task 与 makeMapping；physical PA 继续保留其原本含义。

## 运行与产物

使用现有 WSL venv，将参数放在同一行：

```text
python -B research/avd/device_memory_init.py
 --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload
 --previous ../../avd-device-memory-producer/actual-dynamic-range-init.json
 --getter ../../avd-community-provider-mapping/actual-avd-map-getter.json
 --output ../../avd-device-memory-init
```

`results.json`、`check.json` PASS；`complete-physical-init.json` 保存完整返回Frame、原字trace、真实访问与认证事件；两个 `*-initialized-object.bin` 是相同的176字节结果。`actual-virtual-length-consumer.json` 保存已生产 length 的原生虚拟消费。仅首次新增分支执行191条，检查额外guest指令0，适用于当前revision198。
