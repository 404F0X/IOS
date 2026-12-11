# Fresh physical descriptor 的实际 segment 消费

执行前假设：已完成的新对象590000 flags=920、单物理range可沿真实 `getPhysicalSegment(options=800)` → `dmaCommandOperation(1000001)` 的 unmapped 分支返回 address+length；fMapped=0 应跳过 `IOMapper::gSystem`，无需 zone/kernel_map 或 DART。复用现有 general_descriptor / general_descriptor_dma 可读C和原字map，覆盖完整段、非零offset、末尾与越界，并把实际结果交给DT parent/subrange caller。

原生入口先保留缺失 runtime guard 的严格Frame。另开的功能消费者 ABI 明示一个软件 stack-guard canary 和一个无backing的 opaque cached-mapper标识；原程序虽读取cached mapper，但 flags=MapperNone使其不被解引用，gSystem本体保持缺失。它们不是原生运行时值。对象、PAC key、range和旧Frame均来自本线fresh-allocation分支，不迁其他组件RAM；原native IORegistry parent/subrange类型仍未选择。

## 真实返回与消费者连接

**新增594条原指令，PASS。** 已完成对象 `590000` 进入目标 `getPhysicalSegment@8662e10`，实际认证调用 `dmaCommandOperation@86630f0`，完成 unmapped physical-range walk，再认证返回。四种返回规则均与现有 `general_descriptor.c`、`general_descriptor_dma.c` 原可读实现一致。

|query offset|实际 address|实际 length|目标原指令数|
|---|---|---|---:|
|0|3a0000000|1404000|158|
|4000|3a0004000|1400000|158|
|1404000（恰好末尾）|0|0|40|
|1404001（超界）|0|0|40|

末尾与超界都实际执行输出长度清零；对象176字节始终保持原值。旧191条和旧general_descriptor五例执行0次。这里 length getter 的已知结果直接采用上轮已保存值，没有重复执行。

接着将实际 nonzero query 的地址放入DT调用者 X24；该查询的原生 length store 直接写在新DT组件 `[SP+8]=762e08`。原 `85f44f8` block通过对象真实vptr调用 parent `getPhysicalSegment(0,NULL,800)`，得到 parent PA=`3a0000000`；原 `85f452c SUB` 生成 offset=`4000`，`85f4530 LDR` 消费此前实际生产的 length=`1400000`，并在 `85f4540` 调真实 `IOSubMemoryDescriptor::withSubRange@866bff8`。

该连接执行184条原指令，严格停在 **`866c024` 读取缺失 runtime typed-view `kt_size@7ae6a0c`，4B**。此时 X22=parent=`590000`、X21=offset=`4000`、X20=length=`1400000`、X19=direction=0。它对应 typed view `7ae69e0` 的 +2c；公开 `OSObject.cpp:330..343`、`kalloc.h:304..308,1706..1708` 将该大小字段用于 typed/fallback allocation选择。image里的未处理size未提供给Bus。

`dt-parent-subrange-connection.json` 保存实际producer→consumer调用及完整读前Frame。该 parent/request pair是明确功能组件输入；原native registry的parent选择保持未完成。

## 输入边界

原入口另执行14条，在 `8662e48` 严格停于缺失 guard `ab4d000`，保存为 `native-runtime-guard-stop.json`。功能消费者随后显式提供两个新LAB输入，记录在 `functional-abi.json`：

- `guard@ab4d000=8ac12007da55eedd`，软件调用框架canary，供同一函数保存/比较。
- `cached mapper@abf7e98=c0de7700`，无对象正文的opaque标识；`options=800` 产生 fMapped=0，descriptor flags=920使该cached mapper不被解引用。

实际执行跳过 `IOMapper::gSystem@ab3f2c0` 读取，该全局保持缺失；没有提供 mapper对象、kernel_map、zone或硬件输入。以上两项不是原生运行时值。对象与架构完全来自本线新allocation ABI；原native init/provider/map getter Frames原样保存在 `retained-native-frames.json`。

## 可接入接口

`device_memory_segments.py:get_segment(state, base_frame, code, offset, length_pointer)` 返回实际目标的 `address`、`length`，同时保留完整Frame、原字trace和Bus访问。`options=800` 固定为物理段请求，输出是PA/length，不作为IOVA或映射VA。

后续DART/映射适配可直接从本轮自己的checkpoint查询：

```python
from device_memory_segments import read_segment_from_checkpoint
result = read_segment_from_checkpoint(
    "Q/avd-device-memory-segments/full.json",
    "Q/avd-device-memory-segments/target-bindings.json",
    offset,
)
# result["address"], result["length"]; checkpoint已含明确的功能消费者ABI。
```

原字直接复用 `Q/avd-descriptor/map` 与 `Q/avd-descriptor-dma/map` 的既有receipt，并绑定到本目标kernel；原可读C库直接复用，没有复制其实现或重跑旧案例。新Unicorn caller只补足既有简易执行器未处理的indexed jump-table load，通过相同软件PAC key认证。

执行命令使用现有WSL venv，参数置于同一行：

```text
python -B research/avd/device_memory_segments.py
 --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload
 --previous ../../avd-device-memory-init/actual-virtual-length-consumer.json
 --preserved-frames ../../avd-device-memory-init/retained-native-frames.json
 --descriptor-map ../../avd-descriptor/map
 --dma-map ../../avd-descriptor-dma/map
 --descriptor-library ../../avd-descriptor/general_descriptor.so
 --dma-library ../../avd-descriptor-dma/general_descriptor_dma.so
 --guard 0x8ac12007da55eedd --cached-mapper 0xc0de7700
 --output ../../avd-device-memory-segments
```

`results.json`、`check.json` PASS；`readable-C-results.json` 保存四个原可读方法结果；全部直接检查额外guest指令0。适用当前revision198。下一真实依赖是 subrange 的 runtime kt_size/typed allocation，或将此已生产PA/length交给明确DART映射入口；原native runtime guard/cache与registry发布仍需各自producer。
