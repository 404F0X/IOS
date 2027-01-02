# provider mapped-base 的实际 IOMemoryMap 生产链

`8964740` 所调目标是 **IOMemoryMap::getVirtualAddress**：目标 vtable=`7a9aa58`，字段 `+78=7a9aad0` 的 authenticated format8 word=`801134f601659ebc`，diversity=`34f6`。LC_FUNCTION_STARTS 给出完整范围 **`865debc..865dec8`**，全部只有三条：

```text
865debc  BTI c
865dec0  LDR X0,[X0,#0x28]
865dec4  RET
```

所以 provider+10 的输入是 map对象 **fAddress@+28**，不是 DT PA、X25 physical getter返回值或任意mapping地址。

新增 **37条原指令**：实际 map constructor 生产真实 PAC vptr，并经原 AVD virtual call进入完整 getter，停于 `865dec0` 缺 `map+28=0x540028`。当前 provider 的原 Frame 保存在 `pending-provider-frames.json`，等待真实 getter 返回；旧36/182/reset/IRQ案例执行0次。

PC 均省略 `fffffe0000000000`。产物目录 `Q/avd-community-provider-mapping/`。

## 原生对象和字段写者

1. `89646d4` 从 AVD driver+128 取 service；`8964708` 调 service 的 `+3d0/divd52d` 方法。目标 IOService 基类实现 `8601284` 对应 `mapDeviceMemoryWithIndex(0,0)`。
2. `86012c0` 调 `+3c8/div6c99` 的 `getDeviceMemoryWithIndex`，基类实现=`860130c`。它在 `8601324` 读取 **gIODeviceMemoryKey@aba23d0**，经过属性查找、OSArray类型检查和index0取对象，才得到实际 range descriptor。该动态 descriptor 类和vptr目前缺失，未选择 IOGeneralMemoryDescriptor 或其他具体类。
3. `86012fc` 尾调 range 的 `map(options)`（`+e8/div3ed6`）；基类实现=`865e39c`。它读 **kernel_task@7ad2790**，取真实descriptor长度，再以 requested-address=0、options|1、offset=0进入 `createMappingInTask@865d5c8`。
4. `865d630` 读 **map allocation zone/cache@7a9ab20**。native allocator返回后，`865d67c..6a0` 写refcount、目标PAC vptr和fMemory/fSuperMap初值；`865d6b0` 对 **IOMemoryMap metaclass+24@aba2af4** 做LDADD。
5. `865d6c8..6e8` 取 task 的认证 map 并引用；`865d6ec..6f4` 写options、length/task、offset/requested-address。**`865d6f4` 写入的初始address0是映射请求，不是完成VM映射的地址。** 后面 `865d734` 调 descriptor 的 `makeMapping`（`vtable+100`）；其真实VM结果仍待生产。
6. `896470c` 把实际返回 map 发布到driver+100；`8964740` 调上述三指令 getter，`8964744` 保存返回值至native `[SP+48]`；`8965ff0→891916c` 再经provider constructor的X1写入provider+10。

map类型还由目标 `vtable+38→865e1d0` 绑定到 **gMetaClass@aba2ad0**。目标 constructor明确使用同一vtable、metaclass和对象size=`0x58`。`target-bindings.json` 保存完整原字、两个fixup page chain、LC_FUNCTION_STARTS边界及源码对应。公共源码对应本地pin `xnu-10063.141.1` 的 `IOService.cpp:8303`、`IOMemoryDescriptor.cpp:5103/5532/5748`，实现结论以目标原字为准。

## 五个新执行现场

|新组件|退休|严格停点|
|---|---:|---|
|base IOService getDeviceMemoryWithIndex `860130c`|6|`8601324` 读缺失 runtime symbol `aba23d0`, 8B|
|base descriptor map `865e39c`|7|`865e3b8` 读缺失 kernel_task `7ad2790`, 8B|
|真实map allocator分支 `865d62c`|1|`865d630` 读缺失 allocation zone/cache `7a9ab20`, 8B|
|post-allocation map constructor block `865d67c`|13|`865d6b0` 的LDADD缺 metaclass counter `aba2af4`, 4B；指令发射前停止|
|原AVD virtual getter block `8964720`|10|实际DA/IA认证，进入 `865debc` 后在 `865dec0` 缺 `540028`, 8B|

后三个地址 `540000`（map）、`550000`（service）、`560000`（descriptor）是明确新组件的对象标识；它们没有作为mapped-base或硬件地址使用。service/descriptor基类方法入口是独立组件，实际native service/range返回与动态override认证仍待原生输入。

map constructor组件以局部可写、初始无字节的0x58存储为前提，不冒充native allocator已返回。map正文仅由目标store产生：`865d680→+8`、`865d69c→vptr`、`865d6a0→+10/+18`。复用执行器通过零长度映射标记只为Unicorn开通对象页，strict Bus中不增加任何有效字节。metaclass计数、zone/cache、kernel_task和property symbol均不从image zero填充。

完整getter在真实构造器所写vptr上运行；fAddress缺失时X0仍保持map指针 `540000`，没有被Unicorn隐式零结果覆盖。native `[SP+48]` 与provider+10均保持缺失。`pending-provider-frames.json` 完整保留上轮provider读停点 `891941c` 与constructor写停点 `891916c`；本轮没有对未变化的provider停点重复执行。

## 执行与直接检查

```text
python -B research/avd/community_provider_mapping.py --kernel <target payload>
  --provider Q/avd-community-provider/resumed-helper-provider.json
  --constructor Q/avd-community-provider/provider-constructor-prefix.json
  --output Q/avd-community-provider-mapping
```

在现有WSL venv中将参数放在同一命令行运行。`results.json`、`check.json` 为PASS。直接检查完整getter边界、map存储的原指令写入来源、实际虚调用认证、未知地址读前保留Frame、provider输入仍缺失、各runtime global保持未提供。检查额外执行guest指令0条。

下一真实依赖是IOService的IODeviceMemory属性与range对象、kernel_task与map allocation状态、IOMemoryMap metaclass生命周期，以及descriptor/VM `makeMapping` 的实际fAddress生产；得到真实getter返回后才能接native SP+48→provider X1/+10并继续原写Frame。
