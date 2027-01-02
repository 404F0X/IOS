# AppleAVD revision 与固件选择

新增的 [accessor/state 接口](ACCESSOR.zh-CN.md) 已还原 X25 上游 wrapper 和 map-method
本地逻辑。新 CLI 从内存／线程／认证状态产生地址，当前准确停止边界是 descriptor
`vtable+0x98` 的动态方法；下文 `--map-getter-x25` 保留为原 selector 的直接结果接口。

`selector.py` 已把真实目标中十份固件的指针／长度记录连接到同一个 revision
工厂。该工厂读取 `this+0x1b0` 的最终 revision，选择包装对象构造器，再经两个
直接构造器连接到已有固件记录；纯 `BTI c; B` 跳板被归一化。这个选择入口没有
codec 参数。工厂前置条件是现有 `this+0xa8` 对象为空。

这是目标 `10063.142.1~1/RELEASE_ARM64_T8132` 的有限静态选择器。
目标构造器、MMIO 和固件指令均未执行。

## 目标 T8132 的输入与结果

已有解码 DT 的 `/device-tree/arm-io/avd`：`avd-version=04000000`；
`/device-tree/arm-io`：`soc-generation=48313600`，即 `H16\0`。
驱动读取前者 byte0 和后者 byte2，给 `this+0x1b0` 初始值 **0x198**。

随后实际初始化读取 mapped AVD base `+0x1100000` 的 uint32，选择逻辑消费其低16位；
同一路径还读取 `+0x1100004`，丢弃返回值。前一读取的返回值和实际保存在 X25 的
getter 返回值按下表细化 revision：

| MMIO 低16位 | X25 | 最终 revision | 固件文件偏移 | 长度 |
|---|---|---|---|---|
| 0x10 | 0x3a0000000 | 0x1a0 | 0x1a3a40 | 0xe9e8 |
| 0x10 | 0x280000000 | 0x1a1 | 0x1a3a40 | 0xe9e8 |
| 其他组合 | 已提供的实际值或不影响选择 | 0x198 | 0x1bb2a0 | 0xd770 |

只给归档 DT 时，工具输出 `needs_runtime_input`，列出这两个固件范围。
原始 DT 的 `reg` 为 base `0x1a0000000`、size `0x1404000`；X25 来自 map 对象的
地址 accessor，原 selector 保留独立显式结果输入。它由 `0xfffffe000896474c` 调用
`0xfffffe00086682e0`，在 `0xfffffe0008964750` 保存在 X25。

需要提供的字段是 **mapped base+0x1100000 实际读取的 uint32**，以及其低16位为
`0x10` 时的 **上述 getter 的 X25 返回值**。已知 X25 不等于两个特殊值时，纯选择结果
恒为 `0x198`；输出仍保留 MMIO 未提供的事实及实际初始化的两个读取需求。

## 可重复运行

在仓库根目录运行，所有输入路径显式指定；下列命令复用已有定位结果与 DT：

```powershell
$artifactRoot = 'F:/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202'
python -B research/avd/selector.py `
  --kernel "$artifactRoot/vm-vfs-upl/evidence/target/kernelcache.macho" `
  --locator-observations "$artifactRoot/reconstruction/firmware-runtime/avd-firmware-locator/output/observations.json" `
  --devicetree "$artifactRoot/reconstruction/firmware-runtime/dcp-input-r30/devicetree.json" `
  --output research/avd/.local/selector
```

有实际观测后追加 `--mmio-word <uint32>` 和条件需要的
`--map-getter-x25 <uint64>`，均支持 `0x` 十六进制。
这些选项描述观测输入，不触发设备读取。

纯 Python API `select_revision(final_revision)` 接受显式最终 revision；
`select_h16(avd_version_bytes, soc_generation_bytes, mmio_word=..., map_getter_x25=...)`
实现上述 H16 producer。其他 DT producer 返回 `producer_outside_h16_scope`。
未知最终 revision 返回 `no_new_firmware_constructor`，保留实际 default／failure PC。

`selector-observations.json` 保存原始代码窗口、跳转表、DT 原始字段及偏移、十条
构造器连接和选择结果。它复用旧固件摘要，只读已知地址与记录，检查已有 A64 引用字节
仍相同；没有重扫向量表或重新提取固件。`.local/` 由当前目录 `.gitignore` 排除。

## 工厂映射和代码证据

下列文件偏移相对整个 kernelcache；PC 均为 `0xfffffe000` 加表中低位。
revision `0xc..0x1c` 的 signed jump table 位于 `8966d78`，基址 `8966668`。

| 最终 revision | 工厂 BL | 包装对象构造器 | 通信对象构造器 | 固件记录构造器 | 固件文件偏移 |
|---|---|---|---|---|---|
| c,d | 896668c | 89c40e8 | 897c744 | 8923844 | 155620 |
| e,10 | 89669c8 | 8931c5c | 89a82ec | 88fd760 | 14d370 |
| 15 | 8966a34 | 8982164 | 897bd14 | 895ac90 | 15c320 |
| 1a | 8966a54 | 895b050 | 8993e58 | 89a8dd8 | 199800 |
| 1c | 8966a74 | 89b2f68 | 898bc80 | 89c448c | 1b2430 |
| 134 | 8966aac | 89815dc | 8940be0 | 8991f6c | 173360 |
| 144 | 8966a90 | 8981974 | 899de60 | 89a3644 | 185a60 |
| 198 | 89669a8 | 899f36c | 89d90c4 | 89caa6c | 1bb2a0 |
| 1a0,1a1 | 896680c | 89233dc | 89a6580 | 89c2d00 | 1a3a40 |
| 1a8 | 8966a14 | 895466c | 899b2e0 | 8981d8c | 1638b0 |

关键 PC：`8964e68` 读取 avd-version byte0；`89652b0` 读取 soc-generation byte2；
H16 分支 `896548c` 产生 `0x198`，`89654e4` 写入 revision 字段。
`8965828` 调用寄存器读取 helper `897376c`，helper 的 `8973790` 执行实际 LDR，
`896584c` 取低16位；`8965a14..8965a50` 和 `8965b50` 完成 H16 细化。
`8966168` 检查已有对象，`8966634` 读取最终 revision 并进入本工厂。

## 已完成的直接检查

新增 `test_selector.py` 的五项检查已通过：13 个 revision 路由与 default、
归档 DT 输入不足、MMIO／X25 细化及高16位无关、非特殊 X25、缺失与越界输入。
真实目标运行 exit0，保存十条去重后的构造器连接，归档 DT 投影为两个待运行值确定的
固件范围。既有六项 locator 检查与十份固件提取结果直接复用。

未解决输入是运行中的寄存器值及 getter 返回值；后续可用已有显式选项代入。
