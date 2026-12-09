# AppleAVD 嵌入固件定位

已在真实 `10063.142.1~1/RELEASE_ARM64_T8132` 的解码 kernelcache 上运行：
`com.apple.driver.AppleAVD` fileset header 位于文件偏移 `0x11df90`，
Mach-O 是 ARM64e 驱动；其 `__TEXT,__const` 中有十份具有独立静态边界证据的
Cortex-M 向量表／Thumb M-class 固件数据，共 **403,844 B**。
这是十份打包数据。新增的 [revision selector](SELECTOR.zh-CN.md) 已连接实际构造器与
十份数据：目标归档 DT 给出初始 revision `0x198`，运行 MMIO／getter 返回值仍决定
最终使用 `0x1bb2a0` 还是 `0x1a3a40`，当前没有运行时观测值。

## 使用

源码在仓库 `research/avd/`；输入和生成物位于仓库外。复用已有 Python 与
Capstone **5.0.7**，没有安装依赖、新建环境或执行目标指令。

从仓库根目录运行，例如 PowerShell：

```powershell
python -B research/avd/locate.py `
  --artifact-root 'F:/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202' `
  --output 'F:/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/firmware-runtime/avd-firmware-locator/output' `
  --extract
```

也可显式传入 `--kernel <kernelcache.macho>` 和 `--identity <binary-identity.json>`。
默认 identity 位于 kernel 旁。工具对这一个输入文件计算 SHA-256，与现有
identity 的长度和摘要比较；不重复下载、解压或扫描仓库，不验证 Apple 签名。
`--output` 必须显式指定；不带 `--extract` 只写 JSON。

生成的 `observations.json` 保存输入身份、fileset entry、实际 segment／section、
原始向量字、A64 引用指令、元数据记录、Thumb 启动指令及范围。
`summary.json` 是十六进制简表；可选 `.bin` 只保存已建立静态边界的十份小固件，
不会复制 kernelcache 或整个 kext。二进制和生成输出不属于源码仓库。

## 判定方法

Mach-O 字段解析沿用旧 `vm-vfs-upl/evidence/target/analyze.py`、`anchors.py`
的格式知识；这些旧脚本导入即会写文件，因此这里采用独立的有界解析函数，
明确按 fileset 的容器绝对 file offset 读取。不套用 header-relative 的固件容器解析器。

只搜索 AppleAVD 自己的非执行 `__TEXT,__const`；引用只搜索这个驱动的执行节。
十份数据分别同时满足：

1. Cortex-M 风格向量表：对齐的 SRAM 初始 SP、奇数 Thumb handler、保留槽为零。
2. A64 驱动的实际 ADRP／ADD／STR 将向量表指针写入对象 `+0x20`，
   同一连续代码随后将另一只读8B记录写入 `+0x28`；低32位提供长度。
3. 向量 reset 指向的 Thumb startup 有合理 prologue、范围内 BL，
   其 MOVW／MOVT 组合再次给出**相同的完整长度**。所有核心向量 handler
   及声明范围均落在当前常量节内，并且范围不跨过下一向量表。

缺少这些条件时保留 `unconfirmed_vector_candidate`；字符串本身不参与升级判定。
满足条件的 `statically_bounded_cortex_m_firmware` 表示静态存储边界已建立，
不是实际上传／启动证明。精确 Cortex-M3 核型号来自社区背景，当前字节结构
只能直接支持 Cortex-M／Thumb M-class 兼容性。

## 本次目标结果

偏移和长度均为十六进制，文件偏移相对整个 `kernelcache.macho`。

| 固件偏移 | 长度 | A64 指针引用 PC |
|---|---|---|
| 14d370 | 7574 | fffffe00088fd808 |
| 155620 | 37ac | fffffe00089238ec |
| 15c320 | 71c8 | fffffe000895ad38 |
| 1638b0 | d4b8 | fffffe0008981e34 |
| 173360 | adcc | fffffe0008992014 |
| 185a60 | ab1c | fffffe00089a36f0 |
| 199800 | 8d54 | fffffe00089a8e80 |
| 1a3a40 | e9e8 | fffffe00089c2db0 |
| 1b2430 | 8e50 | fffffe00089c4534 |
| 1bb2a0 | d770 | fffffe00089cab14 |

例如第一份：驱动 `fffffe00088fd808` 产生指向 `fffffe0007151370`
（文件 `14d370`）的指针；`fffffe00088fd828` 读取文件 `14d360` 的8B记录，
低字为 `7574`。向量 reset=`131`，Thumb `130` 起的 startup 在 `146`
再次装入 `7574`，因此范围为 `[14d370,1548e4)`。

顶层 fileset 中没有名称同时含 AVD／HAL 的独立成员；本次没有据其他 HAL 的
相似名称展开它们。AppleAVD 内部的 `CAvdMcpu*` 字符串保存在 anchors 中，
没有把这些名称绑定为已证明的硬件选择关系。

元数据高32位保持 opaque；未称作 CRC、版本或签名。变体选择的静态工厂及显式输入
逻辑见 selector；tunables、实际 uploader、装载地址、固件内部函数行为和整组件执行
仍待后续研究。
没有设备 I/O、QEMU、目标固件仿真或系统启动。

## 直接相关检查

```powershell
Push-Location research/avd
python -B -m unittest -v test_locate.py
Pop-Location
```

六项检查已通过，覆盖坏范围／截断 Mach-O、向量保留位／Thumb 位、
字符串或单一特征禁止升级、Thumb 自身长度不匹配、对象基址被改写、
非相邻 ADRP／ADD 不猜引用。真实目标定位最终运行 exit0，十份结果均有上述三组证据。
源码迁入仓库只移动 `.py`、依赖声明与本文；既有有效检查未因移动重跑。
