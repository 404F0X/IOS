# 21G93 DART 原字绑定

本轮执行目标 KC 的真实上下文分配、根描述符发布和页表查找，接到已通过的社区软件页表输入。新增 **14 项 PASS、753 次目标原字访问、92 次原指令存储事件**；其中 12 项首次执行，随后 2 项独立消费已保存 Frame，旧社区 11+1 项执行次数为 0。

输入类型统一为 `software_method_ABI`。对象、CPU VA 映射和页表 backing 都有显式来源；代码直接取自目标镜像。入口 PAC 与返回属于此软件 ABI 的边界，未执行原生密钥认证。原 DMA/mapper Bus 写入次数为 0。

## 镜像与真实调用链

镜像：`recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`。

| Fileset | UUID | 作用 |
|---|---|---|
| `com.apple.driver.AppleT8110DART` | `ec3a12dd-ca1a-3a5d-b1fd-127c70ca57b9` | 寄存器地址选择、页大小字段生产者、查找调用者 |
| `com.apple.driver.IODARTFamily` | `235001c4-ef45-3601-a03d-8acb33a08a07` | 本轮相邻 DART 家族代码定位范围 |
| `com.apple.kernel` | `54435f5f-1fb9-373a-9fef-d4640a2c54fb` | 驱动实际调用的共享 IOMMU 上下文与页表方法 |

以下 PC 全部为未 slide 的目标 VA。内核方法范围来自 `LC_FUNCTION_STARTS`；两个驱动 fileset 无该命令，发现窗口使用 PAC 入口及本地 BL 目标，选中方法另以实际 BL、序言和返回确认。

- 驱动 `0xfffffe000964fea4` 直接 `BL 0xfffffe000816ea9c`，传入 `[driver+0xc50]`、SID、页号和 level3；返回后 `964feac/964feb0` 原字读取 PTE 并提取位37:10。
- 驱动 `9650e30` 将消息中的 IOVA 右移14位，`9650e40` 调用同一查找方法，`9650e48/9650e4c` 将实际 PTE 保存到命令对象+0x80。
- 驱动 `9651238` 调用 `816e900` 获取级数。`816e970` 是独立的页表索引计算方法，不是查找方法的包装器。

## 执行的目标方法与生产字段

| 入口 | ABI 与结果 | 范围 |
|---|---|---|
| `fffffe000816d858` | X0=context，W1=SID，W2=扩展上下文；实际分配 child、写关联和 SID bitmap | 完整方法至返回，冷路径依赖保留 |
| `fffffe000816dcf0` | 接原分配返回位置：X0=child，X22=CPU VA 起点，X23=PA 起点，X27=PA 终点，X20=字节数，X21=root offset | 原初始化器内有限组件，至 `816dd90` |
| `fffffe000816e900` | X0=context，W1=SID，返回3或4个软件层级 | 完整方法 |
| `fffffe000816ea9c` | X0=context，W1=SID，X2=IOVA>>14，W3=所需层级，返回 PTE 的 CPU VA | 完整方法；本轮 level3 叶项 |
| `fffffe0009655d30` | X0=driver，W1=instance，W2=SID，返回 TTBR 原值 | 完整方法 |
| `fffffe00096567b8` | 同上，返回 TCR 原值 | 完整方法 |
| `fffffe000964bdc4` | X0=driver，真实 `MOV #14; STR [driver+0x9a8]` | 2条原字有限组件 |
| `fffffe0009656208` | W0=TTBR 原值，X19=driver；读取上述实际生产的页移位字段并解码 PA | 3条原字有限组件 |

分配器消费 `context+0xa28` SID 数、`+0xa20/+0xa24` 页边界、`+0xa70` arena cursor、`+0x978` bitmap 和 `+0x170+SID*8` 指针表。有效分支无外调；W2非零分配0x40字节，arena 终点上限0x4000。真实初始化器 `816da24/816da28` 产生 cursor=0xa78。软件 ABI 为所需上下文字节提供 backing，cursor 的原生初始化调用尚未执行。

本轮 `816d914` 的原字 `880100f9` 实际发布 SID0→`0x51000a78`，`816d91c` 设置 bitmap；`816dd08` 的 `080000f9` 实际产生 `root_PTE=0x90000001`，未预填此关联和根项。该根项编码 `(PA_start+root_offset)>>4 | 1`。`816dcf0` 同时产生不同的 CPU VA=0x60000000、PA=0x900000000 窗口；查找沿该窗口换算 CPU VA。原生 PA→VA 调用 `816eb2c → 8726c8c` 缺失时保存调用 Frame，严格暂停。

## 与固定社区定义对齐

使用既有 `community.OriginalSource` 直接加载 m1n1 pin `1c6e5d8914628250709350418546f6bdc426f8cd` 的 `proxyclient/m1n1/hw/dart8110.py`；本轮复用原 `R_TTBR`、`R_TCR`、`PTE` 类型和已保存社区翻译结果。社区翻译原函数的既有检查直接采信。

| 字段 | 目标原字证据 | 社区定义及结果 |
|---|---|---|
| 页大小 | `964bdc4/964bdc8` 真正生产 driver+0x9a8=14；`965620c` 实际读取 | `DART8110.PAGE_BITS=14`，16KiB 一致 |
| TTBR 地址 | 完整读取器 `9655d64` 读取 `mapped_VA+0x1400+SID*4`；`9656208` 提取位29:2，随后按原生产的14移位 | `R_TTBR.ADDR=29:2`，得到根 PA=0x900000000 |
| TCR 地址 | 完整读取器 `96567ec` 读取 `mapped_VA+0x1000+SID*4` | 寄存器位置一致；值9是显式软件输入 |
| PTE | `816eb9c/816eba0` 按 `(raw<<4)&0x3ffffffc000` 解码中间项；驱动 `964feb0` 提取叶项位37:10 | `PTE.OFFSET=37:10`、`VALID=0`，物理页地址一致 |
| FOUR_LEVELS | context child+0x14 bit3 令 `816e900` 返回4；根描述符计为一个软件层级，随后读取三层物理页表 | 社区 `R_TCR.FOUR_LEVELS=3` 也选择三层物理页表；**context bit3 到实际 TCR 写入的生产链尚未绑定** |

`964cbe8/964cbec` 的固定14位地址范围解码组件也已执行，编码与 TTBR.ADDR 一致；其外层配置字段角色独立保留，以 `9656208` 这个真实 TTBR 读取后的消费者作为 TTBR 语义证据。

目标查找将页号截为 u32 并使用原掩码/移位表 `7015728/7015748`；社区在 FOUR_LEVELS 分支先将 IOVA 截为44位。当前执行范围为归档 ANE 的1–4TiB窗口，该范围结果一致；高位截断规则保留差异。

实际结果：IOVA `10001fff000 → PA 1000003000`，`10002000000 → 1000004000`，`10002004000 → 1100000000`，跨两个叶表；目标返回的 PTE CPU VA 分别为 `6000bff8/6000c000/6000c008`。这些结果可与 `community.py` 输出的物理范围接口比较，segment 消费者继续持有原 IOVA、长度和来源。

## 可恢复边界与下一依赖

`TargetMethods.snapshot/restore/resume` 保存原字、RAM 来源和 X0..X30/SP/PC/NZCV。新增检查分别在真实上下文读取和真实页表 LDR 暂停，补齐显式软件 ABI backing 后从同一 PC 恢复；直接窗口缺失时停在真实 `8726c8c` 调用，提供所需 PA 与输出参数 Frame。

目标硬件入口仍需要 live IOMMU context/arena、原生 PA→VA 生命周期、TCR/TTBR 和物理页表 backing。归档21G93与21G101 DeviceTree 身份一致已采信，未知项为 live 配置。映射 MMIO CPU VA 与归档 DT 物理地址分别记录；没有将物理地址直接作为 VA。

驱动 `965132c` 的 protected operation 进入 `814bbf8`，再经 ops+0x48 的认证跳转；镜像表 `7a65b20/7a65b70` 分别指向 `816ec8c/816f05c`。当前选中表和最终 TCR/TTBR 写入路径仍缺运行期来源；静态 fixup 只用于追踪入口。

结果目录：`Q/dart-target-driver/`。`binding.json` 保存逐字段原字/UUID/输入与结果，`source-words.json` 与 `page-shift-source-words.json` 保存原字，`execution.json`、`page-shift-execution.json` 和 `native-store-sequence.json` 保存 Frame 与原写序列，`missing-*-frame.json` 保存可恢复停点。

执行环境为现成 WSL venv；以下两次执行分别产生12项与2项新增检查：

```bash
R=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS
P=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
cd "$R"
/home/researcher/apple-research/.venv/bin/python -B research/dart/target_driver_check.py --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" --source-root "$P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd" --fixture "$Q/dart-community-code/software-translation-checkpoint.json" --output "$Q/dart-target-driver"
/home/researcher/apple-research/.venv/bin/python -B research/dart/target_driver_check.py --phase page-shift --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" --source-root "$P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd" --fixture "$Q/dart-community-code/software-translation-checkpoint.json" --output "$Q/dart-target-driver"
```
