# DART 配置字段、真实 GENTER 与 private child 发布

新增 **19项 PASS、359次目标原字访问、57次存储**，分13项主链、2项 DART/DAPF 数量投影和4项 AP metadata 续接。已通过的旧 target_registers10项/201次、target_driver14项和社区11+1项直接采信。结果分别为 `Q/dart-context-handoff/{checks,instance-count-checks,ap-metadata-checks}.json`。

关键结论：**opcode8111→class3/request9 处理 DART instance 的 ERROR 状态掩码；配置 bit3 由初始化器根据页范围独立生产。** 已接通原 AP 参数生产、kernel child bit3、SPTM private child 的真实 writer、根描述符发布和 TCR/TTBR 消费。原生世界切换在真实 GENTER 指令保留。

## 原字与函数 ABI

KC21G93：`P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`；AppleT8110DART UUID `ec3a12dd-ca1a-3a5d-b1fd-127c70ca57b9`，kernel UUID `54435f5f-1fb9-373a-9fef-d4640a2c54fb`。SPTM 为已有21G101镜像 `P/firmware/sptm.t8132.release.im4p.payload`，UUID `d7b130b0-aa5f-3650-9f39-44c9a423826e`。归档 DeviceTree 的21G93/21G101身份一致已采信；live 配置继续缺失。

以下 KC PC 省略 `fffffe000`，SPTM PC 省略 `fffffff0270`，均为未 slide VA。`HandoffMethods` 复用现有 `RegisterMethods` 和 `TargetMethods` 的严格内存/Unicorn接口，新增 `snapshot/restore/resume` 保留自己的 Frame、RAM来源、调用栈和架构输入。所有实验是明确的 `software_method_ABI`；PAC 入口/返回沿用既有函数 ABI 边界。

## 请求9的实际边界

`a8c8cc4` 位于 KC 可执行 segment 的 section 范围之外。`segment_read` 按 Mach-O 的真实 segment/file offset 读取原字，解决旧 section reader 的假缺代码停点。原包装器执行到 `7fc5358`，先在 `7fc5368 MRS TPIDR_EL1` 缺输入停；明确软件线程输入后，真实 `STR` 将 thread+0x1a8 的抢占计数写为1，再在 `7fc537c MRS GXF_STATUS` 停。

显式选择软件 nonguarded XNU EL1 source-world 值0后，原包装器抵达 **`fffffe000a8c8cdc`，原字 `20142000`（GENTER）**。保留 `X16=0x300000009`、`X0=7/X1=11/X2=0x44`。`native-GENTER-frame.json` 记录尚需的同CPU GXF配置/入口、SPTM SP/ASPSR/VBAR bank、共享 MMU_EL20/TTBR/SPRR 视图及原生 PAC/可执行映射；`GENTER_committed=false`。

另一个显式 SPTM decoder 方法 ABI 执行原 `8efc8` 的 class3/request9 分支，读取原始表 `58ab8+9*8`，得到静态 fixup `0x8010000000078190`，到原调用器 `602cc` 停。该值按镜像元数据指向 `7c190`；运行期 PAC 认证未替换为普通分支。

原 `7c190` 入口将 W1 与 context+0xa2c 的 **DART instance数** 比较，将 W2 掩码与 revision 对应的 mask 相与并要求 popcount=1。它读取 instance MMIO+0x100，再于 `7c264/7c290` 写同一寄存器。固定 m1n1 的 `proxyclient/m1n1/hw/dart8110.py:139` 将 +0x100 定义为 `ERROR/R_ERROR`。因此 X1=instance，X2=ERROR清除掩码；旧软件样例的11、0x44不是 SID/count 参数。

原入口在 `7c1b4` 缺 live instance registry 表 `58cc6` 暂停。显式 post-registry ABI 使用 instance0、单bit掩码4继续，在 **`7c20c LDR [mapped_CPU_VA+0x100]`** 缺真实 ERROR 值停，见 `request9-error-register-frame.json`。DART instance数按归档记录过滤为3，另有1个 DAPF；2项数量投影检查消费本轮自己的保存 Frame。

## 实际配置生产链

SPTM 的 DT lookup `83270/832b4→726a0` 分别取 `vm-size`、`vm-base`；原字符串见 `property-source-strings.json`。函数实验从明确的 parsed-property 返回 ABI 进入，原指令执行长度/范围验证、加法和页移位。AP 的 IORegistry/PAC 调用也以 parsed-property 返回位置作为软件 ABI 边界。

| 原始组件 | 实际生产/消费 |
|---|---|
| AP `964c034..964c0bc` | 消费归档 `vm-base=0x10000000000`、`vm-size=0x30000000000`，验证后产生 driver+0x9b4=起始页0x4000000、+0x9b8=页数0xc000000 |
| AP `964c948..964c95c` | 真实写 per-SID descriptor+0x24=起始页、+0x20=末页0x10000000 |
| kernel `816db80..816dbec` | 原 metadata 指针表+0x98 的显式组件 ABI 指向上述同 Bus descriptor，实际加载 W25/W26 |
| kernel `816de10..816de3c` | 原 `CMP end,#0x4400001` 选择 bit3，真实写 child+0x14=8 |
| SPTM `832c0..83320` | 独立消费同一归档 aperture，真实产生 private context+0xa14=起始页、+0xa10=末页 |
| SPTM完整方法 `85e0c..85f7c` | 真正分配并发布 private child、SID bitmap和 flags；`85ee0 281900b9 STR W8,[X9,#0x18]` 写9，条件是末页>0x4400000 |
| SPTM `85764..85788` | per-SID override 的实际 bit3 writer：`85780 BFI #3,#1`、`85784 091900b9 STR`，消费已生产 child+0x10，结果仍为9 |

两端阈值相同，SPTM flags 另外含 translate-enable bit0。配置关系是 **同一 aperture → 两个原初始化器分别产生 bit3**，无需把 kernel child+0x14 的整字复制到 private child+0x18。

SPTM完整分配方法最初在 `85e80` 缺全局 heap cursor `a53e8` 停，见 `native-private-heap-frame.json`。恢复本轮自己的 Frame 后，显式软件 heap ABI 提供 `a53e0=0x79000000`、cursor=0x20和零化库存，原代码产生 child=`0x79000020`、cursor=0x40、bitmap=1和flags=9。真实 allocator 分支 `85f64→8d674` 继续保留为原生依赖。

## 根 PA 到寄存器的同 Bus 连接

`input-provenance.json` 只读取旧通过实验 `816dd08` 的标量原写入值 `root_PTE=0x90000001`，解码出根PA=`0x900000000`；同时读取旧请求的参数寄存器。旧 RAM、原生寄存器或成功 Frame 均未移入本轮 Bus。

原 `85a34..85a80` 消费明确的软件 backing-record ABI，发布 record 到 private child+8；`85a68 BFI` 从上述PA产生根地址字段，`85a78 ORR #1; 85a7c STR` 真正产生 private root PTE=`0x90000001`。private child、flags、根描述符均由本轮原指令发布。

随后已有原 `7e06c..7e150` 在**同一保留 Bus**消费新 root/flags，`7e0a0` 实际写 **TCR=9**，`7e0d4` 实际写 **TTBR=0x900001**。明确的 CPU feature ABI 供架构读取；寄存器目的地是软件 MMIO CPU VA，原生 mapper/allocator Bus 写入次数为0。社区 pin `1c6e5d8914628250709350418546f6bdc426f8cd` 的原 `R_TTBR` 类型独立核对编码。

## 保存结果与下一输入

最终连续状态为 `ap-metadata-final-frame.json`，原字见 `ap-metadata-source-words.json`。13项主链的 `execution.json/store-sequence.json`、数量投影的 `instance-count-execution.json` 和 AP 续接的 `ap-metadata-execution.json/ap-metadata-stores.json` 分别保留完整原 Frame、读写顺序及RAM快照。

真正下一输入是 native GENTER 的目标世界/CPU bank/MMU 配置；SPTM侧还需要 live instance registry、heap/backing 初始化，以及实际 ERROR 寄存器输入。当前软件链的 metadata 指针数组、parsed-property 返回值与 backing record 均保留软件 ABI 标签；这些 native 生命周期继续接实际初始化调用。

实际运行环境为 `wsl -d Codex-AppleResearch -u researcher`，现成 `/home/researcher/apple-research/.venv/bin/python -B`。命令参数如下；首次无 `--phase` 跑13项，后续仅 `--phase instance-count` 跑2项、`--phase ap-metadata` 跑4项，前阶段检查数为0：

```bash
R=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS
P=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
cd "$R"
/home/researcher/apple-research/.venv/bin/python -B research/dart/context_handoff_check.py --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" --sptm "$P/firmware/sptm.t8132.release.im4p.payload" --source-root "$P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd" --prior-registers "$Q/dart-target-registers" --prior-driver "$Q/dart-target-driver" --dt-binding "$Q/dart-community-code/target-binding.json" --output "$Q/dart-context-handoff"
```
