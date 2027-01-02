# DART ops 选择与目标寄存器写入

新增 **10 项 PASS、201 次目标原字访问、42 次原指令存储事件**。21G93 AppleT8110DART 的真实 getter 选择 `7a65ad0`，其 `ops+0x48` 为 `816b874`；此前两个静态候选均以 `0x12` 拒绝 opcode `0x8111`。另在已有目标 SPTM 中执行真正的 TCR/TTBR 存储，再由完整原生寄存器比较方法消费同一软件 Bus 上的产出。结果在 `Q/dart-target-registers/checks.json`。

实验输入统一标为 `software_method_ABI`。这里的 Bus 是独立函数实验内存，保存地址、来源、寄存器 Frame 和原写序列。原 DMA/allocator Bus 的写入次数为 0。

## 镜像与 ops 生产者

KC 为 `P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`。AppleT8110DART UUID `ec3a12dd-ca1a-3a5d-b1fd-127c70ca57b9`；kernel UUID `54435f5f-1fb9-373a-9fef-d4640a2c54fb`。以下内核 PC 前缀为 `fffffe000`，SPTM PC 前缀为 `fffffff0270`，均未 slide。

1. 驱动 `964abe8 BL 816b864`，完整 getter 的四条原字返回 `7a65ad0`。调用者读取 `[driver+0xc30]` 为第二参数，以 `SP+0x20` 为 metadata，`W3=0x928`，`driver+0xc50` 为输出槽，调用 `814b960`。
2. 原初始化器在 `814b9b8` 对 `ops+0x20` 执行认证构造调用；静态 fixup 指向 `816d998`，认证 modifier 为 `0x7813`。执行保留在此停点，见 `constructor-auth-frame.json`。
3. 显式的“构造成功后返回位置”软件 ABI 另进入 `814b9c4..814b9d8`。真实 `STR` 将 ops 写入 `[context]`、来源字段写入 `[context+8]`、context 写入 `[driver+0xc50]`。构造器本身仍为依赖。
4. 原请求生产者 `9651308..9651330` 对 command+0x10 的两个 u32 执行 `REV64`，写入请求，再以 opcode `0x8111`、长度8调用 `814bbf8`。原包装器从 `[context]` 取得 ops，在 `814bc40 BRAA` 处保留 Frame；modifier 为 `0x5070`。
5. 单独以显式回调 ABI 进入原 `816b874`，复用刚产生的请求。软件样例 revision=0x201、句柄7及请求字段11/0x44 实际经 `816b95c → 8727654` 生成 `X16=0x300000009`、`X0=7/X1=11/X2=0x44`，本轮停在 `fffffe000a8c8cc4`。后续完整接收端已确认 X1 是 DART instance index、X2 是单bit ERROR清除掩码；该旧样例不满足目标实例/单bit约束，旧 SID/count 解释已更正。见 `protected-request-frame.json` 和 [后续接收端](context_handoff.md)。

`actual-getter-table.json` 保存 getter 所指表的原始 fixup，`+0x48 → 816b874`。表中值是镜像元数据；运行期构造、签名认证和当前设备选择仍停在真实边界。原候选 `816ec8c`、`816f05c` 的完整方法已分别执行并返回 `0x12`，它们不是此请求的接收器。

## 真正的 TCR/TTBR 写入

继续分析的是已有 `P/firmware/sptm.t8132.release.im4p.payload`，UUID `d7b130b0-aa5f-3650-9f39-44c9a423826e`，所属归档为21G101。其独立镜像身份见 `image-receipt.json`。KC21G93→该 SPTM 的保护域切换仍缺实际 backing；这两个函数实验分别标记来源。

SPTM class3 分派入口 `8f034` 使用静态表 `58ab8`。request9 指向 `7c190`，属于上述请求；实际寄存器初始化器为 request5 的 `7dba4`。`sptm-class3.json` 记录的是静态认证 fixup 元数据。初始化器的原字保存在 `SPTM-register-initializer-words.json/.asm`，本轮执行其中 `7e06c..7e150` 有限组件。

该组件的软件方法 ABI：X0 指向含 MMIO **CPU VA** 的槽；X10=SPTM private child；X19=SPTM IOMMU object；W20=instance；W21=SID；X26 指向 instance 数；FP-0x5c 的显式输入为0，选择写入分支。物理地址与 MMIO CPU VA 分开保存。

| 实际原字 | 数据来源与真实产出 | 固定 m1n1 对照 |
|---|---|---|
| `7e090 LDR W10,[X10,#0x18]`；`7e0a0 6a0100b9 STR W10,[X11]` | private child+0x18 → MMIO VA+0x1000+SID×4；实际写入9 | `R_TCR.TRANSLATE_ENABLE=0`、`FOUR_LEVELS=3`，值9一致 |
| `7e06c LDR X13,[X10]`；`LSR #8`、`AND #0x3ffffffc`、`BFXIL #0,#1`；`7e0d4 490100b9 STR W9,[X10]` | root PTE=0x90000001 → TTBR=0x900001，写 MMIO VA+0x1400+SID×4 | `PTE.OFFSET=37:10`、`R_TTBR.ADDR=29:2`、VALID bit0；16KiB 根 PA=0x900000000 |

对照直接使用 pin `1c6e5d8914628250709350418546f6bdc426f8cd` 的 `proxyclient/m1n1/hw/dart8110.py` 原 `PTE/R_TCR/R_TTBR` 类型，通过现有 `community.OriginalSource` 加载。root PTE 与 private child flags 是显式软件输入，两个寄存器值由上表原指令生产。

首次运行在 TCR 已写入后，真实 `7e0a8 MRS s3_6_c15_c11_1` 缺架构输入停止，TTBR 仍为0xcccccccc。`SPTM-missing-CPU-frame.json` 可序列化恢复；补充明确的 CPU-frame 软件 ABI 后从同一 PC 继续，执行 TTBR 写入，到 `7e150` 停止。CPU feature bit36=0 是 CPU ABI 输入。原代码的 `DSB SY` 参与执行。

随后完整执行原 SPTM 方法 `7edfc..7ee94` 两次，以 X0=同一 IOMMU object、W1=instance、W2=寄存器偏移、W3=比较值，实际读取并验证刚生产的 TCR/TTBR。两次均返回。`store-sequence.json`、`execution.json`、`final-frame.json` 保存写入、消费者与最终内存，`source-words.json` 保存执行所用原字。

## 剩余依赖

kernel context 的 child 指针位于 `+0x170`、层级 flags 位于 child+0x14；SPTM 对象使用 `+0x168` 和 child+0x18。[后续原字执行](context_handoff.md)已接通两端实际生产者：同一 aperture 页范围分别生成 bit3，无整字复制；原 SPTM allocator/backing writer 又在同 Bus 发布 child/root 并产生 TCR/TTBR。该后续实验也补齐 gate 的 segment backing，原生切换停点推进到 `a8c8cdc GENTER`，仍需目标世界 bank/MMU/PAC、live registry 和 MMIO 输入。

归档21G93与21G101 DeviceTree 身份一致直接采信，待取得的是 live 运行配置。

## 本轮实际命令

在 WSL `Codex-AppleResearch`、用户 `researcher` 的既有 venv 执行，旧 target14项及社区11+1项执行数为0：

```bash
R=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS
P=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
cd "$R"
/home/researcher/apple-research/.venv/bin/python -B research/dart/target_registers_check.py --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" --sptm "$P/firmware/sptm.t8132.release.im4p.payload" --source-root "$P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd" --prior "$Q/dart-target-driver" --output "$Q/dart-target-registers"
```

`--prior` 为本实验 CLI 的预留参数，未读取旧检查或导入其内存。源码读取/静态定位工具为 `target_registers.py` 和 `target_registers_sptm.py`；新增执行与可恢复方法 ABI 为 `target_registers_check.py`。
