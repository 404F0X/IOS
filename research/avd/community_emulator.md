# AVD 社区原仿真器接入目标固件

实际调用 `eiln/avd` 的原 `AVDEmulator.__init__/start/map_mmio/set_mmio_map/hook_code`，
在现成 WSL Unicorn 2.1.4 上执行两份 T8132 目标 Thumb 固件。两条独立 reset 路径合计
**34,665 条指令**，各自完成 BSS 清零、写入 SRAM 启动日志，并停在目标原字的首个 WFI。
这是离线固件 reset 执行；最终运行态 revision 仍等待已有 accessor／MMIO 生命周期。

原源码固定为 [`e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270`](https://github.com/eiln/avd/tree/e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270)，
原文件及 MIT LICENSE 保存于 P 的
`sources/eiln-avd-e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270/`。
`source.json` 记录来源及每个文件摘要，适配器另固定原 `avd_emu.py` SHA256。
上游 README 的测试机器是 J293AP。

## 本次实际结果

输入为 P 的 `firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`。
复用已恢复 selector 的静态 factory 路由，只读取两个已建立边界的范围；没有重扫固件。
CLI 对这两份固件的完整摘要作精确匹配。

| 最终 revision 条件 | 固件文件范围 | reset / 初始 SP | 执行指令 | 停止 PC | MMIO 写请求 |
|---|---|---|---:|---|---:|
| 0x198 | 0x1bb2a0 + 0xd770 | 0x261 / 0x10010000 | 15,672 | 0x454 WFI | 60 |
| 0x1a0 | 0x1a3a40 + 0xe9e8 | 0x275 / 0x10012000 | 18,993 | 0x47c WFI | 64 |
| 0x1a1 | 与 0x1a0 同一份固件 | 同上 | 复用代码与输入身份 | 未另行运行 | — |

两份原字 startup 分别在进入 main 前清零 `[0x1000a9c4,0x1000bdf4)`、
`[0x1000dcc0,0x1000f540)`，随后实际生产 SRAM 开头的 `MainbootFwVn`。
在 WFI 前，两条路径最后都向 `0x50010010` 写 `0x22`，向 `0x50010090` 写 `1`。
这 124 次是固件执行发出的写请求；下一步需要相应的设备状态与中断事件。

## 适配内容与准确边界

`community_emulator.py` 从目标向量读取 reset/SP，并由 Capstone 检查目标 startup
指令形状、成对 MOVW/MOVT 操作数、完整镜像长度及 BSS 范围。
原模拟器固定映射 64KiB SRAM；0x1a0/0x1a1 目标 SP 给出 0x10012000，适配器把
本地 RAM 映射扩展到该向量给出的上界。该区间是本次有限固件模型。

原 `start()` 被实际调用；`set_mmio_defaults()` 覆盖为无预填输入，原 J293 DMA
配置、计数器和完成位不会进入目标模型。SRAM／ROM 未初始化读取、未映射访问以及
硬件寄存器读取均停止；检查记录了缺失读取停在该 LDR，目标寄存器未消费默认零。
写操作按顺序保存。仅架构 VTOR 写继续调用原仿真器的同名处理；硬件副作用等待模型。
遇到实际 `30bf` 原字时在执行 WFI 前保存寄存器、RAM、有效字节集合和完整指令流。

原 `doorbell_ring()` 固定跳到 `0x619d`，原 IRQ 返回使用 `0x2b2+1`。
这两处均不能用于本目标。新增 `vector_entry()` 按 Cortex-M 外部 IRQ 的
`VTOR + 4*(16+irq)` 读取目标原向量，得到下表，尚未投递异常：

| revision | IRQ1 | IRQ2 | IRQ4 | IRQ5 |
|---|---|---|---|---|
| 0x198 | 0x9031 | 0x9941 | 0x2bd | 0x993f |
| 0x1a0/0x1a1 | 0x9b09 | 0xa403 | 0x2d1 | 0xa401 |

两份 IRQ4 实际指向默认 WFI 循环。接下来的真实依赖是目标 mailbox 的命令生产者、
已发布共享内存及 IRQ 路由／异常帧；之后才能运行目标 handler 和提取真实 codec FIFO。
当前 descriptor／mapper 的暂停状态没有被补值，运行态最终 revision 没有被选定。

## 复用与检查

在 R 根目录、现成 WSL 环境执行（以下路径是 WSL 的 Q/P）：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/avd/community_emulator.py \
  --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload \
  --source ../recovered-artifacts/sources/eiln-avd-e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270 \
  --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/avd-community-code
```

本轮 reset 只运行一次；新增 guard 的后续直接检查消费保存的原字 trace，未重跑 reset。
`community_emulator_check.py` 的 **10 组 PASS** 包括两份原字 trace／WFI／日志／写序列、
六个单条目标 LDR 的缺失输入停止检查和两份固件篡改拒绝。LDR 测试使用明确诊断寄存器，
与真实 reset 结果分别标记。

```sh
/home/researcher/apple-research/.venv/bin/python -B research/avd/community_emulator_check.py \
  --source ../recovered-artifacts/sources/eiln-avd-e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270 \
  --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/avd-community-code
```

结果在 Q 的 `avd-community-code/{results,checks,entry-adaptation}.json`。
每份 `revision-*/` 保存实际固件输入、`trace.jsonl`、`ram.bin`、`initialized.json`
及停止 Frame。保存的 reset Frame 含 R0–R12/SP/LR/PC/XPSR；后续 CLI 还会导出
M-class 的 MSP/PSP/CONTROL/PRIMASK/BASEPRI/FAULTMASK。
