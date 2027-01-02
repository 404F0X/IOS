# Fresh ANE cold mutex resource pool

目标固件 `h16_ane_fw_leto_j7x.im4p.payload`，UUID
`ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。实验、服务 ABI 在执行前记录于
`Q/ane-resource-pool/experiment.json`。这是一条独立 fresh cold firmware Bus；旧耗尽 Bus 仍保留其 -1 传播现场。

## 已执行的完整行为

1. 以显式 post-base cfg 对象 ABI 执行 `1cb6c..1cbc8`，由真实
   `1cb84 MOV W8,#0x400 / 1cb88 DUP / 1cb98 STP` 生产 `cfg+d8=1024`，
   由 `1cbc0 STUR Q0` 生产 `cfg+68=0`。未执行的 cfg 构造后半段仍在 `1cbc8`。
2. 实际 lazy caller `1dedc` 通过 `1df00 LDR X3,[X19,#d8]` 取该 count，
   经 `1df10 BL34960 ->347dc` 构造真实 pool。`343dc` 外层和 `347fc` 之后完整体都执行；
   `34478` 创建 queue、逐个分配/清零 1024 个 24B 对象、入队；随后 `34840..34874`
   对每个元素真实出队、`9c330 ->a560c` 初始化 mutex、清 +8/+10 并重新入队。
   `34880` 发布 pool 到 `508758`，`1df14` 发布至 cfg+68。
3. 同一次 caller 的 `1df18/1df28` 两个真实 `34a70` 调用消费前两个元素，
   `1df1c/1df2c` 分别写 cfg+40/+48。queue reader/writer 从 1024/2048 变为
   1026/2048；库存 1022，已分配 2，合计 1024；pool+4c 高水位为 2。
4. caller 尾调用 `33098` 首次在 `330b0` 读取未提供的 `508728` 停止并保存完整原生 Frame/RAM。
   新的 cold callback-registry ABI 按同一真实 S_ZEROFILL section 提供 `508728..508747` 的冷启动存储后，
   实际 `33098..33108` 分配并初始化独立 48B registry，再真实发布 lock/unlock/context，
   最终返回原 caller LR `7c210000`，SP 恢复 `7c20ff00`。

主链 **476628** 条目标原指令，另有严格 allocator/base probes **55** 条，共 **476683** 条通过
原字 Unicorn 对照。核对全部 GPR/SIMD/SP/PC/NZCV、全部本组件 RAM 和有序写字节。
并发 CAS 在两个引擎中按单线程架构规则序列化；此路径没有 PAuth 指令或硬件架构服务。
独立 `resource_pool.c` 比较全部 9225B queue buffer，包括 stale payload、flag、reader/writer 和资源守恒。
mutex clear/initializer 入口各执行 1024 次，真实 pool publisher 执行一次。

| 已生产对象/字段 | 值 |
|---|---|
| cfg / count | `7c000000` / 1024 |
| pool / vptr | `7c100000` / `d5008` |
| queue / buffer | `7c100060` / `7c100090` |
| capacity / payload / cell stride | 1025 / 8 / 9 |
| cfg+40 / cfg+48 | `7c1024a0` / `7c1024c0` |
| callback registry / vptr | `7c10a4a0` / `d4eb8` |
| 508730 / 508738 / 508740 | `1e190` / `1e1c8` / `7c1024c0` |
| allocation-return 服务次数 / 请求字节总数 | 1028 / 33985 |

## 有限输入 ABI 与真实 native 缺口

- 全新 cfg、stack、arena 原始 backing 初值为 CC。allocator 服务只返回按真实请求大小分配的互异地址；
  queue capacity、count、slot 指针、ready flag、mutex、global publication 均由原指令写入。
- cfg 是 `1cb6c` post-base field-producer ABI，X0=cfg、X22=0（真实保存到 cfg+128）。
  保存完整 cfg constructor 之外的状态；这不是已完成的 boot cfg singleton。
- 冷启动 pool global `508758=0`、callback global 区间的来源是目标
  `__DATA,__zerofill`，地址 `4b8180`、大小 `53f50`、section flags=1。
  `d9ce8` 为目标原始 DATA initializer。其他 static/runtime globals 缺失即停。
- `323c4` 采用显式 base-constructor receiver-return 服务；实际 wrapper `343dc/347dc` 执行。
  原生 base probe 执行 21 条停在 `940cc` 读 `50a408`。base 其他未生产字段仍为 CC。
- `940b4(58/30)` 原生 probe 各 6 条停 `940cc` 读 methodheap `50a408`；
  `93ac8(18)` 执行 6 条停 `93ae0` 同一读取；`9f4a0(2409)` 执行 16 条停 `9f328`
  读 canary `d9cb0`。实际 native heap、runtime allocator 和 base lifecycle 仍待上游生产。
- callback registry 的 `+c` padding 保留 CC，其余列出的字段由真实 constructor 写入。
  callbacks 地址已发布，callbacks 本体尚未调用。

## 恢复 API 与产物

```python
# sys.path 添加 research/ane_ap_notify，运行于现成 WSL venv。
from pathlib import Path
from resource_pool import restore_checkpoint
saved, bus, arch, frame, engine = restore_checkpoint(
    Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
    Path('../recovered-artifacts'), Path('../../ane-resource-pool'))
# frame.pc=0x7c210000；同一 Bus 现有 1022 个 free mutex。
# 后续调用需显式设置新 caller Frame / LR / 参数，engine.run(boundary)。
# restore 不重播 constructor，后续 engine 不自动提供 allocation/base 服务。
```

恢复检查 `restore-check.json`：197168 字节、Frame/池/队列/回调数据一致，guest_reexecuted=false。
当前 Bus 可继续消费库存；需要 cfg 其他字段或 native allocator 时保留严格入口，不能把此 pool 替换进旧失败 Bus。

- `checkpoint.json`：已完整返回的 caller Frame、全部本组件 RAM、来源、服务清单及检查摘要。
- `services.json`：每次真实 call 的 entry/request/LR/result/有限服务标签。
- `*-target.json.gz`：每阶段初始 Frame/RAM、目标最终 Frame/RAM、完整访问/写序列。
- 同名前缀 `*.json.gz`：Unicorn 对照结果；`*-pcs.gz`：全部实际 PC 序列。
- `actual-lazy-caller-two-allocations.json.gz`：真实 `33098` tail-call 入口 Frame。
- `actual-lazy-tail-native-callback-registry-stop.json.gz`：严格 `330b0/508728` Frame。
- `native-*.json.gz`：各真实 allocator/base 的严格停点，probe RAM 不返回功能 Bus。
- `source.json`、`map/`、`native-map/`：原字绑定、section 来源及可读 C map。

运行仅新增路径：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/resource_pool.py
```

已完成阶段从本实验自己的 snapshot 恢复；新增 tail 的不同 cold-section 输入单独记录。
下一真实依赖是 native cfg/base/methodheap/canary/runtime allocator 生产，以及在此新 Bus 上连接后续消费者。
