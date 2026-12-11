# Cold resource-pool 的真实 class 客户端

从 `Q/ane-resource-pool/checkpoint.json` 恢复同一个新 cold Bus，通过
`resource_pool.restore_checkpoint` 直接接着执行；原476683条输入未重播。
本轮 **513条新目标原指令 PASS**，独立C验证新增的一次出队转移，Unicorn比较全部
GPR/SIMD/SP/PC/NZCV、全部本组件RAM和有序写字节。

## 实际连接和结果

`runtime_singleton.py` 的 `84c9c` class-pool initializer 是旧 `5088d0=-1` 的真实写者。
它在 `84d08` 调用 `86f48`，由实际 `86f64 LDR X0,[508758]` 取已经生产的 pool，
经 `86f68 BL34a70` 消费第三个真实 mutex，然后 `84d14` 把返回值发布到 `5088d0`。
这条路径使用全局pool，不读取未完成cfg的其余字段。

- 真实第三个mutex=`7c1024e0`；原来两个已分配mutex保持在cfg+40/+48。
- queue reader/writer=`1027/2048`，available=1021、allocated=3、total=1024；pool+4c高水位=3。
- `84d04` 的真实memset清空全部 `5088d8..5096d7`（0xe00字节），
  `84d38` 写class guard=1；完整initializer返回，W0=1。
- 随后执行真实caller三条指令 `85700 MOV W0,#16 /85704 MOV W1,#25 /85708 BL84df0`。
  `84e14` 真实读取已发布mutex，经 `84e1c BL87088 ->9baa8` 进入mutex lock。
  保存的原生Frame在 `9bae4 LDR X8,[d9e28]` 缺current-thread输入：X0=X19=`7c1024e0`。
  当前mutex24B仍全零；lock CAS尚未执行。

该caller是 `85698..85798` factory 中第二个class allocation调用点。这里采用明确的call-site ABI：
执行其真实常量参数生成与调用；更外层factory receiver/构造状态仍在上游，返回后的 `85714` 字段发布尚未执行。

## 输入ABI及保留边界

实验先记录在 `Q/ane-resource-pool-client/experiment.json`。

1. 原生 `84cb8` 首读 `5088c8` 先严格停下，保留完整Frame/RAM。
   然后单独声明 `COLD_CLASS_POOL_FIRST_USE`，仅该guard取目标 `__DATA,__zerofill` 初值0。
   `5088d0` 和class slots仅提供CC原始写backing，所有结果指针/slot零值由原指令写入。
2. 大块memset在真实 `93588 DC ZVA,X3` 首次保留缺架构输入Frame，
   再沿用 `ane_worker.machine.WorkerState.operation` 的显式64B软件粒度及
   `runtime_heap_boot.original` 的既有oracle body。目标自身 `93570/74/7c/8c/90`
   也按64B对齐/步进；没有读取或声称实机DCZID。所有其他架构输入仍缺失即停。
3. 全链不提供current-thread指针、thread registry、heap、scheduler或MMIO值。
   父级native base/allocator停点仍通过原resource_pool目录引用。

独立 `resource_pool_client.c` 以已接受checkpoint的原queue字节、capacity、reader/writer为输入，
计算新增一次pop，比较全部9225B buffer、返回mutex及新reader；没有重建或预填库存。

| 新阶段 | 新原指令数 | 结果 |
|---|---:|---|
| native-class-pool-guard-stop | 7 | `84cb8→5088c8` |
| native-class-slot-zero-DC-ZVA-stop | 45 | `93588→DC ZVA` |
| actual-class-pool-third-mutex-and-publication | 435 | 完整返回 `7c210000` |
| actual-factory-consumer-to-current-thread-boundary | 26 | `9bae4→d9e28` |

## 产物与恢复

- `checks.json`：513条与新库存/发布/消费者结果。
- `checkpoint.json`：`9bae4` 当前Frame、全部RAM、新map及父级来源。
- `retained_class_initializer_return_frame`：已完成initializer返回Frame。
- 各阶段 `*-target.json.gz`：初始Frame/RAM、最终Frame/RAM、完整访问和写序列；
  `*.json.gz` 附Unicorn对照，`*-pcs.gz` 保存实际PC序列。
- `source.json`、`map/`：所有原字绑定和可读C。

```python
from pathlib import Path
from resource_pool_client import restore_checkpoint
saved,bus,arch,frame,engine = restore_checkpoint(
    Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
    Path('../recovered-artifacts'),Path('../../ane-resource-pool-client'))
# frame.pc=9bae4 / error=1 / detail=d9e28；X0=7c1024e0。
# 提供有来源的native current-thread生产结果后，清error/detail并继续同一个Frame。
```

下一依赖是 `d9e28` 的native current-thread/调度生产者。完整lock/unlock及后续class slot allocation
还需要thread registry、enclosing factory receiver和native heap生命周期。
