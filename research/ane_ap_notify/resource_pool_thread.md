# RTKit thread producer 与 mutex/slot 消费

在 `ane-resource-pool-client` 的同一新cold Bus上继续，父级513条和pool构造均未重播。
新增 **1184条目标原指令 PASS**；原字Unicorn比较全部GPR/SIMD/SP/PC/NZCV、全部RAM及有序写字节。
独立C验证本轮mutex状态转移，复用既有C pop模型只检查新增的第四/第五次取用，完整9225B ring一致。

## 真实 current-thread 写者

对目标固件 `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` 的 `__TEXT` 做PC相对地址绑定，
`current-thread-xrefs.json` 保存结果。两个直接写者是：

- `94884 STR X10,[X20,#e28]`：`947ec` ready selector，从 `50a5a8` mask和
  `50a5b8+priority*16` ready head选择线程，`94874`先读selected+48 context，再写 `d9e28`；
  后续 `948ac/948bc` 设置TPIDRRO_EL0/CONTEXTIDR_EL1。
- `9b584 STR X19,[X23,#e28]`：`9b224`线程构造的first-thread发布分支。
  `9b550 ADRP X23,d9000`，`9b57c/580`判前线程为空后发布新record。
  原始 `d9e28` DATA initializer确为4（bootstrap sentinel）。

原生 `947ec` producer实际执行16条，在 `9466c MRS DAIF` 停止，原始架构/调度输入仍缺失。
`native-selector-current-thread-producer-boundary.json.gz` 保存完整Frame/RAM。
父级 `9bae4→d9e28` 原生Frame复制到 `native-current-thread-boundary.json.gz`，没有重跑。

## 软件RTKit record功能分支

这是明确的软件RTKit first-thread组件，不采用AP线程，也没有设备实测线程值。

- fresh raw record=`7c300000`，尺寸0xb0来自真实 `9b258` allocator参数。
  真实 `9b280..9b290` 清零record，完整native constructor的stack/context/ready/accounting仍待上游。
- 复用 `nid_producer.py` 既有有限RTKit registry规则：两个空entry的fresh backing=`7c301000`、
  capacity=2、单独fresh registry mutex。这里只复用规则和代码，没有其他Bus RAM。
- 在明确postallocation/registration入口 `9b3e0` 执行真实registry lock、扫描、
  `9b468` entry发布、`9b46c` ID发布和registry unlock。自然选中entry0，实际thread ID=0。
- 在明确post-runtime-callback-registration ABI下执行真实 `9b550` page producer及
  `9b57c/580/584`，将 `d9e28` 从目标cold initializer4发布为 `7c300000`。
  runtime callback登记本体未执行；不把这段称为完整native线程构造。
- ID lookup临界区使用显式软件DAIF=0x80，沿用目标现有RTKit IRQ-mask规则；
  DC ZVA=64和serial CAS规则沿用父级。原生selector Frame在提供该软件IRQ ABI之前已保存。

## 实际 lock/unlock 与消费者

父级暂停的 `9bae4` 现在真实读取上面发布的current thread，并在原mutex `7c1024e0` 上执行CAS。
`87088/86ff8` 经真实current-thread ID lookup、registry、owner检查与LDADD/CAS完成：

| 新行为 | owner | recursion |
|---|---|---:|
| 原consumer acquire | `7c300000` | 0 |
| 同线程recursive acquire | `7c300000` | 1 |
| recursive unlock | `7c300000` | 0 |
| final unlock | 0 | 0 |
| 实际reacquire | `7c300000` | 0 |

这些interposed方法调用使用独立本组件stack。在进入原 `84e20` 受保护slot操作前，
已由真实reacquire恢复owner；原caller继续时保持正确持锁状态。

原 `84df0` 随后真实选中class slot0，清其0x38B结构，由 `84fcc→86f48` 取得第四个mutex，
`84ff0` 发布 `5088e0=7c102500`。`8500c/85010` 把真实参数25交给region消费者 `8738c`。
它在 `873b4` 缺 `509cf8` region初始化guard，完整Frame保留。

该依赖的真实producer为 `870f8..8719c`：先保存 `8711c→509cf8` native guard Frame，
再给独立cold region组件提供S_ZEROFILL guard0及CC写backing，实际 `87158` 清0x600B region表，
`8715c→86f48` 取第五个mutex，`87168` 发布 `509d00=7c102520`，`8718c` 写guard1并完整返回。

恢复原region消费者后，它真实锁住region mutex、选slot0、`87580`写reservation flag
`509d18=1`，随后 **`87584 LDR X0,[508760]` 缺独立semaphore resource pool**。
请求count仍在X19=25；`509d08` semaphore pointer和 `509d10` count尚未发布。
class/region两个mutex当前均由软件record `7c300000` 持有，供这条暂停链正常继续。

mutex库存最终reader/writer=`1029/2048`，available=1019、allocated=5、total=1024；高水位=5。
没有给semaphore池、payload backing或native allocator返回补值。

## 可继续现场

- `checkpoint.json`：最终 `87584 / error1 / detail508760`，完整Frame/RAM、软件架构ABI、源父链。
- `source.json`、`map/`：所有新原字绑定与可读C。
- 所有 `*-target.json.gz`：阶段初始Frame/RAM、最终Frame/RAM、完整访问和有序写；
  同名 `*.json.gz` 附原字对照，`*-pcs.gz` 保存实际PC序列。
- `new-resource-model.json`：只对parent reader1027后的两个新pop运行C，返回第四/第五个mutex，9225B一致。
- `restore-check.json`：恢复268066B及 `87584` Frame通过，无guest重播。

```python
from pathlib import Path
from resource_pool_thread import restore_checkpoint
saved,bus,arch,frame,engine = restore_checkpoint(
    Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
    Path('../recovered-artifacts'),Path('../../ane-resource-pool-thread'))
# 当前class和region mutex仍由7c300000持有。
# 实际生产semaphore池后，清frame.error/detail并继续同一个Frame。
```

下一依赖是独立 `508760` semaphore资源池的真实producer。原生调度器路径仍缺DAIF/ready/context，
完整native线程构造仍缺allocator、stack/context、runtime callback、ready/accounting生命周期。
