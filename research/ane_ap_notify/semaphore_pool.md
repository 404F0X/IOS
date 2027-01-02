# 独立 semaphore pool → 原 region/class caller

同一 `ane-resource-pool-thread` cold Bus上新增semaphore资源；父级1184/513/476683条均未重播。
目标固件UUID=`ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。
本轮主链 **927817条**、新实际调用的strict allocator/base probes **61条**，合计 **927878条PASS**。

## 完整真实生产与消费

`508760` 的真实发布者是 `34b4c STR X19,[X8,#760]`。
实际factory为 `34bf8→34abc`；实际cfg caller在 `1dc88` 已调用mutex producer后，
`1dc8c`检查cfg+70，`1dc98`请求0x58B pool，`1dc9c LDR X3,[X19,#e0]`供count，
`1dcac BL34bf8`构造pool。

count确为 **2028 (0x7ec)**，来自同Bus此前已执行的cfg原字写者：
`1cb78 LDR Q1,b02d0 /1cb98 STP Q0,Q1,[cfg,d0]`。
Q1目标原始16B=`ec070000000000000004000000000000`，low64写cfg+e0=2028。
本轮直接消费既有字段，没有重跑cfg constructor或填count。

原 `34abc` 完整体执行：真实 `343dc` wrapper、vptr=`d5048`、`34478` queue/逐对象分配/清零，
然后2028次queue出入轮转、真实 `34b20 BL9a978→a560c` 初始化每个8B semaphore，最后发布global。

| 已生产内容 | 值 |
|---|---|
| semaphore pool / vptr | `7c400000` / `d5048` |
| queue / buffer | `7c400060` / `7c400090` |
| count / capacity / payload / stride | 2028 / 2029 / 8 / 9 |
| buffer申请 | 18261B |
| 初始化后reader/writer/available | 2028 / 4056 / 2028 |
| 两次实际消费后 | 2030 / 4056 / 2026 |

恢复原暂停 `87584` Frame时，class/region两个mutex保持原持锁状态。

1. 原region consumer取得第一个真实semaphore=`7c4047f0`，写 `509d08`；
   `875c0`真实写count25到 `509d10`，`875c4`解锁region mutex，返回handle0到 `85014`。
2. 原class caller写首handle0，再以真实count0调用 `8738c`。它取得第二个semaphore=`7c404800`，
   写 `509d20`，count0写 `509d28`，解锁并返回handle1；class caller发布第二个handle。
3. 原 `8506c..850b0` 计算并请求 `(25+1)*16=416B` backing，target memset清零它。
   `850b8`真实写class slot0 ready=1，`850c0`解锁class mutex，`84df0`完整返回slot index0，
   PC到实际caller的 **`8570c`**。

class slot0字段：mutex=`7c102500`；两个region handles=0/1；item_size=16，count=25，
backing=`7c40c6b0`（416B全由target清零）。class/region mutex owner均为0。
既有mutex资源池仍是reader/writer=`1029/2048`、available1019、allocated5，本轮未重建或重置。

## 来源ABI与保留边界

- 全部新路径在 `experiment.json` 先记录假设/输入/判据。
- 恢复同一父Bus，只增加fresh CC raw arena `7c400000..7c43ffff` 和独立调用stack。
  `508760`仅给CC写backing，由真实publisher写入pool；没有预填vptr、queue/count、元素或ready结果。
- 沿用父级明确的allocation-return服务：`940b4`、`93ac8`、`9f4a0`按真实请求返回互异raw backing；
  `323c4`采用opaque base receiver-return，实际wrapper和派生constructor继续执行。
  本轮共2032个raw allocation请求、35037B。class backing请求也在实际 `85074` 调用点提供有限raw返回。
- 每个新entry/request类型执行实际native probe并保存Frame：`940cc/93ae0` 缺methodheap `50a408`，
  runtime buffer路径 `9f328` 缺canary `d9cb0`。probe使用当前Bus的单独快照，写入不返回功能分支。
  native map只复用代码，不导入旧RAM。
- cfg caller执行到 `1dcb0`，完整semaphore factory和global发布已返回；接下来的cfg+78仍是未生产的raw CC字段。
  不能把它当有效next-pool状态。cfg+70 store尚未执行，Frame已单列保存。
- `8570c`是继承的真实 `85700` call-site ABI返回点，外层factory receiver尚未构造；X19仍为上游opaque值。
  没有继续执行外层 `85714` 字段发布。
- 软件RTKit thread/DAIF80、完整native scheduler/constructor的未完成边界保持父级来源。

## 检查与恢复

新目标C与Unicorn比较全部GPR/SIMD/SP/PC/NZCV、全部本组件RAM和有序写字节。
复用独立 `resource_pool.c` ring模型，仅以本轮新count2028及removed0/2输入运行；
完整18261B（含stale payload）、reader/writer、flags/资源守恒均一致。
实际 `9a978`/`a5614`初始化入口各2028次，`34b4c`发布一次。

- `checkpoint.json`：完成class slot caller的 `8570c` Frame、全部RAM；另存pending cfg caller Frame。
- `native-semaphore-boundary.json.gz`：原 `87584` 缺global的父Frame，复制保存，无guest重播。
- `native-*.json.gz`：本轮新分配调用的strict Frames；历史native调度器/线程Frame仍引用父目录。
- 各阶段 `*-target.json.gz`：初始Frame/RAM、最终Frame/RAM、完整访问/写序列。
  同名 `*.json.gz`含原字对照，`*-pcs.gz`保存实际PC序列。
- `services.json`：逐调用entry/request/LR/result及有限服务标签。
- `source.json`、`map/`：原字/常量来源及可读C。
- `restore-check.json`：恢复595754B和 `8570c` Frame通过，无guest重播。

```python
from pathlib import Path
from semaphore_pool import restore_checkpoint
saved,bus,arch,frame,engine = restore_checkpoint(
    Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
    Path('../recovered-artifacts'),Path('../../ane-semaphore-pool'))
# 同Bus：class slot0 ready，region handles0/1，semaphore余2026，mutex余1019。
# 已有有限分配对象保留各自来源；后续可在此Bus接native heap producer再做新分配。
```

下一依赖是外层factory receiver生命周期与cfg+78等剩余字段；完整native allocator/调度输入仍由strict Frames保留。
