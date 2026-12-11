# Active IRQ accounting in the ANE timer

目标为同一 T8132 ANE payload，UUID
`ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。
`Q/ane-mmu-runtime-timer-accounting/checks.json` 已通过 **11组、23次新函数
调用、3068条原字**。共享timer C发生改动，因此另用旧50个保存target
重比C；旧guest及主runtime guest执行均为0。

## 真实调用与字段

`94660` 保存DAIF、设置IRQ mask；原先IRQ未屏蔽，且文件feature bit2启用、
`50ab18`非零时，经timer vtable读adjusted timestamp，再重读active指针：

```text
946ac -> a52d0
 a52d4: object+20 = adjusted timestamp
 a52d8: count = object+38
 a52e4: object+38 = count + 1 (uint64 wrap)
 a52e8 -> a4a98(phase=1, require_started=0)
```

`946c4` 在需要恢复IRQ时，经相同timer读取结束adjusted timestamp：

```text
94700 -> a57ec -> a4b74
 a57f0: 重读50ab18，取本次object
 a4b74: 首读object+20，零值直接跳过累计
 a4b84: 第二次读取object+20
 a4b88: 50ab09 = 1
 a4b90: 读取object+28
 a4b98: object+28 += end - start (uint64 wrap)
 a4b9c: object+20 = 0
 a4ba0: 50ab09 = 0
94704 -> a4a98(phase=0, require_started=0)
94708: DAIF.I清除
```

| 字段 | 目标实际用途 |
| --- | --- |
| `50ab18` | 当前accounting对象指针 |
| `object+20` | 当前区间开始时的adjusted timestamp；0是空区间sentinel |
| `object+28` | 累计unsigned tick差 |
| `object+38` | 开始次数，64位回绕 |
| `50ab09` | 累计更新期间的字节indicator |

这些函数没有原子指令或互斥锁。新输入明确为**单PE、串行函数调用、对象
没有并发修改**；indicator被建模为实际有序写字节，没有扩展成并发锁。
两次start加载和active指针重读均保留，没有合并为缓存值。

## Trace helper的真实边界

`a4a98`读取实际feature bit4。启用后依次检查：

- `50acb1`：trace启用；0直接返回。
- `50acb6`：trace抑制；非零直接返回。
- `50acb5`：此前phase；与请求phase一致直接返回。

需要事件时，原函数再次调用IRQ-disable，读取实际timer，并读取
`50acc0`基准timestamp。随后`a4b28`发布phase，构造
`((elapsed & 0x0fffffff)<<4) | (phase ? 0xb : 3)`，在
**`a4b40 BL a4880`**暂停。`a4880`后的trace传输及MMIO输入尚未提供，
该服务没有被假返回。`require_started=1`分支按原字检查active对象的
开始字段；本批timer实际调用均传0。

## C连接和输入

`mmu_runtime_timer_accounting.h` 提供start/end/phase算法和严格service
table；`mmu_runtime_timer.c`内嵌其实现，原单文件编译命令和
`runtime_timer_reference` ABI保持兼容。旧`946ac/94700` external stop现
连接真实算法；返回后继续原timer的offset更新及IRQ恢复。

缺RAM、缺输出backing或缺下一counter时，仍由timer原strict回调保存准确
PC/地址/宽度及已经提交的状态。非零mapping base和未知vtable target仍
保留各自真实依赖。service table的缺输入和external回调必须终止当前
执行，例如使用父模型的longjmp，不能返回替代值。

新函数ABI给active对象独立64B软件backing，初始start/total/count明确列为
调用者输入，未使用字段为CC。对象地址`5e0000`、active指针、trace controls
和indicator都是此独立组件的显式软件参数。没有复制旧对象或主Bus RAM。
每组先在同一新对象上执行真实timer初始化，再执行set-time/accounting。
频率48,000,001Hz与全部有限counter样本均是新软件输入，未声称原生值。

## 结果及恢复资产

新原字executor复用此前有限函数执行器；把已知`946ac/94700`从外部停点
改为进入新绑定原字，并添加trace服务停点。目标指令字保持原样。
`SwitchState`仍提供精确DAIF/CNTPCT语义。

所有target先落盘，再运行独立C。对照全部nonstack RAM、有序写字节、
正常返回X0、strict PC/缺项、DAIF和hardware读取次数。正常返回另检查
callee-saved GPR与SP。每次调用保存完整初始/最终Frame、RAM和trace。

覆盖范围包含两个连续active区间、tick/count/total回绕、start0 sentinel、
trace抑制、进入/退出IRQ时的trace事件边界，以及count、累计字段、update
indicator、trace-control缺失和counter耗尽。

两个连续区间的样本实际得到累计 **1915→2905**、count **7→8**，每次
正常结束start清零且DAIF恢复。timer set-time修改adjusted timestamp，
accounting使用的也是adjusted timestamp，因此忠实保留这个时间变化。
回绕例得到total **12**、count **0**。start0例累计值保持 **7**。
退出IRQ后的trace例先完成累计 **20** 并清start，再携事件 **0x283** 停于
`a4b40`，此时DAIF仍屏蔽，等待真实trace服务。

结果在`<case>/<index>-target.json.gz`及相邻reference/checks文件；全局
`source.json`记录新增原字和字段，`experiment.json`记录全部输入假设。
缺累计字段的Frame准确停`a4b90`，indicator已为1、开始时间仍保留；
该暂停状态可以继续追真实输入，未提前清理活动区间。

```text
python -B research/ane_ap_notify/mmu_runtime_timer_accounting_check.py \
  --payload ../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload \
  --baseline ../../ane-mmu-runtime-timer \
  --output ../../ane-mmu-runtime-timer-accounting
```
