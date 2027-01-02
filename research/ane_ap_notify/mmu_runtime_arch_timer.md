# Architectural timer initialization and real IRQ-call ABI

目标为T8132 ANE，UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。
本模块实现 **`94358 command1`**，接收实际31-GPR方法入口；已有timer和
accounting文件保持各自范围。实际receiver是 **`DA328`**，文件vptr为
**`CDB58`**。

## 实际初始化算法

1. `94394 MRS X2,CNTFRQ_EL0`读取显式硬件接口。
2. `a58c8..a58d8`从当前对象vtable取自己的command方法，实际以
   `[receiver,3d,frequency,0]`调用。目标`94358 command3d`将频率低32位写
   `+2c`；可整除1,000,000时将商写`+30`，否则写0。写者分别为
   `9445c`及`9446c/94480`。这与另一counter类的`+20/+58`布局不同。
3. `943ac MSR CNTP_CTL_EL0,X8`发出禁用事件，前条指令已令X8=0。
4. `943b0 DSB SY`经调用者的真实completion-domain接口完成。
5. 读取`D9F70`控制器当前vtable和receiver的`+20/+24`，进入真实IRQ方法。

当前`DA328+20=0`，`+24=70000`，所以走单IRQ路径：

| call PC | 目标 | 已定义参数 | 返回点 |
| --- | --- | --- | --- |
| `94498` | vtable+38=`97784` | `D9F70,70000,94600,DA328` | `9449c` |
| `944b0` | vtable+28=`976b8` | `D9F70,读取的+24,1` | `944b4` |

`+20`非零时，真实顺序为：用`+24`注册`945d8`回调，vtable+48应用
`200`属性，vtable+28启用该IRQ，再用`+20`注册`94600`回调并启用。
每次调用后按原字重新读取对象字段和vtable。IRQ方法的W0返回值在该
初始化调用者中没有被检查，最终`944b4`返回0；自身command3d的错误返回
则由`943a4`检查并直接向原caller返回。

IRQ回调正文`945d8/94600`及后续硬件timer program/query方法不在本批C范围。
静态绑定确认`94600`先写CNTP_CTL=0，再按`+20`选择IRQ disable或回调。

## 可组合接口

`mmu_runtime_arch_timer.h`：

```c
runtime_arch_timer_reference(registers, read, write, architecture,
                             action, invoke, opaque, result);
```

RAM和CNTFRQ复用已有timer回调类型，硬件输入没有默认值。action的kind1是
CNTP_CTL写0，kind2是DSB SY；回调返回1才表示这个事件已经由调用者接受。
缺事件保留当前PC和已经提交的频率字段。

invoke收到`arch_timer_call`：原call PC、真实target、4个参数、已定义参数
mask和原return PC。注册方法mask为`f`；属性/enable方法mask为`7`。
后者X3属于callee-clobbered寄存器，没有伪称它仍是旧receiver。
invoke只在执行真实callee并返回时给`returned=1`；暂停时携带
value/stop/missing/width/status/returned，外层保留精确内部stop，同时
`result.status=ARCH_TIMER_PENDING_CALLEE`。默认无invoke准确停在callee入口。

真实登记/enable实现由`mmu_runtime_irq_registration.*`提供，组合checker
归该模块维护：`mmu_runtime_irq_registration_check.py --timer-chain`。
本模块没有回放callee返回或写入，也没有给未知IRQ方法假成功。

## 已运行的结果

`Q/ane-mmu-runtime-arch-timer/checks.json` 为
**`PASS_ARCH_TIMER_COMMAND1_PREFIX`**。

首先消费主same-reset保存的
`actual-finite-device-caller-6-code-94358.json.gz`，C从该文件的实际
initial Frame/RAM/architecture开始：

- 两次nonstack写及全部 **6,348,464B nonstack RAM** 对照通过。
- 频率 **48,000,000Hz** 的来源是root明确CLI软件输入，C没有推定机型频率。
- `94394`频率读取、`943ac`控制写和`943b0`真实
  `Domain.dsb('sy')`的顺序、架构bank及完整translation-domain匹配。
- 原参数`[D9F70,70000,94600,DA328]`、callsite`94498`和return`9449c`
  匹配实际暂停的`97784` Frame。
- 该scope含72次缓存原取指；新guest/Unicorn均为0。

另执行 **7个全新有限函数ABI / 392条原字**，逐次先保存完整target
Frame/RAM/写入/事件，再运行独立C。覆盖单/双IRQ的第一个真实注册调用、
非整数MHz换算、缺频率、缺控制写事件、缺屏障事件以及缺倍率字段backing。
全部nonstack RAM、有序写字节、严格PC/缺项、硬件事件和调用参数匹配。
这些组件输入采用新的文件镜像对象和显式软件频率/事件序列，与主Bus的
已保存生命周期分别保留。没有执行完整runtime或重放父案例。

实际主线后继已由root保存到`97acc`的Device读边界；从本模块caller组合
真实登记与enable的完整C检查由IRQ registration模块负责，旧prefix不重跑。

## 硬件边界

CNTP_CTL写事件记录的是已发出的MSR值。它没有生成只读ISTATUS，亦没有
规定稍后MRS整个寄存器的结果。后续`94544 MRS CNTP_CTL_EL0`必须另接其
真实架构输入，不能直接返回上次写值。原生CNTFRQ、counter及Device完成
状态仍未知。当前主线`97acc`读取`VA2e0001018/PA501601018`也不能从此前
写入同地址的2推导读回。

```text
python -B research/ane_ap_notify/mmu_runtime_arch_timer_check.py \
  --payload ../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload \
  --targets ../../ane-mmu-runtime-peripherals \
  --output ../../ane-mmu-runtime-arch-timer
```
