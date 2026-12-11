# 同reset有限外围输入与初始化续接

目标为T8132 ANE UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。
从已保存的configuration `99e68` Frame继续同一对象、堆、页表、架构域和
调用栈。此支线继承此前明确的软件CPU/MMU/cache/AIDR profile，并新增明确
的软件外围输入。原Device未知现场仍在 `Q/ane-mmu-runtime-configuration`。

## 输入和可恢复接口

`FiniteASC`直接接入 `mmu_runtime_io` 的Device接口。初始CLI必填五个独立
read32值，分别用于 `40/40/40/400/80c`。每个事务按实际PC、VA、PA、宽度、
MAIR和方向匹配；五个write只进入sink。后续read始终消费各自声明值，
与前次write无关。任何其他事务严格缺输入。

到实际 `97b0c` 缺写之后，`--accept-irq-programming`可明确接收37个有限
write：`c88`、16组`a00/a80`、`1000/1004`、两次`1018`。这些值均由目标
代码从本机对象/掩码buffer计算，新增Device read值为0。写入不进入普通RAM，
不产生未定义的硬件副作用。

到实际 `94638 MRS CNTFRQ_EL0`缺失之后，`--frequency`可声明软件频率；
当前运行明确选择48,000,000Hz。其来源保存在source中，设备实际频率仍未知。
每次读取CNTPCT或未声明的寄存器仍需新的真实输入或明确软件profile。

在实际`97acc/VA2e0001018`边界，`--irq-enable-read32 2`新增独立软件观测，
并接收随后`97ae8`的mask写。该值独立声明，先前的写记录不充当读取来源。
继续到实际`a56e4`后，`--accept-mailbox-write`仅接收一次4B写：
`VA2e0004100 → PA501604100`；写值由原指令的X8产生，不新增读值。
两次admission均在目标继续前保存，原未知现场保存在各自前序stage。

快照包含完整port事务、位置、独立read值以及新增write计划。Native与
Unicorn分别从相同initial port恢复并独立消费，最后比较完整port状态；
两个执行器不共享可变游标。快照恢复使用显式 `FiniteASC` factory。

## 已接通的状态

原控制叶完成后，原caller调用 `9739c` 控制对象初始化：本机mapper复用
Device区域，真实heap分配四项buffer，初始化19个descriptor与掩码，再调用
`97b04`编程。随后原caller进入timer频率初始化与 `94358` 架构timer类，
从 `97784`开始登记实际IRQ回调。首线程界限仍为 `7c14`。

`Q/ane-mmu-runtime-peripherals/checks.json`保存最新逐段结果。原字对照覆盖
完整GPR/SIMD/SP/PC/NZCV、完整RAM、有序写、架构bank/domain和完整Device
事务。目标在对照前保存。通过的stage保留在checks.rows，后继仅检查新段。

累计 **5894条新原指令通过**，十六个保存stage中一个是零退休绑定诊断。
后继真实执行clock mux默认字段发布、邮箱区域映射和IRQ登记；邮箱
`PA501604000`由原mapper变为`VA2e0004000`。
当前严格停 `97acc`，缺 `VA2e0000a94 → PA501600a94` 的4字节Device读取。
端口保存50个已提交事务，其中独立读6次、write sink44次；`1018`的观测
只用于此前那次读取，不覆盖本次`a94`。
首线程 `7c14`尚未到达。

独立C已消费此支线实际输入：

- [Device叶](mmu_runtime_device.md)：同reset五次RMW，普通RAM保持不变。
- [控制对象构造与编程](mmu_runtime_irq_controller.md)：真实mapper与堆，
  四次分配、19个descriptor、完整非栈RAM及37次Device写。
- [架构timer与IRQ整链](mmu_runtime_irq_registration.md)：从94358经真实
  97784登记、976b8启用到97acc缺读；71次规范C写与全部非栈RAM/架构一致。
- [IRQ enable续接](mmu_runtime_irq_registration.md)：从保留97acc现场消费
  独立read2，真实8词返回944b4；完整GPR/SP/PC/NZCV、IO和非栈RAM一致。
- [clock mux](mmu_runtime_clock_mux.md)：八项command和时间包装器已实现；
  21组新ABI/1607词，主线两次字段写与6348464B非栈RAM通过。
- [SIMD补充](mmu_runtime_peripheral_vectors.md)：新SHL/CMLT/BSL的49例/51词
  完整32向量寄存器对照通过，包含别名和64位向量高半清零。
- [邮箱初始化](mmu_runtime_mailbox_controller.md)：command1经真实mapper、
  IRQ登记/enable，145原store/159规范C写及全部非栈RAM/bank/domain/port
  一致；两次登记和六次实际heap分配后，同样严格缺PA501600a94读。

`Architecture`将CNTP_CTL的MSR值作为已发出控制写保存，后续94544的MRS
需要独立读取接口。交叉对照[QEMU v9.0.0的gt_ctl_write](https://github.com/qemu/qemu/blob/v9.0.0/target/arm/helper.c)，
该实现只更新控制位，ISTATUS由timer状态维护。新增host guard复现旧通用
bank直接读回先前写值0，修复后准确缺输入且架构/Device状态不变，guest0。
结果在 `Q/ane-mmu-runtime-timer-read-guard`；原未知读取现场保留。

早期曾在restore加载map.so之后覆盖同路径，dlopen继续使用旧handle，在
9739c未退休任何指令。该stage原样保留并单独按完整Frame/RAM/架构/port
不变检查，标记 `HOST_PRESERVED_STALE_MAP_BINDING_DIAGNOSTIC`。
已改为先build再restore；它不计入目标原指令数。仅改变外围输入时复用
现有映射库，新增目标代码窗口时才重新编译。

## 运行

仅在新增实现或输入时运行；已有结果直接恢复。

```text
.venv/bin/python research/ane_ap_notify/mmu_runtime_peripherals.py \
  --read32 0xa5a50000 0x13579bde 0x2468ace0 0x1 0x80000002
.venv/bin/python research/ane_ap_notify/mmu_runtime_peripherals_check.py
```

新code窗口用 `--resume`从保留Frame接续；实际97b0c边界可再加
`--accept-irq-programming`，实际94638边界可再加 `--frequency 48000000`。
实际97acc/1018边界可加`--irq-enable-read32 2`，实际a56e4边界可加
`--accept-mailbox-write`；这些选项只匹配各自已保存的具体请求。
每次新target保存后再检查，原父前缀不重放。代码窗口、软件输入、原Frame、
RAM和所有事务在 `source.json`、各target与admission中；当前停点以checks为准。

恢复包[`20261211-ane-mailbox-clock-runtime.tar.gz`](../../recovery-data/20261211-ane-mailbox-clock-runtime.tar.gz)
相对Q解压，含125文件/60,871,986B原始/2,498,751B压缩。保存本页16个stage、
IRQ续接、clock mux、SIMD和邮箱C的输入与结果；旧父恢复包继续保留。
