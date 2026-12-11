# 原外设配置函数99e68..99ed0

`mmu_runtime_device.c/.h` 实现保存的首个外设读取到原RET的完整叶函数尾，
从31个输入GPR和当前配置对象读取字段，经read/write回调访问Device。
正常返回原X30，本现场为99db8；缺输入按原PC/address/width暂停，保留已提交写入。
第一读的base来自保存X8，其后的base均重新读取对象+8。
兼容入口以一次只读witness核对W9与其原99e64生产者object+20的字段。

`runtime_device_resume_reference(entry_pc, registers, ...)` 可以从18个原访存故障点或
RET续接，直接消费保存的GPR，不重复前序写或witness。计数只包含本次续接，
输入与输出GPR允许原地复用；缺读取通过临时变量隔离，失败不会破坏目标寄存器。

| 原读取PC | 寄存器偏移 | 写入算法 |
|---|---|---|
| 99e68 | +40 | 用object+20低8位替换bits15:8 |
| 99e7c | +40 | 清bit0，再OR完整object+24字节 |
| 99e94 | +40 | 用object+28低4位替换bits19:16 |
| 99ea8 | +400 | 清bit10，再OR完整object+2d字节左移10 |
| 99ec4 | +80c | OR 60000001 |

三次+40读取分别调用设备接口。函数未假定读回等于前次写入，也未规定
硬件保留位、reset值、写副作用或中断事件。配置值和base均是参数/对象字段，
实现未固定为当前4/1/a/1及2e0000000。其余命令、完整99d70分派及后续控制器
初始化不在本函数范围。

## 目标绑定与社区依据

当前对象50bed8的vptr为cdc08，首方法99d70；9e1bc发布vptr，9e244发布base/size，
9e49c..9e4d0生产字段，9e4e0以命令1调用99d70。原VM实际建立
VA2e0000000至PA501600000的Device映射，未知读停99e68/VA2e0000040。
目标DT的ane,t8132exclave第一资源包含该PA，资源内偏移1600040。

Asahi的[M1 ASC原文](https://github.com/AsahiLinux/docs/blob/3c033daae1e87ab6effc865653bc8a654d1b8fdc/docs/hw/soc/asc.md#L8)
同时记录+40 flags/ctrl、+400 bit10、+80c IRQ_CONTROLLER_ENABLE bit0。
三处布局与H16原字相符，因此将此bank识别为ASC本地控制/中断块是跨代推断。
T8132的+40完整字段名和寄存器初值仍未知。固定原文、commit及CC Attribution
3.0 Unported许可保存在Q/ane-runtime-device-register/community-asc*。

## 已执行结果

`mmu_runtime_device_check.py` 使用独立的显式函数ABI，提供对象字段与有限read32
观察序列，直接执行原始机器码；不从运行中Bus转移对象RAM，不改变原暂停现场。
两个完整输入各执行27条原指令/5读5写；第三个新输入执行16条后耗尽读数，
停99ea8并保留前三次写。C与原字的31个GPR、全部有序读写、完整对象页和
设备观察shadow页相同。共70条新增原指令，父前缀重放及主runtime执行均0。

结果为Q/ane-mmu-runtime-device/checks.json的
`PASS_ORIGINAL_ASC_CONFIGURATION_LEAF`。原输入/原执行先落盘，再保存C输出后比较；
修正C或检查器时可用`--cached`消费已有原执行。

```sh
python -B research/ane_ap_notify/mmu_runtime_device_check.py
```

这些read32序列是明确的软件输入，未作为设备实测值，也未注入主runtime。
主配置仍停99e68，7c14首线程尚在硬件依赖之后。接通它需要该bank真实读取或
有依据的硬件模型；后继94630另需要CNTFRQ_EL0。

完整命令分派见[99d70控制类](mmu_runtime_device_dispatch.md)。新增故障续接检查
直接恢复旧第三例已生产的99ea8状态：再执行9条原指令、提交第4写后缺最后一写，
停99ecc；接收该写后执行2条原字返回99db8。C与原字全部31GPR、有序访存和完整
对象/观察shadow一致，原前三写没有重放。证据为
Q/ane-mmu-runtime-device-resume/checks.json的PASS_DEVICE_FAULT_CONTINUATION。
共享C算法改变后，仅对保存的旧叶函数及dispatcher原结果重新比较C，原字执行0。

全部新输入、原执行、C结果及固定社区原文保存在
`recovery-data/20261211-ane-runtime-device.tar.gz`：11文件、147151B原始、
14843B压缩，按Q相对路径解包。原native配置现场另见configuration-extent恢复包。
