# 同Bus CPU/thread生产 → 正常IOBuffer zone继续

新增 **464条原指令执行、独立C及完整恢复检查PASS**。旧143/1486/3535等输入
执行0条；恢复的是 `Q/avd-communication-frames/checkpoint.json.gz` 的正常
zone-enabled路径，没有切换tracking/debug分支。

|阶段|新增指令|实际结果|
|---|---:|---|
|`814f730..814f818`|58|真实writer初始化本Bus BootCpuData@ab4c630|
|`814f998..814f9a4`|3|真实STRH发布本component冷CPU序号0|
|`814f9fc..814fa50`|391|真实memcpy复制目标578B thread template，真实writer发布thread@ac15d88，真实MSR发布三项bank，最终清preemption=0|
|原zone Frame `808a34c`|6|从本Bus刚生产的TPIDR读取thread，实际增加preemption到1；严格停 `808a364` 读缺失all_zones_lock@abe4398|
|显式first-use lock分支|6|按 `SIMPLE_LOCK_DECLARE(all_zones_lock,0)` 的编译期初值建立独立冷lock ABI，原CASA实际写owner=thread；严格停 `808a37c` 读num_zones@ab60f06|

最后一行是明确的软件first-use lock生命周期输入，原生缺失lock现场保存为
`native-zone-lock.json.gz`。zone库存、num_zones、BootArgs和内存容量均未提供。
当前目标锁owner=`fffffe000ac15d88`、thread+1a8=1；暂停Frame应从当前PC续接，
不能重进zone_create而再次增加抢占计数或再次获取锁。

## CPU/thread与架构状态来源

只复用 `typed_heap/thread_inventory.py` 的三个真实启动窗口与纯
LC_FUNCTION_STARTS读取算法，以及 `ane_sender/typed_cold.c` 的独立C模型。
CPU/thread初始声明、578B模板、literal和GOT重新从目标21G93 KC读取，按该KC
format8重定位；它们是本component的新冷声明，没有取入其他Bus的RAM、PAC、
CPU bank或成功输出。遇到已存在的字段时，代码要求完整且相容，不重置live对象。

`communication_zone_execute.py` 在原Unicorn执行器外维护本Bus bank，只有
实际目标MSR才发布寄存器；未知MRS严格暂停。三次实际发布为：

- `7fc5a44`：TPIDR_EL1=ac15d88。
- `7fc5a54`：TPIDR_EL0=0，来自实际load CPU+428。
- `7fc5a5c`：TPIDRRO_EL0=0，来自实际load thread+130。

原始指令未改写。原子read缺失在指令发射前暂停，避免LDXR/CASA先消费不存在
的字节。原子指令有完整输入后仍由Unicorn执行。

## 恢复接口与当前依赖

`communication_zone.restore(kernel, checkpoint)` 返回同Bus、当前Frame、code、
本Bus registers、原factory/caller Frames、原zone祖先Frame、输入ABI和native
严格停点。当前恢复文件：

- `Q/avd-communication-zone/thread-publication.json.gz`：CPU/thread已生产，
  preemption=0，原zone Frame尚未续接。
- `Q/avd-communication-zone/native-zone-lock.json.gz`：原生lock缺失，
  preemption=1。
- `Q/avd-communication-zone/checkpoint.json.gz`：独立冷lock分支已经实际持锁，
  PC=808a37c，严格缺2B num_zones@ab60f06。

原class/factory/DECODE caller的所有祖先RAM字节与live stack均保持原值，slot
ownership也保持原值。pending派生metaclass vptr与zone发布仍需zone_create返回，
原factory停865323c；正常通信ctor尚未返回，成功帧资源0。

num_zones上游由实际zone生命周期生产：目标 `808a478..808a4dc` 初始化保留zone
字段后，以 `STLRH W19,[X8]` 在808a4dc发布first-dynamic count=26(hex)。该路径
还依赖其入场计数及zone_array已存在状态；本批没有把编译期0当成live库存。

源码为公开XNU的cpu_data_init/thread启动路径、machine_set_current_thread，及
`osfmk/kern/zalloc.c:480` 的lock声明和 `zone_create_find`。接下来需要本Bus真实
zone初始化/已有zone库存；之后才可能继续派生meta、withOptions、kernel_task和
VM/descriptor映射。

独立C核对完整430B CPU、578B thread、真实模板清零、三项bank发布来源、
preemption和lock owner；三份新checkpoint分别检查实际Frame/RAM/bank恢复。

```text
python -B research/avd/communication_zone.py --kernel P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --results-root Q --output Q/avd-communication-zone --cold-all-zones-lock
```
