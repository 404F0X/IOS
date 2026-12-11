# Policy Bus 的永久zone初始化前缀

本目录的628条结果归类为**依赖诊断**：输入中的原allocator已将抢占计数增至1，
随后再调用zone初始化，尚未建立真实启动顺序。原始现场保留；后续有序实现从
`thread-publication.json.gz`的抢占0祖先开始，见`permanent_zone_phase.md`，
该分支不接收本诊断的RAM、ticket或flags产出。

假设：暂停在`8085184 LDADDA`的永久allocator缺zone1 ticket，是因为该Bus尚未
执行zone默认值生产。真实`zone_init`的永久zone调用块`8731b5c..8731b84`
进入`zone_create_ext`，可从明确first-zone生命周期运行，直到下一个缺失生产者。

恢复输入是root的`Q/typed-thread-inventory/allocator-after-thread.json.gz`：
TPIDR_EL1来自实际MSR，thread preemption=1，原allocator尚未读取ticket。
新producer使用独立`800000..808000`栈，原allocator Frame和架构bank保留。

## 实际执行628条原指令，检查PASS

真实目标产生了38个reserved zone的默认字段。对于zone1：

- `808a4a8`真正写出ticket **144**，第二个lock也由`808a4ac`写出144。
- 默认flags由`808a4a4`从C初态0写为 **400**。
- reclaim字段、两个队列链接及invalid状态由真实default循环写出。
- `num_zones`由真实`808a4dc STLRH`发布为38，used计数由目标0→1。
- all-zones锁取得并释放，preemption **1→2→1**。

之后在 **`808a664 LDR W8,[X28,#e04]`** 严格停止：缺
**`startup_phase @K+7a92e04`，4字节**。尚未发布zone1的self、stats或永久flags；
名字、callback和剩余构造路径已经绑定，等待此真实全局生产者。
原allocator保持暂停；永久page/metadata/head库存仍缺。

`checks.json`记录628条新增原指令与Unicorn完整Frame/RAM/有序访问字节一致；
独立C `permanent_zone_defaults` 对同一有限路径的persistent RAM和有序访问字节
也一致。`checkpoint.json.gz`包含完整暂停现场；已有CPU/thread和其他case均直接恢复。

## 输入定义与输出存储

这是该Bus的**first-zone构造ABI**：`all_zones_lock`、`num_zones`、used计数、
reserved zone的cold self/flags字段，来自目标Mach-O `S_ZEROFILL` 与C初始声明。
这些是明确的首次构造前置输入，完整原生`zone_bootstrap/zone_init`次序尚未执行。
zone ticket、stats、页库存均未从镜像或其他Bus赋值。

新`State.store`区分可写对象地址范围与已生产数据：为reserved zone提供
可写extent，只有真实store触及的字节才进入RAM。未写的stats、partial-head等读取
仍会严格缺值；没有用一整块CC或0把运行时对象伪装为已初始化。

复用`P/runs/vfs-permanent-inventory`的原字map代码，未复用其RAM或成功现场。
当前callback的认证format8字段是`79d3c48→808adb0`，后续必须用本Bus既有IA
上下文按该字段地址签名，才能由真实`808a974 BLRAA`消费。

## 下一生产者已定位

`kernel_startup_initialize_upto`的实际两个writer：

- **`8730cdc`**：从真实startup record的subsystem减1，写`startup_phase`。
- **`8730d08`**：循环完成后将真实`upto`写入该全局。

原字上下文在`startup-phase-writers.json`，公开源码`osfmk/kern/startup.c:400-419`。
需要这个Bus真实startup阶段生产后，从当前Frame继续，才能走到startup stats、
永久callback、self发布；再恢复原allocator，后继仍需真实页库存。

实现为`permanent_zone_init.py/.c`；所有运行产物在`Q/typed-permanent-zone-init/`。
