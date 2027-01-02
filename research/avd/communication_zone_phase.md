# SYSCTL phase writer → IOBuffer zone / metaclass → actual allocator

新增 **401条目标原指令**。独立C核对完整zone descriptor、class/global、
factory请求和live expansion context；当前停在实际 `early_random` 的原生
stack guard读取。正常IOBuffer static metaclass constructor已经返回；正常
通信constructor仍暂停，成功frame资源数0。

## 生命周期与phase来源

直接恢复 `Q/avd-communication-zone-inventory/checkpoint.json.gz`，原612条不重跑。
它继承明确的**空库存函数组件**，不是原生完整kernel zone bootstrap。
原生live库存缺口仍由父checkpoint引用，未合并另一Bus的RAM或zone结果。

匹配公开 `osfmk/kern/startup.c:419` 的真正最终writer为
`K+8730d08 STR W19,[X20,#e04]`。
已确认原生正常顺序是 SYSCTL15结束 → PE_init_iokit → InitIOKit → IOLibInit
→ EARLY_BOOT16，因此本组件不使用phase0。

本轮明确提供**已完成SYSCTL dispatcher尾部的side-effect ABI**：
PC=8730d08、X19=15、X20=K+7a92000；执行实际store后在8730d0c、epilogue之前停。
之前的startup记录、callback和log不属于该ABI的已执行内容。
`native-phase-missing.json.gz` 保存进入此ABI前的原缺失Frame；Python没有直接写phase。
这项ABI延续空库存函数组件，不宣称已完成原生SYSCTL或真实IOKit启动。

新选ID38的security entry也从目标编译期声明取得，地址K+79d6a40，
4B=`02000000`。公开 `zalloc.c:504-512` 是均匀初始化声明；本组件将它作为
未使用slot的冷输入，实际native zone_bootstrap随机化策略仍未生产。
原缺失security entry现场单独保留。

## 实际完成

|阶段|原指令数|结果|
|---|---:|---|
|SYSCTL completion store|1|真实生产startup_phase=15|
|正常zone配置前缀|85|name、bootstrap stats指针、大小/粒度/除法常量/TBI字段|
|消费fresh security declaration|21|真实取zone ticket并发布z_self|
|解锁→原static metaclass ctor返回|39|preemption恢复0；发布专用zone全局及derived vptr，实际RETAB返回|
|恢复原withOptions factory|4|实际消费derived vptr，到immutable方法slot|
|真实virtual allocator|15|目标format8/PAC方法进入8652444，实际LDP zone/stats，请求flags4|
|实际zone allocator无cache路径|24|真实增加preemption|
|实际slow allocation|36|真实取zone ticket，free/reserve为0进入zone_expand_locked|
|实际expander前缀|52|形成局部context；到原镜像numeric literal|
|消费原始只读literal并继续expansion|116|发布live expander、解锁恢复preemption0，真实调用early_random|
|early_random原生prologue|8|严格缺原生stack guard|

关键生产者和结果：

- zone ID38：`K+ab62bc0`，z_name为`K+70a601b`，element232B，chunk1页/70元素、余144B。
- z_stats=`K+ac16c78`，由真实startup stats fallback及当前CPU ordinal计算。
  该指针的backing和永久per-CPU stats分配仍待生产。
- `808a9e0` 实际写z_self；`8652cbc` 实际写专用global `K+7a99908`。
- `8652cd8` 实际写derived metaclass vptr，原`RETAB`回到7fffa300，SP=8043000。
- readonly method slot `K+7a99988` 的真实format8 target是`K+8652444`，
  IA、diversity1601、addrdiv1，使用继承的本Bus软件key profile重定位签名。
- 原factory实际发出 `(zone,stats,flags)=(K+ab62bc0,K+ac16c78,4)`。
- `80855b4` 实际发布zone+20=`0x787a80`，指向仍活跃的24B局部zone_expand：
  next0、thread=K+ac15d88、flags0。
- 两次真实zone ticket生命周期均完成释放，最终ticket=`02020144`，
  current=next=2，preemption0，all_zones_lock0。

`K+700d928` 来自实际 `__TEXT,__const`，字节`0000004000000000`；这是
原函数numeric literal，不是填入运行态policy。完整Frame、访存及每段原字保存在各阶段JSON。

## 当前严格边界

真实 `8085718 BL early_random@81383c4` 已发生。函数在
**`K+81383e4 LDR X8,[K+ab4d000]`** 缺8B原生stack guard。
公开对应 `osfmk/prng/prng_random.c:186`；已有社区/项目实现的digest/Booter seed
代码可供后续复用，但本Bus尚未取得guard或启动熵，没有返回随机数。

当前Frame包含early_random、zone_expand_locked、slow allocator、derived alloc、
原withOptions及外层通信caller的实际活跃栈。zone lock已释放，局部expander仍live。
下一步应从此Frame接真正guard/entropy生产者，随后再面对原生VM/submap/page库存。

## 文件与恢复

- `communication_zone_phase.py`：producer、原始Unicorn执行、缓存续接、`restore()`。
- `communication_zone_phase.c`：独立source-level prefix/zone生命周期与请求模型。
- `Q/avd-communication-zone-phase/checkpoint.json.gz`：当前严格Frame及parent/delta。
- `static-metaclass-returned.json.gz`：独立保存真实static constructor返回时刻。
- `prefix-checks.json`、`self-publish-checks.json`、`constructor-return-checks.json`：已通过分段结果。
- `checks.json`：最终新增执行、C与恢复结果。

```text
python -B research/avd/communication_zone_phase.py --kernel <21G93-KC> --results-root <Q> --output <Q>/avd-communication-zone-phase
```

`restore(kernel, checkpoint)` 返回同Bus memory、完整Frame、register bank、code、
原factory/caller Frames、native暂停Frames与输入来源。保存结果的独立检查用
`--check-saved`，不执行目标指令；已通过检查自动复用。
