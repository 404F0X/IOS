# Zone库存的真实writer与有序空库存函数组件

新增 **612条目标原指令、独立C完整数组和恢复检查PASS**。这批结果是明确的
**空库存函数组件**；原生live库存缺口仍保存在前一批持锁现场，未将其缺失值补0。
旧464/143/1486等输入重跑0条。

## 原生库存判断与顺序

当前AVD Bus此前的对象分配是有限allocation-return服务；原生zone_create尚无
成功返回，完整kernel zone bootstrap也没有发生。这使该Bus无法给出live
`num_zones/zone_array`。缺失字段不能据此解释为原生冷0；源代码C初值只被接纳为
另一个明确空库存组件的入场条件。

公开 XNU10063.141.1 的 `zone_create_find` 本身就包含保留slot初始化，
`zone_init`不是这批计数的唯一writer。`zone_init_defaults`只写静态zone descriptor、
两把ticket锁和depot字段；发布保留计数之前不分配VM submap或zone metadata。
`zone_init(ZALLOC/FIRST)`还需zone_map_range、submaps、metadata，再构造
permanent zones；没有在当前驱动路径内补调它。

|项目|真实生产关系|
|---|---|
|FIRST_DYNAMIC|目标原字为38，保留ID0..37|
|descriptor stride|目标实际为c0字节|
|MAX_ZONES|公开匹配源码 `zalloc_internal.h:576` 编译期常量690；不是运行态待初始化变量，也不是当前空闲slot数|
|num_zones|真实 `808a4dc STLRH` 发布保留count38；动态slot初始化后 `808a634 STLRH` 发布39|
|num_zones_in_use|真实 `808a648 STRH` 将组件初值0增到1|
|锁与抢占|先增preemption/取all_zones_lock，再写descriptor/计数；真实unlock后preemption恢复0|
|完整zone发布|仍在上述slot选择之后；本批停在startup_phase读取，z_self和IOBuffer专用zone全局尚未发布|

公开MAX_ZONES用于定义本组件数组容量；本轮执行路径消费的是target原字中的
38、c0与实际计数writer，没有向运行态提供一个“最大数量”全局。

Claude仅依据事实摘要咨询一次，建议记录在 `claude-advice.json`：采用preemption0
祖先、直接走真实zone_create_find、将空库存组件与live缺口分开。其保留slot是否
需要VM的条件，已由上述公开实现及实际612条执行解决。

## 有序新分支

祖先是 `Q/avd-communication-zone/thread-publication.json.gz`，thread已经由真实
writer生产，preemption=0，锁尚未加入。恢复其原 `paused_zone_frame@808a34c`，
在该Frame首次取锁之前明确提供空组件C声明：lock0、num_zones0、used0及zone_array
初始零存储。原指令完成：

1. 初始化38个保留descriptor的wired_max、collectable、ticket locks、depot。
2. 发布38，按原IOBuffer的ZONE_ID_ANY请求选择动态ID38，初始化该descriptor。
3. 发布39、used1；实际解锁和恢复preemption0。
4. 以X22=`ab62bc0`继续实际正常zone_create，停在
   **`808a664` 读取缺失4B startup_phase@7a92e04**。

这是同祖先的新函数输入，必需的取锁前缀随之执行；没有从preemption1且持锁的
现场重进zone_create或嵌套初始化。没有提供startup_phase、BootArgs、内存容量、
VM库存、stats、z_self或完成zone返回。

原生持锁历史仍是 `Q/avd-communication-zone/checkpoint.json.gz`，PC=808a37c、
preemption1、锁owner=thread，缺num_zones。该文件留在原处，
`native-runtime-gap.json`只引用它，未将它的持锁RAM搬入新祖先分支。

## 文件与恢复

- `communication_zone_inventory.py`：目标绑定、新组件输入、实际执行和恢复API。
- `communication_zone_inventory.c`：独立实现empty→reserved→dynamic slot算法。
- `Q/avd-communication-zone-inventory/checkpoint.json.gz`：本组件当前phase严格停点。
- `01-real-ordered-zone-slot-producer.json.gz`：完整新增原字执行、访存及前后Frame。
- `checks.json`：612 PASS；690*c0完整数组比较、计数writer顺序、锁/preemption和恢复。

`restore(kernel, checkpoint)` 返回组件Bus、Frame、code、同Bus registers、原
factory/caller Frames、输入ABI和原生历史引用。原factory/caller所有祖先RAM与
live stack、slotownership保持原值。当前组件preemption0、锁0；后续从808a664续。

```text
python -B research/avd/communication_zone_inventory.py --kernel P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --results-root Q --output Q/avd-communication-zone-inventory --empty-component-inventory
```

剩余原生依赖是同生命周期早期zone创建/初始化所产生的真实库存；当前组件另需
真实startup phase，再继续zone正文与stats/VM依赖。正常IOBuffer static ctor和
通信ctor仍未返回，成功帧资源数为0。
