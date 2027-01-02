# Own source layout → reserve / commit

本实验从 `sptm-source-layout` 已保存的本侧 `88F14` 开始，只执行新后缀。
旧 65508 原词通过完整 fetch / ordered data read、VA→PA 和最终 RAM 重放证明，
不重执行 guest。原目标先保存，然后独立 C 从 raw source、入口/MMU/full438、
真实 descriptor/workspace/layout 自产 metadata/root，接实际 reserve / commit。

metadata PA 来自本侧 `producer.top=3009080000`，root 来自实际 source SPTM-ro。
两条 descriptor 是之前实际 `883D4` 发布的 SPTM-ro（kind2/flags28）与
BootKC-rs（kind2/flags41）。没有 region、metadata、root 或物理页库存补丁。

实际页表生产函数：

| 函数 | 参数与状态 |
| --- | --- |
| `vm_sptm_boot_layout_reserve_state_at_reference` | Bus、base、entry=`base+88F14`、本侧 inventory_state、profile8、strict invoke、result/state |
| `vm_sptm_boot_layout_commit_state_at_reference` | 同 Bus/base，entry=`base+89028`、本侧 reserve_state、profile8、strict invoke、result/state |

仅叶提交 `88208 DMB ISH` 与 `8820C ISB` 采用既有
`sptm_boot_barriers.SerialDomain` 的显式单 PE / 同步 Normal RAM 软件域。
实际原指令继续执行，epoch 来自本次已见写入，旧祖先的 barrier 域不改。
实际 TTBR 仍来自本侧 MMU producer，PAuth 仍由本侧软件 CPU 执行；函数连接保持
`actual_same_main=false`，native boot admission 为 false。

运行：

```sh
/home/researcher/apple-research/.venv/bin/python research/vm_bootstrap/sptm_source_layout_tables_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python research/vm_bootstrap/sptm_source_layout_tables_check.py
```

默认 Q 输出 `sptm-source-layout-tables` 经同名 junction 落 G，reference=`C-v1`。

`reference(c, stages, out, continuation=None)` 提供后续同 recipient 接口：成功提交后，
`continuation(h)` 收到原 Bus/reader/domain、累计访问/事件以及自产
`inventory_result/state`、`reserve_result/state`、`commit_result/state`。
`h['commit_state']` 的 PC 边界在 `base+89094`，外层 layout frame 仍活跃。
后继可直接调用既有 regions/qsort，或显式函数 ABI 连接 shared exporter；原生
main 连续性仍需它自己的前驱。

结果位于 `Q/sptm-source-layout-tables/C-v1/checks.json`：
`PASS_SOURCE_LAYOUT_TABLES`，237961 新原词，累计 303469 词；648615 有序访问、
923200B 全 mutable RAM、5215 PAuth、7932 DC ZVA、全部 known GPR/SP/NZCV、
SIMD 和标准 keys 匹配。strict 与 pending 为空，旧 guest 重执行为 0。
旧 prefix 的 65508 fetch / 541702 data access 全量读证明保存为
`source-layout-read-proof.json`。

真实 reserve 共 2124 次，descriptor 两轮共 76 页，protected window 2048 页；
真实 commit 两次，映射 38 页。四个 leaf barrier 产生 order/fetch epoch 2/2。
metadata 仍是本侧 top `3009080000`；root `30086A8000` 与 second root
`30086AC000` 均沿自产 source SPTM-ro 及之前真实分配保留。统计中的这些地址
从本侧 producer / 实际 stores 提取。

原目标先保存为 `target.json.gz`，真实完成并停于 `FFFFFE001870D094`
（relocated `89094`），外层 layout frame 尚未返回。下一条是实际 `BL88618`
regions；既有 `sptm_layout_sort_check.continuation(c, lib, next_step=...)` 消费同名
`commit_result/state`，可作为本接口的同步 continuation 使用。shared exporter
可使用同一 h 的 Bus/reader/domain 和 source_producer 显式调用它自己的函数 ABI；
回调在本函数返回前执行，不需要序列化或导入目标状态。
