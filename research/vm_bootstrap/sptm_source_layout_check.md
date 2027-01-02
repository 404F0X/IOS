# Source top → metadata / root inventory

`sptm_source_layout_check.py` 在各自的实际 MMU/full438 recipient 上调用
`sptm_loader_handoff.produce`，由本侧原始输入自产 `top`，再将它作为
`88770` 的 X2。目标先保存，独立 C 从原始 loader/入口/MMU 输入重算自己的
recipient、标准 PAuth key 和 source；不读取目标的 producer 产品或内存。

连接仍是显式软件函数 ABI，`actual_same_main=false`。实际原 MMU/TTBR 表控制
VA→PA，PAuth 由该软件 CPU 的实际原指令执行；source 的 Python 发布与函数
ABI 调度不是物理入口或原生 main 连续执行。native BootArgs、运行态 ADT/blob、
Apple vendor/PAC 域仍按原边界保留。

初始化顺序：自产 source tail/late/final ADT 发布；声明本实验的 raw
phase/count/descriptor 槽、query wrapper 和栈；在本侧 `producer.top` 声明 A5
metadata backing。两侧都只声明一次，之后不再覆盖 raw storage，全部清零、
kind、VA、pool counter 和 root 写入来自实际函数。source 与 raw 函数存储有
重复地址时，后声明的函数 ABI raw storage 生效，不能称这些字节由 source
发布。

随后两次真实 `883D4..88450 RETAB`，从本侧 producer 的 `memory_map` 取 pair：

| Pair | name offset | kind | flags |
| --- | --- | --- | --- |
| SPTM-ro | 66EC | 2 | 28 |
| BootKC-rs | 677F | 2 | 41 |

flags 按十六进制记。描述符 count 初值为 0，40B 槽为 A5，实际 `88418` 增加
count，`8842C..8843C` 发布字段，没有完成的 region 输入，也没有 dummy descriptor。
该两行 schema 与已还原 main 中对应类型相同，但两次函数调用的调度是软件 ABI。

实际 `73878` 沿 source BootKC-rs raw pair 的序列化 memory-map 属性查询，清除
workspace 并于 `738CC/738D8` 发布边界。接着显式调度 `88770`，X2 从本侧
`producer.top` 得出，执行 metadata clear、descriptor kind 标记、首分配及
`88D20..88F14` root / 第二 root / pool2 / freelist / record 生产，停在 `88F14`。

运行（WSL Codex-AppleResearch / researcher；Q 同名 junction 指向 G 盘）：

```sh
/home/researcher/apple-research/.venv/bin/python research/vm_bootstrap/sptm_source_layout_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python research/vm_bootstrap/sptm_source_layout_check.py
```

默认输出 `../../sptm-source-layout`，reference `C-v1`。旧 32234 原词通过已有
ordered read / CPU 证明复用，旧 guest 重执行为 0；新输入影响的本实验函数范围
单独执行。后续 reserve 不属于本次范围。

结果 `Q/sptm-source-layout/C-v1/checks.json`：
`PASS_SOURCE_TOP_LAYOUT_INVENTORY`，65508 新原词，541702 有序 VA/PA 访问，
874048B 全部 mutable physical RAM、known GPR/SP/NZCV、标准 key 一致，strict 空。
703 次 PAuth 与 7932 次 DC ZVA 分开计数，architecture event 共 8635；最初打印
中的 `PAuth_events=8635` 是包含 DC 的统计标签，已由保存结果离线更正，guest/C
均不重跑。

本侧 source top 与实际 metadata PA 同为 `3009080000`，实际清零 `40000`B；
标记 38 个 descriptor 页（SPTM-ro 23 页、BootKC-rs 15 页）、16 个 metadata 页，
实际验证 14 个 workspace 页。BootKC-rx 为 `[3002068000,300496C000)`，新 metadata
范围 `[3009080000,30090C0000)` 与其分离。两个自产 root 为 `30086A8000`、
`30086AC000`，均在本侧 source SPTM-ro `[3008688000,30086E4000)`；pool2 十页
从 `30090C0000` 分配，另产 254 个 freelist 节点和十个清零 record。

下一边界为真实 `88F14` reserve；本次目标的该边界尚未执行。接实际 main 仍需
source BootArgs 发布范围、运行态 ADT、熵/TrustCache 与原 vendor 域等前驱闭包。
旧 physical-page 软件案例 PA `3000100000` 不在本实验的已产页库存中，不作
native 可用页。
