# H16 原生槽发布者 → lookup/event

`Q/ane-task-slot-producer/checks.json` 为 PASS：独立原生方法 Bus 上，目标代码
从空 queue2 实际预留 slot0、slot1，发布两份 native descriptor，然后用第二份
NID 的 H16 事件实际查到 queue2/slot1，写入其 `+2290` 状态。
新增完整执行1062条原指令，与 Unicorn 比较全部 GPR/SIMD/SP/PC/NZCV、完整
自身 RAM 及顺序写字节；旧246条案例没有重跑。

## 原生写者与字段

| 目标原始地址 | 作用 |
|---|---|
| `73dd8..73de8` | scheduler 读取 descriptor`+410` 作为qid，调用 `76b74`，保留返回slot |
| `73e50..73e5c` | scheduler 把 native descriptor、返回slot交给 `76cbc` |
| `76b74..76ca8` | 完整槽预留方法：qid<8；读取两位active状态，真实跳表选空槽 |
| `76c74` | `STR W10,[X8,#2014]` 发布active；本例真实变化为0→1→3 |
| `76c8c` | 将选中槽NID写为 `ffffffff`，表示已预留、descriptor尚未发布 |
| `76f0c/76f14` | 上游 `77704` 分配NID，然后写 descriptor`+420` |
| `76d14..76d40` | 计算 `object+2038+qid*910+slot*488`，调用原 `936d0` 复制完整488字节 |
| `76d68` | 发布 `slot+2450` 时间戳 |
| `715f4` | 消费真实查找到的槽，将事件scalar写 `slot+2290` |

descriptor偏移到对象槽字段的准确关系：

| descriptor | object + qid*910 + slot*488 | 含义 |
|---|---|---|
| `+240` | `+2278` | observer |
| `+258` | `+2290` | 事件状态 |
| `+260` | `+2298` | token |
| `+410` | `+2448` | 原生qid |
| `+418` | `+2450` | 时间戳 |
| `+420` | `+2458` | NID |

`publication-provenance.json` 独立离线检查保存的每笔原始写入：所有目标槽的初始
descriptor/NID/observer/token字节均未提供；其最终字段由 `memcpy` 的真实
`93730/93734` 写出。完整最终 RAM 可由输入 RAM 和原指令写入重建，两份暂停
producer 的独立栈均保留。该检查重新执行目标指令0条。

## 本例 ABI 与真实边界

输入是独立方法调用的空active状态、两份**有限 native descriptor ABI**，qid2，
NID分别2d/2e，observer/token为空。NID来自这两份输入descriptor；本轮执行其
原生槽发布者，`77704` 上游NID池分配及 ANEH→descriptor 构造仍待接入。
槽编号来自真实 `76b74` 返回值。第三次预留实际返回 `W0=ffffffff`，两槽均满。
没有把输入NID预填到槽表。

完整 `76cbc` 入口首先调用 `4351c` 读时钟，实际停在 `43528` 对
`0x501378000/8B` 的读取。保存该严格 Frame 后，另行声明两次**时钟读取返回
ABI**：`4352c` 入口X0分别为 `12340000/12340001`；Bus没有映射时钟MMIO字节。
原RET返回同一producer栈，再执行原临界区、完整488B复制和时间戳发布。
producer停在 `76d70`，后续通知/回调和设备提交尚待执行。

同一个 Bus 上，原H16两条header指令从显式事件NID2e产生 `1a2e0000`；
新事件scalar输入 `3456789abcdef012`。原 `71540→7183c` 依次检查真实发布
的slot0 NID2d、slot1 NID2e，得到qid2/slot1，实际 `715f4` 写
`75003938 = 3456789abcdef012` 并返回。它是已发布槽状态的事件方法检查，
完整硬件submit未完成。

社区 `ane_submit` 的固定qid4/NID40和32位BAR属于Linux驱动任务结构；
本例使用native descriptor的qid/NID和实际预留返回slot，二者没有包格式转换。
实现复用既有RTKit `WorkerMemory`、scheduler `ExplicitDAIF`、原 ring 路径使用
的 `936d0` 复制函数、既有 lifter 和 Frame/Bus；运输及SET2原有案例直接采信。
原 AP DMA/config/allocator Bus继续保持其原停点。

## 执行命令与下一依赖

在WSL `Codex-AppleResearch`、用户`researcher`，工作目录IOS：

```sh
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
P=$Q/source-recovery/recovered-artifacts
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/task_slot_producer_check.py \
  --payload "$P/firmware/h16_ane_fw_leto_j7x.im4p.payload" --artifact-root "$P" \
  --base-map "$Q/ane-target-task/task-map" --output "$Q/ane-task-slot-producer"
```

新map557词，unsupported为空；原字、完整访问、输入、三份方法Frame及两个
strict-clock Frame都在同级输出。下一步是接 `77704` 的真实NID池和ANEH/原
program backing到native descriptor生产链，并续接 `76d70` 后通知/提交服务。
时钟MMIO仍是严格硬件依赖；当前显式返回ABI保留在独立方法 Bus内。
