# Same-memory acquire and release

目标配对函数为 **SPTM `B+8c2c8..8c4f0`**（138词）及已恢复的
`B+8c4f0..8c570` release（32词），`B=0xfffffff027000000`。
前者真实计算 metadata 地址、获取引用/独占锁、读取 kind，后者直接消费该返回地址。
恢复命名来自行为，私有源码符号名未知。

主物理区间路径依赖三个实际全局输入：

| 字段 | 原字读取 | 用途 |
| --- | --- | --- |
| `B+5bb40` | `8c2e8` | 物理区间下界 |
| `B+5bb48` | `8c2f0` | 物理区间上界（不包含） |
| `B+594e0` | `8c38c` | 16字节 metadata 数组基址 |

`8c380..390` 计算 `base + (uint32_t)((PA-low)>>14)*16`。
`8c3a4 LDADDAH` 以 acquire 顺序原子加2；`8c3bc LDRB` 实际读取
该记录的 kind。kind 在 `0xc41000070` 中被置位时，`8c454 CASH`
把控制字从2改成1，实现独占获取；其他正常类型保留共享引用。
旧计数为奇数或大于 `0xffe9`，以及独占比较失败时，走 `94a64` 诊断边界。

`acquire.Route` 在整个函数组合中复用**同一个调用者字节字典、Frame和
SerialOrderDomain**。两次函数调用之间只建立显式调用入口PC/LR；release 的
X0 直接沿用 acquire 真实返回值，metadata 没有 host 写入。
这里的访问是 acquire 内实际 kind 读取和分支选择；页数据访问由后续 caller 承担。

## 已执行结果

`Q/sptm-request-acquire/checks.json`：**7个新输入、326条目标原字，PASS**。

| 输入 | 实际完整生命周期 |
| --- | --- |
| 共享 kind8，初值4 | `4→6→4`，两函数均通过真实 RETAB 返回 |
| 最后引用 kind8，初值0 | `0→2→0`，两函数均返回 |
| 独占 kind4，初值0 | `0→2→1→0`，真实 CASH 和 STLRH |
| 独占 kind4，初值2 | `2→4`，CASH失败，保留4并停 `94a64` |
| 缺区间上界 | 停 `8c2f0`，计数未改 |
| 缺计数 | 停 `8c3a4`，原子操作未发生 |
| 缺 kind | 已执行 `4→6` 后停 `8c3bc`，副作用保留 |

每段原始 Unicorn 结果先保存，再核对解释器完整 Frame、全部稀疏 RAM、
有序数据操作、实际停止PC；独立 `lifecycle.c` 使用 acquire fetch-add、
relaxed compare-exchange、release store/fetch-sub 核对整个 metadata 语义。
独占比较失败的 Unicorn CASH 有一次原值写回，适配器保留该实际有序操作；
它不改变记录内容。首次定位该差异后使用保存的 target 结果修正适配器，
前3个已通过新案例及此前14个 release 案例均未重放。

## 使用和恢复

```sh
python -B -m research.sptm_request_continuation.lifecycle \
  --payload "$SPTM_PAYLOAD" --output "$RESULT_ROOT/sptm-request-acquire"
```

`acquire.bind(payload)` 提供原始词绑定；`acquire.Route(memory,frame,words,
key_profile=...)` 和 `acquire.call(route,entry,return_pc)` 执行调用者现场。
成功返回后，保留 X0，将 PC 设为 release 入口、LR 设为明确方法返回地址，
在原 route 上再次调用即可。`lifecycle.restore(path,words)` 恢复完整当前 Frame、
RAM、PAC上下文和同域事件；它可以从保存的内部PC继续 `acquire.call`。
每例的 acquire checkpoint 和成功生命周期最终 checkpoint 均独立保存。

区间、数组地址、初始记录、栈以及公开合成 APIB 是显式软件函数ABI，来源见
`Q/sptm-request-acquire/source.json`。原 native boot/world 的未知字段继续保留。
本次完成主物理区间路径；外围物理区间查找依赖原生区间表/flags，签名回调
还需同世界 APIA 上下文，缺失时停在实际读/签名指令。剩余工作是接具体
request caller、外围区间查询服务和 `94a64` 非返回诊断正文。
