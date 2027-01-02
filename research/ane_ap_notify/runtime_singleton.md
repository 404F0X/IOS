# ANE singleton、类池与配置生产者

入口恢复 `Q/ane-runtime-queue/checkpoint.json` 的同一 Bus、真实 factory Frame 和暂停 consumer；前轮 3898/428 条输入直接复用。本组件新增 **2085 条目标原字**通过 Unicorn 对照，比较全部 GPR/SIMD、SP/PC/NZCV、完整本组件 RAM 和顺序写入字节；独立 C 核对 guard、3584 字节类池清零、临界区 IRQ token 与空资源队列导致的 mutex 失败。

## 执行结果

| 链路 | 真实结果 |
| --- | --- |
| `85698` class first-use | `856a8` 将 `5096d8` 写为 1，factory 前进到类池 mutex 依赖 |
| `84c9c` class-pool initializer | 清零 `5088d8..5096d8` 共 `0xe00` 字节；实际 mutex 分配失败，`84d14` 写 `5088d0=UINT64_MAX`；停失败日志入口 `28c50`，完成标记 `5088c8` 仍为 0 |
| `4278→8734→7b84→1cb34` 配置构造 | 实际 caller 提供 count=64；`1cc00` 提前发布 `5085b8=75043910`；对象 `+1b0=64`、`+160=f00000` 实际写入 |
| 配置构造的 registry / VM root | 实际初始化 registry，发布 VM-root `508718` 及 alignment=8、page-size=4000、mask=3fff；进入真实 VM translation wrapper |
| `968a4→96798` translation | 实际临界字 `50a548=1`；同步串行 Bus 的 DSB/ISB 后，严格停 `967e8: AT S1E1R,X8`，`X8=38000` |

**singleton `508878` 尚未发布；原 consumer 保留于 `76f58`。** 配置对象已提前发布，构造函数仍暂停；`+1a8` table pointer 和 index48 尚未由目标写者产生。已分配内存中的 `cc` 字节不算字段生产结果。

mutex 缺口来自同 Bus 原有有限资源池：`508758→75048000`，queue `75048100` 的 reader/writer 都为 1。真实 `34a70` 得到 NULL，`86f48` 返回 -1。原有 NID 已消费该队列唯一资源。保留 factory 的 `84e14` Frame 是其早先首读缺失记录；当前 mutex 已存在且为失败值，恢复 factory 要先获得成功构造的资源。

目标 `34478` 在 `344a0` 覆盖资源池 count/状态并调用队列初始化，属于资源池初始构造。外层 `347dc` 在 `34814` 检查全局已发布池并跳断言。对当前在用池重调这些函数会重置库存，不作为追加资源接口。

## 显式软件冷生命周期

本分支接纳目标 Mach-O `__DATA,__zerofill` 初值：节地址 `4b8180`、大小 `53f50`、flags=1。class guard `5096d8`、pool guard `5088c8`；独立 first-registry guard `50858c`；冷配置的可选 callback `508720`、首次 VM-root slot `508718`；首次 translation 临界字 `50a548`。这些是新软件函数生命周期的初值，原 live 初值未知。

文件声明另提供 `d9ce8=f00000`、`d9d7c=8`、以及真实对象 vptr 指向的函数槽 `d4e90→2cf5c`。对象指针、mutex、库存与配置字段均经目标执行产生。配置阶段继续使用原有限 method heap，并实际消耗其剩余空间。

临界区模型沿用同 Bus DAIF。实际 `946bc` 由旧 DAIF 的 IRQ mask 位产生 enable token；旧 DAIF=80 时 token=0，`968d4` 写 token+1=1。串行同步内存模型支持目标 DSB/ISB。AT/PAR 未提供结果，当前完整 Frame：PC=967e8、SP=7b00bd50、DAIF=80、X8=38000；下一输入是该执行域的 EL1 翻译配置/页表或原生架构翻译结果。

## 资产和恢复

`Q` 是 `C:/Users/Color_Fox/apple-research-generated/20261210`。该组件目录 `Q/ane-runtime-singleton/` 保存：

- `experiment*.json`：每个新增输入前的假设和来源。
- `source.json`、`map/`：1238 个绑定原字、节声明与写者。
- 各阶段 `*-target.json`：先保存目标完整状态，再执行原字 oracle。
- 各阶段 `.json`、`checks.json`：已过对照及 2085 条合计；缓存恢复不重跑旧输入。
- `checkpoint.json`：当前 translation Frame、完整 RAM、失败类池 Frame、原 factory / queue consumer / 原各 producer Frame。

`runtime_singleton.c` 是独立有限行为模型；`runtime_singleton.py` 执行实际目标控制流。启动参数 `--cold-class-lifecycle COLD_CLASS_FIRST_USE` 显式选择上述软件冷分支。原 native checkpoint 仍在 `Q/ane-runtime-queue/`。
