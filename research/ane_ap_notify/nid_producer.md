# H16 原生 NID 池生产者接到槽发布和事件查找

本次在保留的 task-method Bus 上，由目标初始化代码建立 NID 池、分配出 **NID 1**，由 `76f14` 写入一份新 descriptor，再由原槽发布组件复制、原 H16 事件组件查找到 qid3/slot0。新增执行 **2954 条目标指令**，与 Unicorn 的全部 GPR/SIMD/SP/PC/NZCV、完整组件 RAM、写入字节顺序逐项相同。新增映射包含 1299 个原字；复用既有保留映射、解释器、Bus、memcpy、预约、槽发布和 lookup/event 实现。

目标为 `h16_ane_fw_leto_j7x.im4p.payload`，UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。代码在构建时从原载荷绑定；沿用已验证 LAB PAuth 提供者和明确的软件方法 ABI。此次新增普通指令、锁和 DAIF 操作由原 Unicorn 指令执行。

## 实际生产链

| 目标原地址 | 本次实际作用 |
|---|---|
| `6e734..6e738` | 实际产生资源全局 `508758` 的地址。 |
| `6e95c..6e970` | 原 heap 分配 `0x48` 字节；原调用立即数 `W1=0x3f`，进入 `229dc→203d8` 构造池，原 `93ac8` 分配节点；`207e4` 将值 1..63 排入 ready 链；`6e970` 发布到 object+1fe8。 |
| `6e974..6e97c` | `34a70→3464c` 从声明的上游资源池取得真实 mutex 项；实际执行队列消费和事件更新，`6e97c` 发布到 object+1ff0。 |
| `76b74` | 对已有空闲 qid3 执行真实预约，得到 slot0，写 active bit 和 reserved NID 哨兵。 |
| `76ec8→76f0c→77704` | 原方法检查 qid/slot，取得 object+1ff0 的 mutex；真实 `9baa8` 加锁，`22c64→2082c` 消费 ready 首节点；真实当前线程/owner 检查与解锁。 |
| `22c64` / `7777c` / `76f14` | 节点值 1 转为零基索引 0；原返回路径再加 1；原 `STR W0,[X19,#420]` 首次产生新 descriptor 的 NID=1。 |
| `76cbc..76d70` | 既有真实发布组件复制整份 `0x488` descriptor，将 NID=1 发布到 qid3/slot0。沿用明确的 clock-return ABI `4352c, X0=23450000`。 |
| `787f4..787f8→71540` | 原指令构造事件头 `1a010000`；原 lookup/event 用新 NID 找到 qid3/slot0，将 `456789abcdef0123` 写到 slot+2290。 |

实际 pool=`75043fb8`、mutex=`75041000`。初始化容量/ready=63；分配后 ready=62、outstanding=1，首 ready 节点变为第二项，第一项回到节点空闲链，mutex owner 回到 0。

新 descriptor 的 NID 地址 `75047420` 在输入中完全缺失。槽 NID 地址为 `75003f88`，事件状态地址为 `75003dc0`。旧示例的显式 NID 2d/2e 未参与这次分配。

## 声明的输入与停止边界

这是同一保留 task-method Bus 上的方法组件链。输入包括一个有限空闲 heap block、上游 mutex 资源队列、当前线程及 registry、独立方法栈，以及原生 parsed-descriptor ABI。descriptor 的 NID 四字节、NID 池 ready 链/计数、object+1fe8/+1ff0 均由目标写者生产。parsed descriptor 其余字节仍是明确的软件输入边界；它没有来自真实 ANEH/backing 的解析来源。

NID 生产方法停在 **`76f20` 的真实 `LDR`**：需要 object+1ff8，即 `75001ff8` 的 8 字节 command backing 指针。此次实际尝试该读，保留 strict fault Frame，完成指令数为 0。该字段继续缺失。初始化组件停在 `6e984`；槽发布组件停在既有 `76d70`。完整 submit 尚未返回，后续调度/硬件提交尚未执行。下一步应沿这两个原生停止 Frame 接续 object+1ff8 的真实分配/初始化和 command/program backing，而后接 ANEH 元数据；不能以社区 Linux qid4、32 位 IOVA 或 host NID 表替代这些字段。

两个旧暂停 producer 的栈和新 NID 方法的 144 字节 live stack 都在 checkpoint 中保留。原 DMA/config/allocator Bus 继续保留原停止点；本组件没有向它发布 heap、mutex、descriptor 或地址输入。

## 运行与独立结果

实际目标执行（此前的增量停止点通过 `--resume` 续跑；已完成阶段从 checkpoint 恢复）：

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/nid_producer.py --payload /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload --artifact-root /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts --source-checkpoint /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-task-slot-producer/checkpoint.json --base-map /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-task-slot-producer/map --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-nid-producer --resume
```

`checks.json`: PASS，2954 条新增指令，NID=1，qid3/slot0，旧 1062 条案例执行数 0。历史 trace 保留了增加缺失原字映射、显式补全上游 registry lock 后的恢复段；已完成段没有再次执行。

独立离线原字读/写来源检查：

```powershell
C:/Python314/python.exe -B -X utf8 research/ane_ap_notify/nid_producer_check.py --output C:/Users/Color_Fox/apple-research-generated/20261210/ane-nid-producer
```

`provenance.json`: PASS。按时间重放 **826 次原写入**，核对 **523 次已保存读取**（其中 8 次直接核对原载荷），最终全部 RAM 均由已声明输入和原写入导出；核对原 `6e970/6e97c/76f14` 写者、原 memcpy 消费 NID、池计数、事件状态和保留栈。此检查重执行目标指令数为 0。

产物目录：`Q/ane-nid-producer/`。`dependencies.asm`/`discovery.json` 保存定位原字，`map/source-receipt.json` 保存绑定，`pool-initialization.json` 保存原生产的 63 个 ready 节点，`trace.json` 保存每段执行和 Unicorn 比较，`checkpoint.json` 保存可恢复 RAM 和各原生方法 Frame，`last-stage.json` 保存严格 backing 读停止。
