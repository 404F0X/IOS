# ANE 资源索引获取

目标 UUID 为 `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。新实现提升目标 `0x22c64..0x22d20` 的 47 条指令和其直接调用 `0x2082c..0x20870` 的 17 条指令，共 64 条；复用先前 1102 条消息链指令与 R77 Frame/Bus 执行器。`discovery.json` 保存原始目标字节、逐条反汇编和相邻调用点；`map/source-receipt.json` 保存实现来源。

## 实际本地语义

入口 `X0=pool`。`0x2082c` 从 `pool+0x20` 取 ready-head；为空时返回 0。非空时先将 head 更新为 `node.next`；若新 head 为空，则清 `pool+0x28` 的 tail。随后读取 `pool+0x18` 的旧 free-head、`pool+0x30` 的 ready-count 和 `node+8` 的数值，将 node 插到 free-head，ready-count 减一，返回读取的数值。

`0x22c64` 将返回值 0 转换为 `UINT64_MAX`。非零值减一得到 index，与 `pool+0x40` 的 entries 作无符号比较，通过后使 `pool+0x38` 的 outstanding 加一，再检查 outstanding 不超过 entries，最后返回 index。失败分支调用断言服务 `0x291a4`；目标字符串分别是 `index < entries`、`outstanding <= entries`，源文件字符串为 `./ffw64_rtxc/ffw/CIndexPool.cpp`。上述两函数内没有锁、原子操作或外部调度调用。

调用方 `0x1a488` 返回低 16 位。SendBufMsg 的 `0x19838` 将 index 写到本地消息 `buffer+0x24`，`0x1983c` 将已经增加的 manager 序号写到 `buffer+0xc`。当前显式输入 `command+0x3c=0` 使载荷复制分支跳过，日志等级 0 使路径直达 `0x19bfc` 的 ring 服务调用。

## 新接入运行

`check.py` 只新增一个完整消息接入案例。它沿原有 producer 产生 endpoint 2 的 state 1，再从 `0x25b90` 开始，在同一个 Frame/Bus 中经 dispatch、SendBufMsg、目标填零和 sequence 进入这两个新函数。新 pool/node 内容采用显式有限、串行 fixture：

| 字段 | 初值 | 目标代码执行后 |
|---|---:|---:|
| pool `0x240000` +18 free-head | `0x241020` | `0x241000` |
| +20 ready-head / +28 ready-tail | `0x241000` | 0 / 0 |
| +30 ready-count | 1 | 0 |
| +38 outstanding | 0 | 1 |
| +40 entries | 16 | 16 |
| node `0x241000` +0 next | 0 | `0x241020` |
| node +8 encoded index | 6 | 6 |

返回的 index 5 由目标指令计算，随后消息内实际写入 index 5、序号 42。manager 的序号由既有 sequence 代码从 41 加到 42。没有注入服务返回值。fixture 的对象、节点及 queue 状态是显式运行输入，其生产者和外层同步尚未接入。

运行停在下一服务 `PC=0x26294`，`LR=0x19c00`、`SP=0x304af0`：`X0=0x230000` 来自 `manager+endpoint*8+0x2a0` 的显式 outbound-ring 指针；`X1=0x304b10` 指向实际组装的栈消息；`X2=0xd4` 来自消息长度字段；`X3=X4=0` 来自目标立即数。ring 对象内部状态尚未提供。结果及完整读写轨迹在 `runs/ane-index-pool/checks.json`。

## 重现命令

在仓库根目录通过现有 WSL 环境运行；`P` 为旧载荷目录，所有生成物留在 `runs/ane-index-pool/`。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_index_pool/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-index-pool
$PY -B research/ane_index_pool/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-sequence/map --output runs/ane-index-pool/map
$PY -B research/ane_index_pool/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --producer-directory runs/ane-producer/map --map-directory runs/ane-index-pool/map --output runs/ane-index-pool
```
