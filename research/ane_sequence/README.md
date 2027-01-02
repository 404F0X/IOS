# ANE local resource-index / sequence step

已实现 `1a488..1a554` 的完整51条本地目标指令，unsupported=0，并接入既有完整
消息链。一个新增 case 从 `25b90` 开始，越过 `1a488` 的字段读取和计数更新，停在
下一外部调用 **`22c64`**，实际 X0=`pResourceIndex[endpoint]`，LR=`1a544`。

## 完整接口和目标语义

此函数有两个有效输入：**X0=manager，W1=endpoint**。W1 由 handler 的 `196b8`
从 command `+0x10` 加载，随后在 `19820` 调用本函数；此前只报告 X0 的接口现补全。

```c
uint16_t local_step(manager *m, uint32_t endpoint)
{
    assert(endpoint < 4);
    // 按目标字节偏移读取，指针字段并非自然8B对齐。
    uint64_t resource = load64((char *)m + endpoint * 8 + 0x47ec);
    assert(resource != 0);  // 目标断言名 pResourceIndex[endPoint]
    uint32_t count = load32((char *)m + 0x26c);
    uint8_t mode = load8((char *)m + 0x180);
    store32((char *)m + 0x26c, count + 1);  // modulo 2^32
    if (mode != 0)
        return 0xfffe;     // 真实目标立即数及本地返回路径
    return (uint16_t)external_22c64(resource);
}
```

上述是可读语义；实际运行使用51条提升指令，包含真实栈 prologue／epilogue、范围
检查、断言参数与循环、字段读写、条件分支及低16位返回掩码。本函数没有 veneer。
`mode+0x180` 的业务含义与计数器的精确命名尚未由当前窗口确定。

| 访问／控制 | 真实 PC |
|---|---|
| unsigned endpoint >=4 → assert `291a4` | `1a494..1a498` |
| 读取 `manager+endpoint*8+47ec`，空值 → assert `291a4` | `1a49c..1a4a8` |
| 读取 uint32 counter `manager+26c` | `1a4ac` |
| 读取 uint8 mode `manager+180` | `1a4b0` |
| counter 加一后实际写回 | `1a4b4..1a4b8` |
| 非零 mode 的本地 `fffe` 返回 | `1a4bc..1a4d0` |
| 零 mode 设置 X0=resource 并 BL `22c64` | `1a53c..1a540` |
| 外部返回后掩码到低16位、恢复栈并 RET | `1a544..1a550` |

读取顺序是 resource pointer、counter、mode，然后才写 counter；缺少 mode 内存时
不会提前提交 counter 更新。这些顺序由实际提升代码保留。

## 新接入 case 与显式输入

保留完整的 type4 消息→dispatch case6→SendBufMsg→实际清零／装配路径。本例仍为
state1／bufNbr0，state1 来自既有 writer 的显式参数；packet、ring pointers、manager
backing/vptr、stack/canary 和64B DC ZVA granule 都沿用先前明确的 fixture 来源。

本轮新增的三个 manager 字段均显式设置：

| 字段 | 本例输入 | 来源说明 |
|---|---|---|
| `manager+endpoint*8+47ec` | `240000` | 合成资源索引对象地址；对象内部内存未映射 |
| `manager+26c` | 41 | 显式初始计数值 |
| `manager+180` | 0 | 显式 mode byte，选择真实外部资源索引调用路径 |

endpoint=2 由实际 packet 字段经 handler 的 W1 传入；manager=`200000`，因此真实
pointer slot 为 `2047fc`。没有给 `22c64` 注入返回值，也没有提供未知对象内部字段。

case 核对四个有序访问：`1a4a4` 读 pointer、`1a4ac` 读41、`1a4b0` 读 mode0、
`1a4b8` 写42；同 Frame／Bus 随后停在 `22c64(X0=240000)`。
counter=42 已实际提交；本地函数尚未从外部调用返回，handler 的 `19838` buffer
序号写入尚未发生。

下一服务的确定接口是 X0=`pResourceIndex[endPoint]`；返回 W0 会由本地函数掩码到
低16位。对象方法、同步／异步与并发调度语义尚未读取，本轮在此准确边界收口。

## 构建和证据

新 map 复用已有1051条指令及原 R77 machine／Frame／Bus，仅增加本函数51条。
`runs/ane-sequence/map/build.json` 为 exit0、unsupported=0；`checks.json` 保存唯一
新增接入 case PASS、全部访问与下一调用 ABI；`discovery.json` 保存完整实际函数、
caller、endpoint 参数来源及两条目标断言字符串。旧检查直接复用。

已有 WSL 环境，从仓库根目录：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sequence/discover.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-sequence
$PY -B research/ane_sequence/build.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --base-directory runs/ane-services/map --output runs/ane-sequence/map
$PY -B research/ane_sequence/check.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --producer-directory runs/ane-producer/map \
  --map-directory runs/ane-sequence/map --output runs/ane-sequence
```
