# ANE outbound ring writer

`0x26294..0x26874` 是完整的 376 条指令本地 writer，目标源字符串为 `./ffw64_rtxc/ffw/CIOPRingBuffer.cpp`。入口为 `X0=writer`、`X1=pMsg`、`X2=msgLen`、`W3=record+8`、`W4=record+0`；成功返回 W0=0，空间不足返回 W0=0xffffffff。assert/log 服务仍保留实际调用边界。

新增实现还包含实际复制函数 `0x936d0..0x93974` 的 169 条指令、clean wrapper `0x95974..0x959ac` 的 14 条指令、invalidate wrapper `0x95a64..0x95a84` 的 8 条指令，共新增 567 条，复用先前 1166 条。复制由目标指令执行。`discovery.json` 保存这些范围的原始字节、反汇编、断言字符串，以及 enabled-cache 分支的直接证据；`map/source-receipt.json` 记录提升来源。

## 字段与执行次序

| writer 偏移 | 实际使用 |
|---|---|
| +8 | 日志等级 |
| +40 | 共享 ring 指针 |
| +50 | uint32 dataBufSize |
| +54 | reader 标志，必须为0 |
| +58 | 可选无参数通知 callback |
| +7c | 成功写入计数 |
| +98 / +a0 | 可选 doorbell 地址 / uint32 写入值 |

共享头 `+0` 为 dataBufSize，`+4` 为版本，`+40` 为 read offset，`+80` 为 write offset，`+c0` 起为数据。版本检查为 `(version & 0xfffe0000)==0x60000`；两 offset 都必须小于 dataBufSize，且头部 size 必须等于 writer 的 dataBufSize。

函数先对共享头调用 invalidate(size=c0)，再读 offset、检验空间。每条记录含 0x10 字节头和 msgLen 字节消息，占用空间向 0x40 对齐，即 `(msgLen+0x4f)&0xffffffc0`。记录头 `+0=W4`、`+4=msgLen`、`+8=W3`；保留的 `+c` 不写。目标复制函数将消息写到记录 `+10`。随后 clean(record,msgLen+10)，将新 write offset 写到共享头 `+80`，clean(该字段,4)，最后调用 callback 或执行 doorbell 写入，再增加成功计数。

缓存 wrapper 的运行开关为 `uint32[0xd9d70]`。零值执行目标 ret；非零 invalidate 分支进入 `0xa5494`→`0x959ac` 的 cache loop，clean 分支进入 `0x959ac` 或 `0xa53b8`。这些非零架构依赖保持准确的未知 PC 边界。载荷的该字段初始字节为零，检查案例的零值是显式运行 fixture。

## 新增同状态案例

`check.py` 从消息入口 `0x25b90` 执行既有消息链，在同一个 Frame/Bus 上进入 writer。writer=`0x230000`，共享 RAM=`0x250000`、容量0x1000、read offset=0x400、初始 write offset=0；缓存开关显式为0，callback显式为0，doorbell地址和值分别为 `0x40000000` 与8。对象、共享头、缓存开关和通知字段均是有限合成输入；此前 manager/message/pool 输入继续沿用显式 fixture。

新增案例 PASS：真实 `msgLen=0xd4`，记录长0xe4，预留0x100。记录位于 `0x2500c0`，212字节 payload 与实际组装的栈消息 `0x304b10` 逐字节相同，其中 index=5、序号42。实际新 write offset=0x100；read offset仍为0x400。共享写指针已发布，成功计数仍为3，因为通知操作先于计数更新。

停止于 `PC=0x267cc` 的真实指令 `str w9,[x8]`：`X8=0x40000000` 源于 writer+98，`W9=8` 源于 writer+a0；SP=`0x304a70`，LR=`0x26768`。Bus 对该未映射地址报告写入边界，未产生 MMIO 副作用。完整字段写入、缓存开关读取、实际记录字节与消息路径读写在 `runs/ane-ring/checks.json`。

## 重现

从仓库根目录在现有 WSL 环境执行，仅运行新增案例：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_ring/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-ring
$PY -B research/ane_ring/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-index-pool/map --output runs/ane-ring/map
$PY -B research/ane_ring/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --producer-directory runs/ane-producer/map --map-directory runs/ane-ring/map --output runs/ane-ring
```
