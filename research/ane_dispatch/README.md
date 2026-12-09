# ANE actual message dispatch

已实现完整有界 dispatch `171e4..17490`（171条指令），以及它的最近一个实际消息
caller `25b90..25d34`（105条指令）。新增276条，unsupported=0；复用已有676条
SendBufMsg handler，合入同一个原 R77 C machine，沿用相同 Frame／Bus ABI。

一个新增接入 case 从 **`25b90` 消息入口**开始，执行实际 type 分支、vtable 调用、
switch index 检查、跳转表读取和 case6，再进入 `1917c`，最后停在 `935b4`。

## 实际参数来源

此前查到 `171e4` 没有直接 B／BL caller，目标 `__DATA` 的 `d45a0` 保存其函数指针：
vtable address point=`d4508`，slot=`0x98`。最近 caller 使用真实 `BLR` 调用此槽。
此处 vtable 原始8B为 `e471010000000000`。

`25b90` 属于 `CIOObject.cpp` 的消息处理代码（目标文件字符串在 `b8e30`）；入口
X0 是 caller-owned 对象／manager，X1 是消息指针 `pMsg`。本轮执行 type4 分支：

| 目标字段／入参 | 实际生产方式 |
|---|---|
| 消息类别 | `25ba8` 读取消息首 uint64；`&0xff000000 == 0x04000000` 进入 type4 |
| dispatch X0 | 原 X0 保存在 X19，`25c78` 恢复为 manager |
| **dispatch X1 / switch index** | **`25c7c` 读取消息 `+0x10` 的 uint32，零扩展** |
| dispatch X2 | 首 uint64 低8位减4，以64位算术保留结果；此路径没有长度下溢检查 |
| dispatch X3 | `25c88` 置0 |
| dispatch X4 | `25c84` 产生 `message+0x14`，即 command 指针 |
| 实际调用 | `25c8c` 从运行对象 vtable `+0x98` 读目标，`25c90` BLR |

dispatch 把 X0 存入 X20、X4 存入 X19。X1 是**命令 switch index**，不与 handler 的
`endPointId` 混同：handler 从 command `+0x10`（此消息布局的 `message+0x24`）读取
endpoint，从 command `+0x18`（`message+0x2c`）读取 bufNbr。

dispatch 的 X1 为完整64位 index；先 unsigned 检查 `<11`，再按实际 signed32
跳转表 `17490` 分支。case6 从 `174a8` 读取 delta=`0xfc`，加基址 `17228` 得
`17324`。此块恢复 manager→X0、command→X3、W4=0，在 `17330` BL `1917c`。
每命令入口／出口计数分别为 `manager+index*8+1dc`／`+1e0`。

同层另一个实际间接 caller 在 `25720`，本轮只保存其参数生产窗口：消息指针来自
`manager+0x48`，switch index 来自该消息 `+0x18`，command 指针为 `message+0x1c`。
其长度来自消息 `+8` 的 byte 减4，X3 按消息 `+0x10` 是否为空取0或 `0xe4`。
这是另一层消息封装，未把这两个布局合并。

## 外部协议边界

本轮最近 caller 的输入边界是 **caller-owned manager／vptr 和完整消息内存**。
所实现路径直接解析消息；没有继续展开消息到达、queue helper、IPC transport 或 MMIO。
type4 header、index、command 字段已精确定位；消息如何由外部投递及其更高层协议名
仍待上游证据。manager 分配和实际运行 vptr 的安装也未由此函数生产。

case 显式把目标 vtable 装到合成 manager，槽内容取自实际载荷；该装配没有被标为
真实运行对象观测。state2 由既有 `1a554` 作为依赖在同一 Frame／Bus 中生产，入参
newState=2 仍是 fixture；两个 ring pointer 为明确 null 输入。

## 新接入 case

输入消息首 uint64=`0x04000020`、消息 `+0x10` 的 index=6、command endpoint=2、
bufNbr=0。case 从 `25b90` 开始，CPU X1 初值是消息指针；没有在 dispatch 入口注入
index 或 command，也没有跳到 case6。

目标先后发生：

1. `25c7c` 从消息 `+0x10` 读出6；`25c8c` 从实际 vtable 槽读出 `171e4`。
2. dispatch 入口计数11→12；`1722c` 从实际表 `174a8` 读出 `fc000000`。
3. 执行 case6 和 handler；handler 读取依赖 producer 写出的 state2，counter 9→10。
4. 停在 `935b4`，真实参数 `(SP+0x20,0,0x400)`，W24=1。

两个真实嵌套调用留下的 LR 分别为 `25c94` 和 `17334`，case 检查了目标栈中这两个
实际保存值。dispatch 出口计数13尚未改变，因为 handler 仍停在外部服务。

结果保存在 `runs/ane-dispatch/checks.json`（单个新增 case，PASS）；源字节、完整函数、
跳转表、vtable、同层消息封装记录在 `discovery.json`，新提升与复用边界在
`map/source-receipt.json`、`map/build.json`。旧检查直接复用；新 case 只调用旧代码作为
这条新路径的依赖。

## 使用

`adapter.run(bus, arch, frame, artifact_root=..., map_directory=..., boundary=...)`
接收 caller-owned 状态。消息入口为 `25b90`（X0=manager、X1=message），也保留
dispatch 函数入口 `171e4` 的真实 ABI。其他 switch 分支和 caller type1／type2 保留
全部本地指令；未实现的外部 callees 按原 runtime 精确停止。

已有 WSL 环境中，从仓库根目录：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_dispatch/discover.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-dispatch
$PY -B research/ane_dispatch/build.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --handler-directory runs/ane-send-buffer --output runs/ane-dispatch/map
$PY -B research/ane_dispatch/check.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --producer-directory runs/ane-producer/map \
  --map-directory runs/ane-dispatch/map --output runs/ane-dispatch
```
