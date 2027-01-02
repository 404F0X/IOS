# ANE endpoint-state producer

已实现目标 ANE 的最近 state 写者 `0x1a554..0x1a60c`，共 **46 条目标指令**，
并实际运行一次 producer→已有 SendBufMsg handler 的同 Frame／Bus 接入。
`manager+endpoint*0x1130+0x2c0` 的有效 state 由目标 STR 产生，随后被 handler 读取。

目标仍为 H16 载荷 UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`；
文件 VA 映射沿用已有 Mach-O 解析器。输入载荷通过参数提供。

## 源码位置与接口

| 操作 | 实际指令／来源 |
|---|---|
| producer 入参 | X0=manager，W1=endpoint ID，W2=newState；SP/X30 由调用者提供 |
| endpoint 检查 | `1a560..1a564`：uint32 endpoint >=4 进入断言 |
| state 检查 | `1a568..1a56c`：有符号 state >=3 进入断言 |
| state 地址 | `1a570..1a574`：UMADDL，`manager+uint32(endpoint)*0x1130` |
| **真实 state 写入** | **`1a578`：STR W2 到上述地址 `+0x2c0`** |
| 后续检查 | `1a57c..1a580`：uint32 state >3 则 BRK；负数会先写 state 再陷阱 |
| transition counter | `1a584..1a598`：`manager+endpoint*0x1130+state*4+0x135c` 的 uint32 加一 |
| 正常返回 | `1a59c` RET；正常 state 为0、1、2 |

断言字符串在 `b75fb` 为 `endPointId < maxEndpoint`，`b761e` 为
`newState < ECDMEDIABUSMANGER_ENDPOINT_CB_STATE_MAX`，关联文件字符串
`CDMediaBusManager.cpp` 位于 `b6160`。

唯一观察到的此 writer 直接 BL 是已有 SendBufMsg 中 `199b8`；其 `199b0` 从 X19
恢复 manager，`199b4` 明确传 **newState=0**。这条实际调用用于回到 IDLE。
本轮接入 case 的 newState=2 是显式 producer 入参，并非这条调用的观测值。

另外，SendBufMsg 的直接调用在 `17330`：dispatch 入口 `171e4` 的 X0 manager
保存在 X20，X4 command 保存在 X19；switch index=6 经 `17324`／`17328` 把它们
分别放入 X0／X3，再调用 `1917c`。这给出最近 caller 的真实参数路径；manager 的
分配来源和运行寿命仍由上游提供，本轮在最近写者收口。

## 实现与接线

`build.py` 调用现有 `research/ane/build_handler.py`，把有界窗口改为本 producer；
沿用 R77 目标词翻译器、Frame、Bus 与 Native。编译产物新增46条，unsupported=0。
`adapter.py` 复用现有 `handler_adapter.run`，接受调用者已有 Frame／Bus。

```python
frame.pc = 0x1a554
frame.x[0] = manager
frame.x[1] = endpoint
frame.x[2] = new_state
frame.x[30] = return_pc
adapter.run(bus, arch, frame, artifact_root=artifact_root,
            map_directory=producer_map, boundary=return_pc)
```

所有目标内存读取、写入、寄存器和栈操作由新提升的指令执行。断言服务 `291a4`
和 BRK 保留实际停止行为。

## 本轮运行结果

唯一新增 case 使用明确参数 endpoint=2、newState=2；manager backing bytes 初始为
`aa`，因此目标 state 初值为无效的 `aaaaaaaa`。目标 `1a578` 把它写为 `02000000`，
transition counter 从7变8。随后在**同一个 Frame／Bus** 只设置下一次调用的入口和
参数，接入已有 handler；state 内存没有再次由 host 写入。

handler 的 `19244`、`19284` 都读到目标 producer 写出的 state=2，SendBufMsg counter
从9变10，W24=1，执行停在已有外部服务 `935b4`，参数为 `(SP+0x20,0,0x400)`。
这个 counter 与 producer 的 transition counter 是不同字段，输出分别记录。

manager backing memory、endpoint/newState 参数、两个 null ring pointers、command、
stack 和 canary 是明确 fixture 输入；本轮减少的是手工安装有效 endpoint state，
以及手工模拟其 transition counter 更新。实际 manager 分配／ring 对象生产仍待实现。

证据：`runs/ane-producer/discovery.json`、`map/source-receipt.json`、`map/build.json`、
`checks.json`。最后一份保留 producer 写入和 handler 读取的同地址、有序 PC 记录。
旧6项 IPC 与4项 handler case 直接复用，本轮只执行上述新增接入 case。

## 重现命令

在已有 WSL `Codex-AppleResearch` 的 `researcher` 用户与已有 venv 运行；从仓库根目录：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_producer/discover.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-producer
$PY -B research/ane_producer/build.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --output runs/ane-producer/map
$PY -B research/ane_producer/check.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --producer-directory runs/ane-producer/map \
  --handler-directory runs/ane-send-buffer --output runs/ane-producer
```

`--handler-directory` 指向此前已构建、已检查的676条 handler；无需重新构建或运行其旧案例。
