# ANE target local-message initialization

已提升实际填充函数入口 `935b4` 及其共享零填充 body `93544..936d0`，共 **99条目标
指令**，unsupported=0。入口直接执行 prologue 和填充逻辑；零字节分支由 `935c8`
跳往共享 body `93544`，不是 import veneer。

新增一个完整消息接入 case 已通过：从 `25b90` 经实际 vtable、dispatch 和 handler，
执行该服务清零1024B，再完成真实字段装配，抵达下一服务 **`1a488`**，X0=manager。

## 可读语义与执行方式

入口 ABI：X0=destination，X1 的低8位是填充值，X2=uint64 长度；返回 X0 保持原始
destination。目标先创建16B frame；共享 `93544` 使用这个已有 frame，最终恢复 X29／X30。

```c
void *fill(void *destination, uint64_t value, uint64_t length)
{
    byte = value & 0xff;
    pattern = byte * 0x0101010101010101;
    // 实际目标按如下尺寸分支；所有分支写入同一个 [dst,dst+length)。
    if (length < 64) {
        // 8B stores 后以 byte stores 处理尾部。
    } else if (length < 1024) {
        // 64B head；对齐的64B STP循环；64B tail，边缘可重叠。
    } else if (byte != 0) {
        // 64B head；对齐的64B STNP循环；64B tail。
    } else {
        // 64B head；对齐的 DC ZVA 循环；64B tail。
    }
    return destination;
}
```

这段代码是可读语义说明，实际运行执行新提升的99条 target words。原 R77 machine／
Frame／Bus 和已有952条 message→dispatch→handler 源码直接复用，编译进同一 map。
本轮没有以 host memset 代替填充函数。

`93588` 是 `DC ZVA,X3`。case 明确提供64B zero-block granule；原翻译器通过架构回调
取得该值后执行目标的逐8B零写入，并保留架构事件。测试中的15次 DC ZVA 使用此显式
架构输入；没有把该值标为硬件读取结果。非零填充和其他长度分支均已提升，本轮有限
case 覆盖零填充1024B及后续消息路径。

## 明确消息输入

本例选择合法 **state1 / bufNbr0** 路径；state1 由既有 writer `1a554` 在同一 Frame／Bus
里按显式 newState=1 参数生产。两个非空 ring pointer 为输入，抵达下一服务前未解引用。
manager 分配、vptr 安装和真实状态切换仍待运行上下文。

消息只映射下列实际需要的字段，其余 command 字节和 buffer-array pointers 保持缺失：

| 字段 | 本例明确输入 | 读取用途 |
|---|---|---|
| 消息首 uint64 | `04000044` | type4；command 长度为低8位减4，即 `0x40` |
| 消息 `+0x10` | 6 | dispatch index |
| command | 消息 `+0x14` | 实际 caller 计算 |
| command `+0x10` | 2 | endpoint |
| command `+0x14` | `11223344` | `19504` 读取并复制到本地 message |
| command `+0x18` | 0 | bufNbr；跳过所有 buffer-array 访问 |
| command `+0x3c` | 0 | `194ec` 读取，计算 message 总长度 `0xd4+0` |

表中内容是明确 fixture packet 输入；没有把它们当作设备实际消息观测。

## 本地 buffer 的真实装配

设 buffer B=`handler SP+0x20`。本次 B=`304b10`。case 将栈预填 `a5`，在目标第一次
填充写之前观察到完整1024B均为 `a5`；在 `194e8` 第一个后续常量读取前观察到完整
1024B已经归零。随后目标执行：

| buffer 偏移 | 写入内容 | 目标 PC |
|---|---|---|
| `+0` / 8B | 常量原始字节 `0000000003000000`，来自目标 `b02c0` | `194f0` |
| `+8` / 4B | `0xd4 + uint32(command+0x3c)`，本例 `d4` | `194f8` |
| `+0x10` / 8B | 0 | `19510` |
| `+0x20` / 4B | `5a5af0f0` | `19514` |
| `+0x2c` / 4B | `uint32(command+0x14)`，本例 `11223344` | `19518` |
| `+0x30` / 4B | bufNbr=0 | `19518` |

检查比较了整个最终1024B及写前／清零后的快照，另核对 command `+0x3c`、`+0x14`
的准确读取地址与值。state1 分支在 `19820` BL 下一服务 `1a488`：X0=manager、
LR=`19824`；随后调用者将 W0 与 `ffff` 比较，成功时把低16位写入 buffer `+0x24`。
本轮停在服务入口，buffer 该字段仍为零。

## 证据与重现

`runs/ane-services/discovery.json` 保存实际99条指令、共享分支、装配和下一调用；
`map/build.json` 为新增99／复用952、unsupported=0、exit0；`checks.json` 为一个新
完整接入 case PASS，保存全部内存访问、完整最终 buffer 与15个架构输入事件。
旧检查直接复用。

已有 WSL 环境，从仓库根目录：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_services/discover.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-services
$PY -B research/ane_services/build.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --base-directory runs/ane-dispatch/map --output runs/ane-services/map
$PY -B research/ane_services/check.py \
  --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" \
  --producer-directory runs/ane-producer/map \
  --map-directory runs/ane-services/map --output runs/ane-services
```
