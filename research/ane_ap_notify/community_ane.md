# 原社区 ANE 请求构造接入

`community_ane.py` 把目标 `OutputHost64` 产出的完整 IOVM segment 字节接到
**原始 eiln/ane 的 `ane_submit` 函数**。本轮结果在
`Q/ane-community-code/checks.json`：PASS。连接覆盖 IOVM 地址到原社区请求的
BAR/BTSP 构造，停止于 task-manager 调用边界。

## 固定源码与执行范围

项目：[eiln/ane](https://github.com/eiln/ane/tree/0dcea9976fae0b500a236a62fca69cd4d39f0809)，
pin：`0dcea9976fae0b500a236a62fca69cd4d39f0809`。
仅取得4个必要原文件，完整字节保存在
`P/sources/eiln-ane-0dcea9976fae0b500a236a62fca69cd4d39f0809/`：

| 上游路径 | 实际使用 |
|---|---|
| `ane/src/ane_drv.c:227–285` | 完整原始 `ane_submit`，函数体和签名原样选取、编译、执行 |
| 同文件 `20–21` | 原始 CMD/KRN buffer role 宏 |
| `ane/src/ane.h:48–55` | 原始 `struct ane_request` |
| `ane/src/uapi/drm/ane_accel.h` | 完整原始 UAPI 头，包括32个tile、NID、16字节粒度和submit结构 |
| `LICENSE` | 原始MIT许可文本；原文件另带各自SPDX标记 |

`Q/ane-community-code/acquisition.json` 记录每份原文件的URL、大小与SHA256。
适配器在编译前检查固定源文件hash；`build/source-receipt.json` 记录精确切片、
原行号和编译命令，`build/community-original.c` 保留原 `#line` 位置。

本地 `community_ane.c` 是软件宿主ABI：提供有限 handle→IOVM 查找、调用者明确给定
的page shift、锁深度记录。`ane_tm_enqueue` 在调用入口复制原函数构造的request，
返回 `-EINPROGRESS`；原函数随即解锁并返回该错误码。此处保存的是已经返回的
软件交付状态，checkpoint不保存C调用栈。`PendingRequest.restore` 恢复全部request
字节、各字段、来源segment、task输入及目标配置来源。

## 新增实际执行

只读取已有 `ane-program-load/discovery.json` 的原字和
`ane-notify-t8132/checks.json` 的配置证据。本轮以4组**新有限DMA-service ABI输入**
执行完整目标 `OutputHost64@fffffe0008656dc0`，每组7条，共28条原指令。
`target-segments.json` 保存每组初末GPR/SP/PC/NZCV、原字、顺序写入及segment字节。

三个低地址输入均通过目标64位formatter产生segment，再交给原社区函数：

| 软件角色 | segment地址 | segment长度 |
|---|---:|---:|
| tile0：CMD+KRN | `24004000` | `10000` |
| BTSP | `24018000` | `4000` |
| tile4 | `24020000` | `8000` |

task输入同为明确的有限Linux submit ABI：`tsk_size=1235`、`td_size=80`、
`td_count=3`、`page_shift=14`。原 `ane_submit` 实际产生：

- `qid=4`、`nid=40`；
- `BAR0=24004000`，`BAR1=24005240`，体现原16字节对齐分界；
- `BAR4=24020000`、`btsp_iova=24018000`，其余BAR为0；
- 源函数在软件enqueue边界返回 `-115`，锁深度回到0；request写入checkpoint并精确恢复。

第四组目标formatter输入为 `IOVA=100004000,length=10000`。目标保留完整64位地址；
适配器在进入社区函数前停止于 `community_32bit_IOVA_window`，防止上游
`lower_32_bits` 静默截断。另一次原函数调用以 `tsk_size=0` 实际返回 `-EINVAL`，
未到enqueue。原社区C函数共调用2次，硬件操作为0。

## 目标差异与下一依赖

T8132的已恢复配置是 `ane-type=100/variant=c0`，native DMA选择64位segment；
社区request的BAR和BTSP字段为 `u32`。本接口只接入能完整表达的地址范围，
更宽地址要求新的目标原生实现。社区TM寄存器布局、固定qid/NID及Linux task格式
尚未绑定为T8132的原生执行协议。

本轮新输入来自有限软件ABI，保留的AP/固件Bus未消费这些测试地址；真实program
IOVA、ANEH backing、原生task元数据、AP205运输与固件消费仍依赖各自producer。
完整原生请求继续需要这些输入和T8132 task-manager的目标绑定。

## 复现

在已有WSL环境、仓库根目录，仅实现或输入变化时运行：

```sh
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
P="$Q/source-recovery/recovered-artifacts"
/home/researcher/apple-research/.venv/bin/python -B \
  research/ane_ap_notify/community_ane_check.py \
  --source-root "$P/sources/eiln-ane-0dcea9976fae0b500a236a62fca69cd4d39f0809" \
  --target-discovery "$Q/ane-program-load/discovery.json" \
  --target-config "$Q/ane-notify-t8132/checks.json" \
  --output "$Q/ane-community-code"
```

保存结果直接读取即可；本轮没有重跑已有通过案例。
