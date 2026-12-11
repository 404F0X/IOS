# AVD AP 复制 helper 的真实续接

从 `Q/avd-community-irq/ap-boundary.json` 保存的两组 AP 参数接入实际
`fffffe00089602a8`。新增 helper **18条**、同 Bus 接收对象 base initializer
**74条**目标指令；**7组检查 PASS**。旧 reset／IRQ／九条 AP 地址生产块均未重跑。

这92条中3条 PAC 指令由显式软件 QARMA5 架构输入执行，其他89条由 Unicorn
执行原字。没有生产共享 SRAM；最新真实停点是源 command packet 的缺失 backing。

## 从保留边界恢复的内容

上一轮 AP boundary 保存了 X0–X3 参数、输入 X19–X21 和九条原字 trace，完整调用者
Frame 未导出。本次直接复用这些已知值及实际 BL 返回地址 `89da310`，为未保存部分
声明 `NEW_UNCAPTURED_CALLER_CONTEXT_ABI`：独立本地调用栈、带标签的 callee-saved
GPR canary、NZCV 和新软件 QARMA5 key。额外 ABI 随每份 checkpoint 保存。

receiver、packet、provider 和 SRAM 初始字节均缺失。新调用栈仅有可写区间，
其有效字节由原指令 STP 实际生产；没有预铺零值。

## 新执行链与生产状态

1. slot0、slot3 分别执行 helper 的 PACIBSP／prologue，共各6条。
   原 `89602c0: LDR X22,[X0,#0x5a8]` 停读 `0x5005a8`，保留整个调用 Frame。
2. slot0 的同一 sparse Bus 另接目标 `895e844` base initializer，执行74条并返回。
   新组件 ABI 提供 receiver／owner／provider 指针参数，实际 `895e874` 指令
   写入 `receiver+0x5a8=0x510000`；另生产 owner、vptr、flag、八组状态和索引初值。
   provider 是该组件 ABI 的指针参数，provider 对象正文尚缺。
3. 恢复原 helper 的暂停 Frame，新增6条。helper 实际消费刚生产的 +0x5a8，
   保存 `X19=0x18` 复制词数和 `X21=0x1092cf4` 目标 AVD IO offset。
   随后原 `89602d8: LDR W2,[X20],#4` 停读 packet `0x600000`。

`0x18` 是 **24个32位词，即96字节**。helper 后续每次执行 provider 的
`vtable+0x10` 写方法，再把目的 offset 加4；目标闭源代码的该循环原字在
`target-code.json`。当前源首词未读到，所以 provider 虚拟调用与目的写都尚未发生。
源 packet、provider 正文和共享队列头的实际生产者是后续依赖。

## 检查和可恢复现场

`community_irq_copy.c` 是独立可读的 helper 前缀模型。三份新 helper 阶段均与它
比较完整 GPR/SP/PC/NZCV、全部 sparse RAM 和按字节展开的有序访问。
三份严格停点另做零指令恢复，Frame／RAM／缺失读取保持一致。
base initializer 检查真实字段写者、循环结果及原 helper Frame／栈的保留。

检查发现 A64 Unicorn 的 memory-hook 停止仍可能改写 LDR 目的寄存器；新增执行器
在 code-hook 中先检查本条 load 的全部输入范围，使缺失源值在 issue 前停止。
完整 C 对照和三份零指令恢复已经通过。

Q 的 `avd-community-queue/` 保存：

- `slot-{0,3}-helper/checkpoint.json`：原 receiver 字段缺失的独立现场。
- `slot-0-base-constructor/checkpoint.json`：同 Bus 实际字段生产与保留的 helper Frame。
- `slot-0-source/checkpoint.json`：最新 packet backing 缺失现场。
- `results.json`、`checks.json`、`target-code.json`：结果、检查与新增目标原字。

每份 checkpoint 包含完整本地 GPR/SP/PC/NZCV、初始 Frame、sparse RAM、访问序列
和本次 trace。恢复时加载该 memory 与 frame 调用 `execute()`，不重复 prologue。
已有 firmware IRQ1/2 现场保持原停点；本次没有向其搬运任何内存。

## 命令

在 R 根目录使用现成 WSL 环境：

```sh
PY=/home/researcher/apple-research/.venv/bin/python
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
K=../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload
$PY -B research/avd/community_irq_copy.py --kernel "$K" \
  --boundary "$Q/avd-community-irq/ap-boundary.json" --output "$Q/avd-community-queue"
$PY -B research/avd/community_irq_copy_check.py --kernel "$K" --output "$Q/avd-community-queue"
```
