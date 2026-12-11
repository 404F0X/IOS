# 从目标 AVD WFI 现场接异常

直接恢复上一轮两份 WFI 的 Frame、RAM 和有效字节集合，执行六个明确离线 IRQ 输入。
新增 **24 条 Thumb 原指令**；IRQ1/2 停在实际缺失的共享 SRAM 队列头，IRQ5 的
真实 `BX LR` 经基本异常帧返回 Thread，再执行原循环分支回到 WFI。
另执行 **18 条 AP ARM64 原指令**，生产目标命令槽地址，停在实际复制 helper。
两份 reset 均未重跑。

## 异常入口的来源与有限 ABI

VTOR=0 来自已保存目标 `0xe000ed08` 写；NVIC ISER 的 IRQ1/2/5 使能来自同一
现场实际写请求。IRQ 编号／到达事件是新的离线异常输入，AP 触发关系仍待绑定。

上一轮没有导出 CONTROL、PRIMASK、BASEPRI、FAULTMASK 和 CCR。调用者必须显式
提交 `bank-abi.json`，内容声明 `NEW_OFFLINE_PRIVILEGED_THREAD_MSP_ABI`：
privileged Thread、MSP、无 FP、无嵌套、CONTROL/PRIMASK/BASEPRI/FAULTMASK 为0、
CCR.STKALIGN=1，且此输入 IRQ 可投递。PSP 未被消费，输出中的 PSP 只是引擎值。
上述控制 bank 取值属于新 ABI。

异常在 WFI 完成后接受，堆栈返回 PC 是保存的 WFI+2。基本帧依次保存
R0–R3、R12、LR、PC、xPSR。两份旧 SP 都是8字节余4，实际新帧在旧 SP−36，
stacked xPSR[9]=1，额外4字节保留原内容。Handler 的 IPSR 设为 IRQ+16，
LR=`0xfffffff9`，MSP 指向基本帧。

`community_irq_frame.c` 独立计算堆栈和返回；C 与实际保存帧逐字匹配，另检查
本来8字节对齐的输入。架构范围限于此基本帧；NVIC active/pending 在软件边界记录。

## 新增原字执行结果

| revision | IRQ | 真实 handler | 已执行指令 | 停止 |
|---|---:|---|---:|---|
| 0x198 | 1 | 0x9031 | 6 | 0x9042 LDRD，缺 0x10002894 |
| 0x198 | 2 | 0x9941 | 4 | 0x994c LDRD，缺 0x1000108c |
| 0x198 | 5 | 0x993f | 2 | BX LR／异常返回／Thread分支后停 WFI 0x454 |
| 0x1a0 | 1 | 0x9b09 | 6 | 0x9b1a LDRD，缺 0x10002894 |
| 0x1a0 | 2 | 0xa403 | 4 | 0xa40e LDRD，缺 0x1000108c |
| 0x1a0 | 5 | 0xa401 | 2 | BX LR／异常返回／Thread分支后停 WFI 0x47c |

表中6/4条不包含未完成的 LDRD。四份 handler 保持 active，基本帧及 handler 自身
PUSH 均保存在新快照。IRQ5 的两条包括真实 BX LR 和返回后的一条 Thread 原分支。
Unicorn 2.1.4 执行 EXC_RETURN 时报告 `UC_ERR_EXCEPTION`，本适配器在该边界
检查真实 BX LR 原字、EXC_RETURN、IPSR 和帧，显式完成架构 unstack。
返回后的所有旧导出寄存器与原 WFI Frame 一致。

`restore_checkpoint()` 可直接恢复新 active IRQ。四份缺失现场均检查不提供新输入的
恢复：零条指令完成，寄存器／RAM／停止读取逐字保持。新增检查共 **12组 PASS**。

## AP 侧新连接

同目标 AppleAVD 的 `fffffe00089da098..89da0e4` 构造并读取
AVD IO offset `0x109108c/0x1091090`、`0x1092894/0x1092898`。
它们与固件 IRQ2／IRQ1 访问的 SRAM alias `0x1000108c/0x10002894` 给出相同
队列头偏移。这些 AP 参数是 AVD IO offset。

AP 原块 `fffffe00089da2ec..89da30c` 实际执行两组显式寄存器 ABI（slot0、slot3），
各9条，生产 `x1=0x1092cf4 + slot*0x60`、`x3=0x18`，真实 BL 到
`fffffe00089602a8` 时保存。receiver／frame 指针为局部 ABI；复制 helper 尚未执行，
共享队列头仍没有真实生产者。

目标 mailbox 发送方法 `fffffe00089cad2c` 已定位：选择对象字段+0x44/+0x50作
ready读取，随后取+0x48/+0x54交给 `fffffe000899ada0` 的虚拟 IO 写接口。
目标构造器常量表 `fffffe0007167840` 加默认 base `0x1080000`，对应+0x48/+0x54
的 AVD IO offset 为 `0x10a0054/0x10a006c`。代码窗口与原表在
`ap-boundary.json`，实际 provider／MMIO 写及这些端口到固件 IRQ 的连线仍待执行。

下一依赖是目标共享 SRAM backing／队列头的实际发布者、复制 helper 与 mailbox
provider／IRQ 路由；当前没有把 AP 局部 ABI 回填进已保存固件现场。

## 文件与复现

全部结果在 `Q/avd-community-irq/`：`results.json`、`checks.json`、
`ap-boundary.json`；每个 `revision-*-irq-*/` 保存新 RAM、寄存器、有效字节和 trace。
源现场来自 `Q/avd-community-code/`，社区源码仍使用原固定 pin。

在 R 根目录使用现成 WSL Python：

```sh
PY=/home/researcher/apple-research/.venv/bin/python
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
SRC=../recovered-artifacts/sources/eiln-avd-e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270
$PY -B research/avd/community_irq.py --source "$SRC" \
  --saved-root "$Q/avd-community-code" --output "$Q/avd-community-irq" \
  --bank-abi "$Q/avd-community-irq/bank-abi.json"
$PY -B research/avd/community_irq_check.py --source "$SRC" --output "$Q/avd-community-irq"
$PY -B research/avd/community_irq_ap.py \
  --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload \
  --output "$Q/avd-community-irq"
```
