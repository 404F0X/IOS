# request9 的 DIAG_LOCK 恢复路径

从 `Q/dart-error-status/diag-lock-needs-real-recovery-target.json` 的同一 Bus、真实 `7aa9c` 暂停 Frame 续接。新增 **6项 PASS / 551次原字访问**，旧975次执行数为0。`checks.json` 保存每条路径的完整 context 对照、寄存器事务、Frame 和停点。

## 实际生产与硬件操作

`7aa9c` 取得 CPU owner，向 context 内的两槽命令队列提交恢复命令，再循环调用调度器 `7ac2c`；调度器通过 `7b0c8` 查询各 instance 状态。原命令描述符为三个64位数 `{0,0,0x40000000000}`，实际 memcpy 到 context+a5c 后，命令字 context+a70=`400`。

原 `7adb0` 将 **`TLB_OP(+80)=400`** 依次写入三个 DART instance，每次执行 DSB 并检查 CPU feature bit36。固定 m1n1 `hw/dart8110.py:66,78-79` 定义 BUSY=bit31、OP=bits10:8、OP4=flush/unlock。DIAG_LOCK 恢复由该硬件命令触发；写后的 DIAG_LOCK/BUSY 状态仍需硬件输入。

实际软件功能分支输入如下：

- 沿用父现场 GXF_STATUS=0，目标真实选择 TPIDR_EL2；明确软件 CPU-context ABI 提供 TPIDR_EL2=`7b000000`、CPU index=3。`7aaec` 原 CAS 产生 owner token=`1|(3<<1)=7`。
- 三个 instance 使用显式软件 MMIO 映射 `7a000000/7a010000/7a020000`；pre-command TLB_OP 均为0。这些值描述本次命令发出前的 idle 状态。
- 每次 TLB_OP 写入后，读取资格立即失效。**没有提供任何 post-command completion**，旧 pre-command 值不能再次消费。
- CPU feature 与 context metadata 在本方法 ABI 中保持稳定；instance count=3，沿用本轮归档数量。

命令实际发出后，调度器先清 queued bit，再置 inflight bit、写 slot index、释放自身锁；外层实际再次调用调度器。下一次 `7b190 LDR W17,[X17,#80]` 在 instance0 严格停住，缺写后的硬件状态。

此时：owner=`7`，scheduler lock=`1`，queued bitmap=`0`，inflight bitmap=`1`，slot index=`0`；PC=`fffffff02707b190`，SP=`5000fda0`，X17=`7a000000`。`checkpoint.json` 是完整保存的这一后继。

## 六条新增路径

| 输入分支 | 原字访问 | 实际结果 |
| --- | ---: | --- |
| 原保留 Frame | 16 | `7ab90` 缺 TPIDR_EL2，尚未取得 owner |
| 明确软件 CPU 输入 | 124 | 原 CAS、LDSET、memcpy、SWP 生产 owner、descriptor、队列；`7b190` 缺首次 TLB_OP |
| 三 instance pre-command idle | 327 | 实际三次写400、两次调度器进入；严格停首次 post-write TLB_OP |
| pre-command BUSY=`80000000` | 4 | 实际 BUSY 路径至 `7b1b8`，缺 CNTVCTSS_EL0；未填 timer |
| 明确软件 context mode2 | 49 | 目标自身 mode2 分支跳过命令处理，实际 CAS 释放 owner、自然返回原 request9 尾调用；X0=1，SP/callee-saved 恢复 |
| 明确已有 owner token9 | 31 | 原 CAS 拒绝冲突，token9 保留，至 `7ac28→94a64` assert 边界 |

mode2 是独立的函数输入分支。三实例正常命令分支保持 inflight，等待真实硬件后继。

## 执行与独立 C

`diagnostic_lock.py` 绑定实际 `7aa9c..7b0b4`、`7b0c8..7b418`、原 memcpy `6bb30..6bdfc` 及 `6dc28` trampoline；静态 poll 表 `58eb8` 和 branch 表 `7b0b4` 来自目标文件。外部 assert helper 保留调用边界。

Unicorn 使用 MAX 软件 CPU 模型直接执行原 LSE CAS/LDSET/SWP/LDCLR 指令。独立 `diagnostic_lock.c` 覆盖本次恢复命令、稳定三 instance / feature0、mode2 和 owner 冲突的有效输入域。每个 target 先完整落盘，然后 C 对照 **全部4096字节 context、完整寄存器 read/write / DSB / feature 顺序、owner、队列、inflight、语义停点**；返回分支另外核对 X0、SP 和 callee-saved。完整 GPR Frame、调用栈及 RAM 来源保存在 target；C 是函数行为模型。

本轮同时修复本组件 Unicorn 严格读的恢复：从 memory hook 调用 emu_stop 后，Unicorn 仍可能改变未完成 LDR 的 destination。现在保存读前寄存器并在暂停后恢复。最早124次保存现场的 X17 据已记录的 effective address `7a000080` 减原偏移80恢复为 `7a000000`，未重跑该前缀。原有错误恢复尝试保存在 `*-aborted-LDR-diagnostic.json`；实际新现场记录 `engine_resume_repairs`，后续暂停保存读前 Frame。

## 资产与下一输入

`Q=C:/Users/Color_Fox/apple-research-generated/20261210`，本组件输出 `Q/dart-diagnostic-lock/`。`*-experiment.json` 保存新增输入假设，`*-target.json` 保存原字执行，`.json` 保存通过对照和可恢复 state。父 ERROR W1C 标签和原生缺 ERROR 的原现场均沿用。

恢复：`DiagnosticMethods.restore(kernel, json.load(checkpoint)['state'])`。当前下一输入是 **instance0 TLB_OP 写400后的实际状态**；BUSY 分支还缺 counter / timer；原始 source-world CPU context 和硬件 MMIO 尚未由 native startup 生产。
