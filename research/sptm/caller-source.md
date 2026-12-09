# 60324 DAIFSet 与 owner 的真实 caller 后继

后续 event5 handler 见 [event5-source.md](event5-source.md)；本文保留调用者与栈恢复范围。

目标来源为外部 `P/reconstruction/monitors/sptm-complete.asm:202–212`：
60324 `MSR DAIFSet,#15`；60328 读取当前 CPU-data 寄存器 `s3_6_c15_c11_1`；
6032c/60330 加0x410/0x38；60334..60340 用四组 STP 保存 X0..X7 到 CPU-data+0x448；
60344 设置 SP=X29，60348 恢复 FP/签名LR并将 SP 加16，6034c RETAB。
实际 LR 返回6026c 后，继续执行 CPU-data 读取、加0x410，抵达60274 `MSR SPSel,#1`。

DAIF规则读取一手 [QEMU v9.2.0 helper-a64.c:81–99](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/helper-a64.c#L81)：
`daif_check` 为EL0检查UMA；`msr_i_daifset` 执行 `daif |= (imm << 6) & PSTATE_DAIF`。
本后端支持显式EL1/EL2，所以此次 privileged DAIFSet 无EL0/UMA分支。
[translate-a64.c:2143–2147](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/translate-a64.c#L2143)
将该指令交给上述 helper。当前后端只执行目标立即数15，设置D/A/I/F四位。

## 输入与状态连接

`caller_after_owner.CallerArch` 包装现有 OwnerPACArch，绑定相同 Frame、CompletionMemory、
backing、serial domain。DAIF来源是显式PSTATE输入，不从目标固件字节猜测：

- `context` 含完整当前操作清单 `complete=True`、`current_el`、`guarded`、`bank`、
  `banks`、`cpu_data_pointer` 和 `cpu_data_bank`。
- 被选PSTATE bank必须明确记录 `el/guarded/daif`；EL与guarded必须匹配当前context。
  Frame也须明确记录匹配的 `current_el/guarded/pstate_bank/daif`；其他bank保持原值。
- 当前世界CPU-data指针与同一bank绑定，由调用者提供；当前地址来源仍是运行时输入。
- Caller和owner配置必须选择同一运行EL；每个PAC上下文仍必须提供自己的有效APIB
  key及已有控制输入。当前EL2 guarded/key要求复用 `owner_pac.py`，不从bank标签派生key。

DAIFSet从当前选中bank与Frame一致的旧值计算新值，同步写回二者，记录独立
`pstate-daifset`。缺context、缺值或bank错配在60324停止；NZCV/Q/GPR及其他bank不受该操作修改。
DAIFSet后逐条执行目标caller后继，所有compiled fetch沿用owner返回前发布的同一ISB epoch，
每条核对当前backing中的目标指令字。

Caller的602cc PACIBSP/6034c RETAB也复用现有明确QARMA认证，实现签名栈帧的实际生产与消费；
在 `owner_pac.py` 中抽出可由子类指定的确切site集合，默认owner两个site不变。
Caller RETAB保留签名X30，把认证结果作为PC。

## 新增直接实验

```sh
python3 -S -B research/sptm/caller_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[20261209T214825.397036Z，新增2例PASS](../../runs/sptm-caller/20261209T214825.397036Z/checks.json)：

- 缺context及错误bank都停60324，原Frame、DAIF与各bank保持；补齐同一实验输入后在原state继续。
- 同一state/backing执行DAIF `0x80→0x3c0`，四组真实STP保存owner返回的X0..X7，
  从caller栈恢复FP和签名LR，SP恢复到 `fffffff0270c8000`；6034c认证成功返回6026c，
  继续至60274，停 `NEED_EXPLICIT_SPSEL_AND_STACK_BANKS`。
  另一个PSTATE bank仍为0x40，NZCV/Q保持，owner/TLBI/ISB前缀各执行一次。

该实验先执行确切602cc..602d4入口片段，真正生产caller签名栈帧；
然后以显式参数与调用前DAIF状态进入60320 BLRAAZ调用边界。
602d8..6031c的参数加载/DAIF准备未执行，不能称为完整caller初始化。
60320调用认证与其他callee PAC继续使用原显式fixture，owner和caller两对返回签名由QARMA计算。
整个路径为EL1 guarded实验，真实M4的运行EL、guarded key/CPU-data与PSTATE初态仍未知。

下一操作60274会选择活动SP，当前缺当前PSTATE.SP及该EL/guarded世界的SP_EL0/SP_ELx
bank值与绑定，故保留原PC/SP和先前完成的DAIF/内存效果停止。未补造栈bank或ERET现场。
初次运行的ADD #0x410字常量抄写缺一个十六进制位，已修为目标字91104108；失败目录保留。
旧检查及旧QEMU auth比较直接复用。

## 60274 SPSel相邻增量

`CallerArch.stack_context` 新增当前世界的明确栈清单：`complete/current_el/guarded/world_bank`、
当前 `pstate_sp`，以及完整的 `SP_EL0` 和 `SP_EL{current_el}` 两个64位、16字节对齐值。
Frame必须同时提供一致的 `pstate_sp/active_sp_bank/sp_world_bank`，当前活动bank值必须
等于已经执行到60274时的live SP。清单缺失、未知incoming值或live绑定不符均在原PC停止。
这里的世界/bank绑定来自调用者输入，未推导Apple guarded世界的实机栈bank。

一手 [QEMU v9.2.0 internals.h:411–427](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/internals.h#L411)
的 `update_spsel` 先保存当前EL的working SP，再更新PSTATE.SP并恢复新选择的SP；
[helper.c:5452–5455](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/helper.c#L5452)
将SPSel写入交给这个函数。本后端在所有输入验证后按同样顺序保存live SP、切换选择位、
加载incoming SP；6027c的真实MOV SP,X9随后同步更新当前活动bank。

`resume_60274` 消费原caller checkpoint的同一fetch epoch，逐条核对并执行目标后继：
60278从当前CPU-data+0x428加载保存的SP，6027c写入SP；60280读取nesting计数并执行两次
有符号比较/自旋分支；按实际计数选择+0x78或+0x130上下文，602a8恢复FP/LR，
602ac清零当前CPU-data+0x418，设置event5和零参数，602b8实际ADR产生LR=602c0，
602bc实际分支到8e918，停在下一条PACIBSP之前。本批在这个架构操作边界收束。

```sh
python3 -S -B research/sptm/caller_spsel_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[新增2例PASS](../../runs/sptm-spsel/20261209T215323.610151Z/checks.json)：

- 缺栈清单、incoming bank未知和live SP绑定错误均停60274，Frame/bank/内存不变。
- 实际checkpoint的SP_EL0/live SP为 `fffffff0270c8000`，显式实验SP_EL1为
  `fffffff0270c9000`；SPSel保存前者、切入后者。随后60278读取backing当前保存值
  `fffffff0270c8000`，由目标MOV SP更新活动SP_EL1；未直接填最终SP。
  backing原有nesting值0进入正常分支，完成上下文读取/清理并抵达
  `fffffff02708e918 NEXT_ARCH_OPERATION PACIBSP`，LR由实际ADR产生为602c0。

新检查复用 `caller_checks.prepare_owner_return` 构造连续live checkpoint，不调用旧检查run；
owner、DAIF、TLBI、ISB前缀在本次新路径各执行一次，恢复60274之后不重放它们。
初次检查发现602b0目标字应为MOV X0的d28000a0，已修正；失败目录保留。
本次未执行8e918的PACIBSP。真实CPU/世界、SP bank和异常现场绑定仍待提供。

## 本批审查的两项修复

当完整stack_context在60324入口前就已存在时，60344的MOV SP及60348的LDP post-index
现在统一经过 `CallerArch.set_sp`，同时更新live SP和当前活动bank；未知bank清单仍在60274停止。
60324后继不再在成功SPSel后返回旧PC：`resume_60274`成功后明确推进至60278，衔接
独立 `resume_60278`，该入口供后继读故障处理后恢复使用，不重复SPSel。

[新增1个联合回归PASS](../../runs/sptm-caller-stack-regression/20261209T220114.554643Z/checks.json)
覆盖两项缺陷：从已有owner返回checkpoint开始就绑定SP_EL0=`fffffff0270c7ff0`，
60348后活动bank同步为`fffffff0270c8000`，SPSel成功保存这个真实post-index值。
在60278实际数据读取处注入故障，确认PC已是60278且SPSel只发生一次；显式解除故障后
从60278继续到8e918 PACIBSP前，SPSel仍只有一次，DAIF/owner/TLBI/ISB均未重放。
旧通过检查未重跑。

```sh
python3 -S -B research/sptm/caller_stack_regression_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```
