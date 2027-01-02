# 真实 bit14 发布者与 event5 启动路径

`startup.py` 在已有 Frame、CompletionMemory、串行 domain 和 fetch epoch 上执行有限目标函数。
`startup_words.py` 固定76300、884c8、87b68、877a8、87100、strcmp及75cc8等完整本地函数的目标字/反汇编；
执行器逐条操作真实寄存器、向量、栈、内存和分支，每条执行前通过 fetch gate 并核对同 backing 的目标字。
未覆盖的 opcode、callee 或架构操作保留实际 PC 停止。

## 本轮实际完成

目标证据为 `P/reconstruction/monitors/sptm-complete.asm`：

- 76300..76350：真实 PACIBSP/栈保存；76314取得a53f8，7631c LDAPR；
  76324..76334以字符串`TXM-rx`、旧kind33、新kind5调用884c8；
  返回后76338/7633c实际执行 `MOV W8,#0x4000; LDSETL X8,X8,[X19]`，恢复栈并RETAB。
- 884c8..88590：读取a5410和a5418动态区域表，用真实strcmp查名字，选择行+10的物理起点
  与行+20的页数；保存/恢复完整callee现场，真实AUTIBSP后尾调用87b68。
- 87b68..87d74：真实匹配页的 metadata kind 从33变成5；根据目标5bb50类型表的权限字节，
  调用877a8完成页权限转换。主案例包含一个真正匹配页。
- 87100真实遍历三层页表；877a8在87820写入叶PTE，实验值从`2000ff`变成`2000a3`。
  87824执行DSB ISHST，实际86c4c维护函数在86ed4选择 **VALE1IS**，随后87840 DSB ISH、87844 ISB。
  这次是真实目标选择的普通TLBI，区别于既有86eb0的VALE1ISNXS。
- 75cc8读取同backing的`4100`，75cf0再真实LDSETL发布bit15得到`c100`。
  明确物理first_avail独立案例遍历该范围的metadata，75d34发布a51a8=`204000`，
  执行AVAILABLE区域884c8调用，进入8b044。当前bit11为0，沿8b360的真实诊断到94a44→947d4。
  75e14对象构造的既有实现位于相邻模块sptm_boot_args；本轮路径在前一个真实8b044门限停止。

原始payload的callback slot `fffffff02705b938` 为authenticated fixup `8010000000072300`，
image base=`fffffff027004000`，目标76300、APIA selector0/diversity0。
本页原有检查使用完整函数调用边界。后续[真实请求调度增量](dispatch-README.md)已经执行
8efc8选择该槽、602cc加载实际调用现场和60320 BLRAAZ认证，再接入同一76300发布者。

## 实验输入和执行边界

复用已通过的owner/caller检查构造函数作为新路径的前缀，旧套件结果直接采信。
`caller_after_owner`增加可选602b0检查点，位于保存owner结果、恢复caller/SP之后、实际MOV/ADR事件参数之前。
76300实验函数调用在同一Frame/backing上执行，RETAB回到该检查点；随后真实602b0..602bc产生event5参数。
这是本页原有检查的显式实验调用边界；新增dispatch路径执行真实callback认证与调度代码。

明确输入包括EL1 guarded、有效QARMA5/base实验APIA/APIB、完整PSTATE/SP双bank、CPU指针/mode，
动态TXM-rx/AVAILABLE区域表、匹配kind33 metadata页、三层页表及有限TLB/旧访问清单。
区域表和PTE初态通过provenance PC=0的输入写入，位于runs记录的`experimental_memory_inputs`。
bit14/15全部由目标LDSETL在同一backing上实际读改写。

当前owner案例实际返回X0=`fffffff0270a8000`，75cc8需要物理first_avail范围。
该连续路径在75cc8入口保留原值，停止`NEED_EXPLICIT_PHYSICAL_FIRST_AVAIL_PARAMETER`。
另一个独立75cc8入口案例明确提供物理参数`204000`继续执行；没有从前述VA推导物理地址。

## 架构接口

PAC复用已有QARMA/QEMU认证实现。新函数的签名LR真实进入目标栈，实际恢复后重新认证；
AUTIBSP改写X30，RETAB只消费认证分支目标。配置和同世界有效APIB必须贯穿该函数。

LDSETL采用显式同domain锁保护的同步read-modify-write：值来自当前backing，实际写入后发布release事件。
RMW整体保留pending门限，失败写保留CompletionMemory未决partial-write；release事件和DSB分别记录。

普通VALE1IS使用既有有限context验证和地址/ASID/global/shareability匹配，但失效所有匹配XS条目，
完成条件覆盖全部旧XS访问。依据此前缓存的
[Arm 2025-12 VALE1IS/VALE1ISNXS](https://documentation-service.arm.com/documentation/ddi0601/2025-12/AArch64-Instructions/TLBI-VALE1IS--TLBI-VALE1ISNXS--TLB-Invalidate-by-VA--Last-level--EL1--Inner-Shareable?lang=en&rev=1)，
非nXS指令等待全部使用旧翻译的在途访问；原文已在本轮直接读取本地缓存
`runs/sptm-isa-source/tlbi-vale1is.html` 对应段落。

同步串行store/RMW完成和scope-inventory-complete为显式契约。87840保留未完成旧访问并原PC停止；
调用者明确完成该访问后再恢复。维护窗口保留已准入的不可变指令流；87844 ISB清prefetch并增加同一pipeline的epoch，
后续caller/event5逐条消费新epoch。设备异步操作和真实M4运行时上下文仍待绑定。

## 新增运行结果

[3 PASS，uid1001](../../runs/sptm-startup/20261209T224652.422515Z/checks.json)：

1. 匹配kind/PTE已更改，旧XS1访问未完成时停87840，bit14仍为0；显式完成后从原PC恢复。
2. 真正7633c发布bit14并RETAB；同Frame caller/event5读到发布值，准确停止VA/物理first_avail输入不匹配。
3. 独立物理first_avail入口完成75cc8的metadata遍历、a51a8写入与AVAILABLE调用，到8b044的bit11诊断。

```sh
python3 -S -B research/sptm/startup_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

外部P依赖沿用 `adapter.load_artifacts`；检查输出在本仓库`runs/sptm-startup`。
