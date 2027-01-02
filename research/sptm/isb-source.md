# 86c0c ISB：有限上下文同步与真实后继

[Arm DDI0602，2025-12，ISB](https://developer.arm.com/documentation/ddi0602/2025-12/Base-Instructions/ISB--Instruction-synchronization-barrier-)
（已读取[官方内容API](https://documentation-service.arm.com/documentation/ddi0602/2025-12/Base-Instructions/ISB--Instruction-synchronization-barrier-?lang=en&rev=1)）
将ISB定义为PE流水线刷新及上下文同步事件；Operation调用InstructionSynchronizationBarrier，
并列出启用BRBE时的额外行为。本后端支持BRBE关闭的有限上下文，不补造控制寄存器值。

## 支持契约与可见状态

`isb_sync.ISBArch`绑定原Frame、CompletionMemory、finite TLBI和NXS provider。
调用者必须提供完整上下文清单：

- 翻译上下文为当前明确的实验regime/VMID/security/granule/控制输入；
  没有其他控制寄存器/上下文改动，BRBE关闭。
- instruction-fetch使用同一不可变T8132/21G101目标代码；compiled dispatch声明来自
  同一目标。动态改码、自修改代码及其他未列上下文变化不在本次支持范围。
- pipeline状态显式包含epoch、带同一目标代码标识/epoch的prefetched work、
  先前可见的PTE/TLBI/DSB frontier。该队列为实验输入，不是目标硬件采样。

同步前校验已有PTE写→TLBI发行→旧XS0完成→DSB ISHNXS完成的域内证据及原请求绑定。
缺清单/完成状态时停在86c0c。成功时清空旧prefetch队列、递增epoch，发布当前frontier；
完整CPU Frame保持不变。GPR/Q/SP/NZCV和PAC值不由该模块生成。

epoch会被后续compiled-block/dependency取指准入实际消费：token必须等于已发布epoch，
代码/dispatch清单、翻译上下文和frontier必须仍与发布时一致；未同步、旧token或上下文
变化会拒绝。该机制是固定compiled dispatch的上下文准入，不宣称动态逐指令取指执行器。

## 后继代码与执行

原始目标 `P/reconstruction/monitors/sptm-complete.asm:39684–39696`：
86c0c ISB后，86c10清零W21；86c14按flags分支；正常路径86c24设置返回值、
86c28..86c38恢复寄存器/SP，86c3c RETAB。`resume_86c0c`按这些指令继续，
经现有显式PAC provider使用实际LR返回8f9e8。

`owner_after_metadata.py`接同一个owner的8f9e8后继，保持冻结R175 `owner.py` 对应
局部body及原Frame/Bus/架构ABI；调用已有R178/R183本地callee，不重放callback、PTE或TLBI。
本轮路径经已有checked-zero closure清零目标16KB、将frame kind写为19，
随后在8fbd0 STLRH的真实缺失release-store接口停止。
该指令需 `release_store(pc, address=x19, width=2, value=0)`；
本次x19=`fffffff0270b0000`，停止时锁值仍为1。

## 直接检查

```sh
python3 -S -B research/sptm/isb_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[新增2例PASS，uid1001/gid1002](../../runs/sptm-isb/20261209T210020.549274Z/checks.json)：
缺上下文清单停86c0c，原Frame及旧prefetch保持；提供清单后同步epoch0→1并消费20次
取指准入，metadata实际返回owner，最终停8fbd0。PTE和TLBI各执行一次。
另验证同步前fetch、BRBE未支持副作用、发布后代码上下文变化、旧epoch token均被拒绝。

真实目标的流水线、控制寄存器、TLB/旧访问和PAC输入仍未知；这些案例沿用明确实验状态。
此前通过结果直接复用，本轮到STLRH收束。

## Repeated synchronization window

The ISB frontier associates the newest PTE write with TLBI requests issued after that write and before the current DSB. Historical requests remain covered by cumulative checks, but the first historical TLBI does not delimit later windows. `isb_window_checks.py` adds one artifact-independent component regression: two consecutive synchronizations produce epochs 1/2 and window request IDs [1]/[2]; missing or late second TLBI, an uncovered PTE write and stale fetch tokens are rejected. Run `python research/sptm/isb_window_checks.py` under the existing WSL analysis environment. The saved result is `runs/sptm-isb-window/20261209T210645.271845Z/checks.json`. This regression fixes the issue found in the single scoped diff review; previous cases were reused.
