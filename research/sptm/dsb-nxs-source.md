# 86b5c DSB ISHNXS：来源与有限后端

目标已有反汇编：`sptm-complete.asm:39640–39641` 为 `86b5c d5033a3f DSB ISHNXS`
及 `86b60 B 86c0c`；`:39684` 为 `86c0c ISB`，`:39685` 才是清零 W21。
本增量直接使用这些已确认目标字/分支，没有重新验证编码。

## 主资料

- [Arm DDI0602，2025-12，DSB](https://developer.arm.com/documentation/ddi0602/2025-12/Base-Instructions/DSB--Data-synchronization-barrier-)
  （实际读取 [官方内容API](https://documentation-service.arm.com/documentation/ddi0602/2025-12/Base-Instructions/DSB--Data-synchronization-barrier-?lang=en&rev=1)）：
  Memory nXS 类要求 FEAT_XS，解码为 All access types、nXS=true；ISH为inner-shareable。
  这与前置86b38的store-only门限不同。
- [Arm共享内存伪代码](https://documentation-service.arm.com/documentation/ddi0602/2025-12/Shared-Pseudocode/shared-functions-memory?lang=en&rev=1)
  的 DataSynchronizationBarrier 是 `impdef` 后端接口，接收domain/types/nXS参数。
  接口体的return不是可直接采用的NOP实现；本模块明确其自身后端完成契约。
- 沿用本地 [TLBI官方说明缓存](../../runs/sptm-isa-source/tlbi-vale1is.html)
  的Purpose段及 [TLBI来源说明](sys93a9-source.md)：发行、匹配旧XS0访问完成、DSB等待分开。

## 本增量行为

[`dsb_nxs.py`](dsb_nxs.py) 的 `NXSArch` 沿用
`barrier(pc, operation, same_state)` ABI，绑定同一个FiniteTLBIArch、CompletionMemory、
底层memory和完整Frame。其显式scope inventory必须声明：

1. 清单完整；普通访问全部经过此CompletionMemory并服从synchronous-return契约。
2. 此issuer此前TLBI request清单由同一个finite provider完整提供，并与域内发行事件相符。
3. 其他异步/设备操作有显式清单；本后端只支持该清单为空，存在其他类别则停在原PC。

同域锁提供序列位置。普通Bus read/write/atomic/acquire必须已返回，pending调用或
未决partial-write会阻止屏障。TLBI旧翻译访问单列：调用`observe_completions()`只读取
调用者提供的完成位，保留原绑定，不会把任何访问改成complete。
request仍pending时记录barrier-wait并停在86b5c，不产生completed-barrier。
只有清单中明确的TLBI旧XS1访问可从此TLBI等待中排除，不能推广成任意异步设备均可排除。

条件满足后，记录独立completed-barrier事件，Frame不变。
`resume_86b5c(route)`从原PC重试此屏障，然后执行真实`86b60 B 86c0c`；
该DSB增量当时在ISB处停止；后续有限上下文同步与原尾声见 [isb-source.md](isb-source.md)。
owner/callback/PTE/TLBI前缀不重放。

## 实际结果

```sh
python3 -S -B research/sptm/nxs_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[2例PASS，uid1001/gid1002](../../runs/sptm-nxs/20261209T205233.153916Z/checks.json)。新增两个直接案例：
原始owner链在XS0 pending时停86b5c；显式caller-completion事件后，同一Frame/Bus恢复到
86c0c ISB，TLBI发行/PTE/既有PAC操作均未重放。另在同一个held PC验证缺scope清单、
已知未建模device-write均被拒绝，Frame、request和失效项保持原值。

沿用既有实验EL/EL2、trap控制、TLB/XS与PAC/CAS fixture，真实目标运行架构状态继续未知。
旧case未重跑；这里只复用其输入定义和通过证据。
