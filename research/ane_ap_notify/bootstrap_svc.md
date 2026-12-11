# 同 Bus 的 VBAR 原写者与真实 SVC/vector

执行前实验与ABI在 `Q/ane-bootstrap-svc/experiment.json`。
恢复已完成bootstrap_eret现场，先保留完整原生9B764缺VBAR Frame；
旧前缀guest0。以明确初始化函数块组件ABI，在独立软件栈
7D900000+10000执行实际949FC..94A0C。VBAR值由目标ADR和MSR
生产，没有直接给架构寄存器填92800；完整94920/native启动仍缺。

SVC复用 `ane_exception.architecture.EL1State.enter_svc`，状态转移
保持原样；唯一适配是receipt对未改变的未知FAR输出None，而不是
要求fixture的FAR0。ESR由SVC语义真正生成，MDSCR等未生产值不补。
随后执行真实92800 vector、context save和scheduler，原字/Unicorn
逐段比较全部Frame/RAM/有序写。独立C核对SVC状态及完整348B context。

`restore_checkpoint(payload,artifact_root,directory)` 返回
`saved,bus,arch,frame,engine`，完整同Bus末尾现场guest0。原factory
挂起Frame和config/factory live栈保留，selector组件入口上游的真实
IRQ与旧bootstrap context save仍未补成native启动全链。

```text
python -B research/ane_ap_notify/bootstrap_svc.py
```

## 实际结果

**758条新原字/Unicorn PASS，另1次复用SVC架构语义/独立C PASS**。
已有前缀执行0。实际949FC ADR计算92800，94A04 MSR真正把该值
发布到本Bus架构VBAR，94A08执行目标DAIF操作。每个首次缺失架构
操作先保存严格Frame，再开放相应精确规则。

原 TASKTERMINATOR `9B764` Frame 的 PSTATE为 **80000084**。
真实SVC模型产生：**ELR=9B768、SPSR=80000084、ESR=56000000**，
PC转到本镜像 **92800**，handler SP为既有软件bank **7D80EF00**，
模式EL1h/SPSEL1、DAIF=3C0。GPR/SIMD/RAM在架构投递时保持不变。
FAR始终None，MDSCR没有提供。

真实vector/context-save把TASKTERMINATOR全部31 GPR、32 SIMD、
SP/ELR/SPSR/CPACR/FPSR/FPCR写入其既有native context **D8F78**。
独立C从原context种子和SVC前完整Frame构建期望，比较**全部348B**，
包含末尾未写区，PASS。

实际 **92C7C→947EC** scheduler选中唯一ready的优先级13 worker
**D89D0**，真实更新current/TPIDRRO/CONTEXTIDR，再经真实vector
尾部返回，恢复该worker的native context **78076D08**。末尾为
**92D60 ERET**，尚未执行这次ERET；已恢复字段：

| 字段 | 目标实际值 |
| --- | --- |
| TPIDRRO_EL0 | 78076D08 |
| CONTEXTIDR_EL1 | 2 |
| ELR_EL1 | 9C254 |
| SPSR_EL1 | 4 |
| SP_EL0 | 78135610 |

`bootstrap_svc_check.py` host-only guest0恢复 **2,174,709B，PASS**。
C遍历完整64个head和3个线程节点，复算backlink/优先级/mask/count；
核对TASKTERMINATOR和bootstrap仍state3，worker state0，ready
count1/mask2000。全部head和node在本次vector/selector保持原值，
原始字节比较与C结构校验都通过。独立C同时解码worker的31 GPR、
32 SIMD和6个系统寄存器，与实际restore末尾一致。

完整旧缺VBAR Frame：`native-SVC-missing-VBAR-boundary.json.gz`；
VBAR生产后原SVC Frame：`native-SVC-with-produced-VBAR.json.gz`；
架构投递：`actual-SVC-delivery-to-native-vector.json.gz`；当前完整
Frame/RAM/架构：`checkpoint.json`。每个stage另存全部有序访问和PC
序列。config/factory live栈及factory挂起Frame保持完整。

恢复API的arch仍提供已复用的 `eret(frame,word)` 方法；下一步可在
本Bus使用实际worker字段执行ERET。factory尚未返回，VBAR初始化
块ABI、早先selector组件入口及旧bootstrap context保存缺口继续
明确保留，完整native启动没有被补成已完成。

```text
python -B research/ane_ap_notify/bootstrap_svc_check.py
```
