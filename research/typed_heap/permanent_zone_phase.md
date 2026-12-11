# 有序祖先分支：真实record生产startup phase

本轮从`Q/typed-thread-inventory/thread-publication.json.gz`恢复同生命周期更早的
祖先：真实MSR已经发布thread，preemption=0；保存的`paused_policy_frame`
仍在永久allocator的`8085170`，尚未读取thread或增加preemption。

旧628条从preemption=1反向补永久zone的输入，归类为**依赖诊断**，仍保存在原目录。
本分支没有导入它的RAM、ticket、flags或构造结果。顺序采用dispatcher phase/log，
随后永久zone构造，最后原allocator；当前在log处等待下一输入。

## 已执行17条新增原指令

上下文ABI取真实ZALLOC/FIRST `zone_init` record：`K+ac70cb0`，编译期header为
`07 00 00 00 00 00 00 00`，认证callback slot目标`8731ac0`。
X22指向该record、X19=upto ZALLOC(7)、X20为实际global基址`K+7a92000`。
这是明确的callback上下文，完整startup游标遍历/排序尚待执行。

真实dispatcher `8730ccc..8730ce8` 读取subsystem，比较upto后减1，
由 **`8730cdc STR W8,[X20,#e04]`真正生产`startup_phase=6`**。
该变量在此之前没有有效RAM字节；只提供可写extent，未直接赋值6。

随后真实调用`805340c kernel_startup_log`。到
**`8053434 LDR W8,[X20,#120]`** 时，严格缺
**`kernel_startup_log.logged @K+abc8120`，4字节**。
log尚未返回，真实dispatcher callback slot尚未消费，永久zone构造尚未进入。
新分支的zone1 ticket仍缺，thread preemption保持0。

## 验证与现场

`Q/typed-permanent-zone-phase/checks.json`记录PASS：17条原指令的完整
Frame/RAM/有序访问字节与Unicorn一致；独立C对persistent RAM和有序访问字节一致。
`checkpoint.json.gz`保存log的完整Frame/新栈，以及原allocator Frame、架构bank、
publication记录和CPU/thread祖先Frame。旧458/628条检查均直接复用。

实现为`permanent_zone_phase.py/.c`，map已合入原永久zone构造代码，供log自然返回后
继续新祖先分支；原诊断分支的运行态数据没有进入本分支。

下一依赖是`kernel_startup_log`的`logged`生命周期。公开`startup.c:348-384`
声明其C初态为STARTUP_SUB_NONE；实际更新writer为`8053484`，在目标日志路径之后。
本轮保留缺失停点，随后应完成日志前缀，再在此有序分支执行永久zone调用块。
