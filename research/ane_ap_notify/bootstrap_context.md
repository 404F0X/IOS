# Bootstrap context原生产者与严格边界

执行前假设：有限bootstrap从9B280清零入口开始，绕过9B274/298两个
真实分配和9B29C的thread+48写者；后续selector因此读到0。
新输入分支回同链仅清零record后的有序祖先，由实际7C14..7C30 caller
调用9B200/9B224，真实分配B0线程record及348B context，原字初始化。
CurrentEL/完整启动架构缺失就保存Frame，不补成已有线程上下文。

7B84配置wrapper在1CB34配置基类返回后，7C14传`System Thread`、
entry sentinel1、argument0、stack0/size0、priority1。9B200再实际
清X6/X7。9B2D0检查current sentinel4，9B2E8读取目标D4120的
DAA70 boot-stack和B0170的64KiB。该路径和旧有限priority0 record不同。

当前worker严格现场、完整已保存worker context、config/factory栈、
factory等待Frame独立保存在native-selected-bootstrap-missing-context.json.gz。
新分支不向其补context，不迁用其RAM；新的实际构造结果保存在checkpoint。
两分支恢复接口：`restore_checkpoint(payload,artifacts,directory)`；
`history_state=True`恢复原94878状态，两者均guest0。

详细执行结果见Q/ane-bootstrap-context/checks.json，原字绑定在source.json。
每stage先保存完整-target.json.gz再运行原字Unicorn核对；checker可以
从缓存继续。分配/基础构造无返回服务。有限输入沿用本链software guard、
DAIF80、独立调用栈；target文件和冷S_ZEROFILL逐次在严格停点后登记。

## 本次结果

**1404条新原字/Unicorn通过**，24个保存的stage。实际9F6F4/9A3C4
分配线程 **D9830**、context **D94E0**；9B29C真实写入
**D9878=D94E0**。线程B0字节及context348字节独立C完整比较通过。
thread priority1、state0/mode1、inlineTLS=D9880；实际boot stack
DAA70/10000，9B2FC仅poison头16B，原file-backed `_rtk_init_stack`
作为冷存储来源。两次分配的真实header为B8/350，未提供allocator返回。

严格停点为 **9B3A0 `MRS X8,CurrentEL`**，error3/detailD5384248。
此前context已经清零，X0=0/X1=1、LR poison7777777777777700、
CPACR300000均由原字写入；SPSR/SP/ELR和TPIDRRO尚未生产，current
D9E28仍为原文件sentinel4。原初始化CPU的EL/SPSel需真实启动上下文。

原构造器9B3BC/3C0后续会写SPSR、SP和ELR9C254；原9C25C
`BLR X1`使用入口参数。首System Thread的X1是**sentinel1**，所以
constructor初始context也不能代替已运行factory的保存现场。native路径
必须在首次切出前由实际exception-save覆盖其运行状态。
9B3C8是首线程TPIDRRO发布，92BCC..92C2C是已绑定exception-save
后半部；旧selector组件跳过的原bootstrap异常保存仍是独立缺口。

`ordered-factory-before-first-selector.json.gz`保存原9B760等待祖先。
当前worker完整Bus保留 **2,174,709B**、新prefix Bus **201,113B**；
恢复/C检查均guest0，config/factory两个64KiB live栈与原Frame一致。
修正一次loop边界Unicorn checker数字end-address和一次C ABI形参数量时，
均只消费已保存target，未重放guest。恢复检查在`restore-check.json`。

```text
python -B research/ane_ap_notify/bootstrap_context.py
python -B research/ane_ap_notify/bootstrap_context_check.py
```
