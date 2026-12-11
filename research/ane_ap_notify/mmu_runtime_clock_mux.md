# 同reset clock mux与参考时钟校准

`runtime_clock_mux_reference` 实现目标 ANE 固件 `99b98..99d70` 的完整八项
command分派，并执行 `9e0cc` 的读时钟/单位转换、`9e0f4` 的设定时间、
`9e060/9e098` 的绝对期限到相对期限转换。固件UUID为
`ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。

结果：`Q/ane-mmu-runtime-clock-mux/checks.json` 中
`PASS_CLOCK_MUX_FUNCTIONS_AND_SAME_RESET`。21组新函数ABI累计1607条原指令；
真实same-reset构造使用缓存目标，新增主线guest/父前缀重放均为0。

## 实际对象与分派

名称由已执行的数据流还原，不作为Apple原始符号声明。

| command | 实际行为 |
|---|---|
| 1 | 空`+38`写入默认clock `d9d08`，空`+40`写入默认event timer `da328`；初始化可选`+20`参考clock，按`+30`选择记录两次时间或校准，再初始化可选`+28` event timer |
| 2、3 | 返回0 |
| 4 | 调用真实`9ccb0`查询deadline；失败清`+50`，成功记录并启用/设置可选`+28`；存在参考clock时记录本地时间到`+48` |
| 5 | 按参考clock修正本地clock，以有符号最大值保持`+48`下限；mode1且参数`0x10`使用`+58 + reference_now - +60`，其他mode1分支先执行真实clock command3；再恢复`+50`期限并关闭可选`+28`的模式 |
| 6、7及范围外 | 返回`0x80000003` |
| 8 | 按原`vtable[X2]`读取方法地址并写入X3，缺字节严格停止 |

原始分派表位于`b424e`，8字节为`00 64 64 19 1e 2f 2f 31`。
C运行时通过read接口读取此表，不用第二份手写command到结果映射。
`+48/+58/+60`的算术保留64位回绕及有符号比较。

## 真实C调用连接

已存在的 `runtime_timer_reference` 被直接链接调用，覆盖`94630/99950`初始化、
`94644`的有限counter读取、`99a9c`设时、`99b4c/99b70`单位转换及pure-virtual
诊断。内存、有限CNTFRQ/CNTPCT输入与DAIF沿同一上下文传递。

其他实际callee通过`arch_timer_invoke_fn`请求执行；没有实现时停在真实入口，
保留此前写入。`9ccb0`deadline生产者和`94358`架构timer初始化在本组件检查中
保持明确的callee边界。调用者可以接真正的函数实现，不可返回缓存成功值或重放写。
command4的输出指针来自实际entry SP，值为`SP-0x38`；callee必须实际生产该字节。

函数ABI只承诺X0/停止PC、非栈RAM、有序写、DAIF与callee参数；不模拟私有栈
prologue/epilogue。原字检查保留并检查正常返回的callee-saved bank与SP。

## 新函数ABI与真实缓存结果

检查器先保存每组`*-target.json.gz`，然后运行独立C。21组覆盖全部command、
64位X1的W1截断、默认/已指定fallback、缺字段/输出、真实参考/event clock初始化、
有限counter耗尽、三种校准路径及未知callee。比较完整非栈RAM、逐字节有序写、
X0或严格停止PC/缺失输入、DAIF和counter/frequency消费次数。

真实主线输入来自
`Q/ane-mmu-runtime-peripherals/actual-finite-device-caller-11-code-99b98.json.gz`：
receiver=`d9fd0`、command1、LR=`9e524`。C直接读取本机完整RAM，产两次原store：
`99be8: da008=d9d08`、`99bfc: da010=da328`，真实返回`9e524/X0=0`。
后继caller至`97b84`没有额外非栈store，C全部**6,348,464字节非栈RAM**与保存目标一致；
完整Device端口保持49事务，零新增硬件观测、零callee返回服务、零写回放。

运行仅消费本组件新ABI或缓存主线：

```text
.venv/bin/python -B research/ane_ap_notify/mmu_runtime_clock_mux_check.py
```

`actual-input.json`先记录输入与scope，`actual-C-observed.json.gz`保留C完整RAM和
有序写。原始Native/Unicorn主线目标由父组件保留，不在本检查器重跑。
