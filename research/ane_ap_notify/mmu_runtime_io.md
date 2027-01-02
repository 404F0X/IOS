# 当前MMU总线的Device访问

`mmu_runtime_io.install(bus, port)` 给当前Bus绑定外设通道。每次数据访问先用
本机原页表和MAIR分类：Normal沿用原read/write，Device仅调用显式port，
不读取或写入普通物理字节缓存。端口请求包括PC、VA、PA、宽度、方向与MAIR。
取指沿用原fetch路径；本接口支持对齐的1/2/4/8B Device访存，其他beat严格停止。

端口实现read(request)→bytes、write(request,data)、state()→JSON状态。
缺输入时抛KeyError且不消费状态；不存在默认端口、读值或写后readback。
硬件完成、IRQ、DMA及计时由具体端口另行实现，记录一条写操作不会产生这些效果。
本通道面向当前已声明的closed EL1/NS、uncached、single-PE MMU分支。

configuration.restore_checkpoint现在默认绑定这个通道，旧checkpoint恢复为空端口。
snapshot同时保存device_io版本与端口状态；恢复非空端口必须明确提供factory。
有限读输入的消费位置随状态恢复，不能恢复成未消费状态。
各端口拥有自己的状态，不从别的Bus取得RAM或CPU bank。

## 实际缺陷与结果

旧通道在Device PA恰好有普通overlay字节时，会把它们当成寄存器值。
在独立恢复的当前目标Bus上，给PA501600040放4B明确host测试poison后，
旧read确实返回12345678；新通道缺端口时仍严格停止，写操作也不会修改这4B。
该poison不是Device输入，没有写回主checkpoint。

`Q/ane-mmu-runtime-io/` 保存最初绑定检查，
`Q/ane-mmu-runtime-io-bound/` 保存configuration恢复/快照连接后的检查。
有限端口只供应一次显式软件读并记录一条软件写；耗尽、缺factory、恢复后耗尽
均保持strict，普通RAM值与原取指相同，完整800B Frame及架构保持。
结果PASS_DEVICE_PORT_ROUTING_ON_TARGET_TABLES；两批host检查均没有执行guest。

随后通过实际Native回调尝试原99e68 LDR，仍给普通overlay放上述冲突字节而
不提供Device端口。目标指令尝试1次、退休0，完整800B Frame、全部RAM和架构
与尝试前相同，停VA2e0000040。结果保存在
`Q/ane-mmu-runtime-io-native/` 的
PASS_NATIVE_DEVICE_ROUTER_MISSING_INPUT_GUARD。
原启动前缀未重放，持久化主checkpoint未修改。

```text
python -B research/ane_ap_notify/mmu_runtime_io_check.py --output ../../ane-mmu-runtime-io-bound
python -B research/ane_ap_notify/mmu_runtime_io_guard.py
```

已通过输入直接使用保存结果；上面是首次实验命令。
已有目标iPad设备采集与panic摘要没有这组bank的寄存器值。
主启动仍缺PA501600040的真实状态，首线程尚在该外设初始化之后。
