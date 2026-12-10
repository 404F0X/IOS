# SET2 外层协议到内部 setup 消息

本轮使用目标 ANE UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` 和既有 T8132 kernelcache。假设是 AP 的 opcode 2a 是控制器外层命令，经固件转换后调用内部 dispatch2；目标分支、实际字段写入与新增执行案例均确认了该假设。

## 实际协议连接

AP `enableFWIPCEP_gated` 的 `fffffe0008f05fc0..8f05fe8` 写出 opcode2a；消息仍为既有的 `H11ANEIn+endpoint*a0+b8`，长度30。AP 运输服务尚未执行，新增接收案例以同一有限内存中的30字节作为显式运输交付边界。

固件控制器入口 `3e280` 的参数为 X0=controller、X1=packet、X2=length、X3=长度/上下文槽指针。`3e32c` 读取 `uint16[packet+4]`，通过 `4245c` 的32位有符号偏移表和基址 `3e340` 分派；索引2a实际到 `3eb44`，检查 `controller+244` 的 ipcEndpointSetDone 标志后进入 `4063c`。当前目标的 SET2 确实通向内部 legacy dispatch2，转换发生在固件中。

| 外层 SET2 偏移 | 含义 | 转换后的内部 command 偏移 |
|---|---|---|
| +4:u16 | opcode2a | dispatch index2 位于内部消息+10 |
| +8:u32 | endpoint（当前调用分支为0或1） | +10:u32 |
| +c:u64 非对齐 | read buffer physical address | 映射后 +14:u64 |
| +14:u32 | read buffer size | +1c:u32 |
| +18:u64 | write buffer physical address | 映射后 +20:u64 |
| +20:u32 | write buffer size | +28:u32 |
| +24:u64 非对齐 | AP 提供的 doorbell address | +2c:u64 |
| +2c:u32 | AP 提供的 doorbell value | +34:u32 |

`40708/40724` 和 `40734/40750` 调用内存映射对象的 vtable+28。目标构造代码 `2b848/2b854/2b864` 把 vptr `d4d58` 写入该对象，并把对象发布到 `508718`；真实槽 `d4d80` 指向完整小函数 `2c128..2c1d4`。其已有 aperture 快路径从对象+60/+68/+70读取 base/span/displacement，满足 `base <= PA < base+span` 时用真实 SUB 返回 `PA-displacement`。其慢路径调用 `2bb80`，当前案例停留在快路径。

endpoint0 分支要求 `controller+245` 的 AFPPLoaded；先经 `40780` 调用 manager vtable+b8=`24570` 的 IPC barrier，然后在 `40784..407c4` 装配参数并 BL `1a72c`。endpoint1 的另一分支调用 `5c610`，本轮没有执行该分支。

完整转换函数 `1a72c..1a884` 把 manager+194 的计数和 +110 的序号各加一，生成 header `0400004c | ((oldSequence<<8)&ffff00)`，写出 dispatch index2 和上表的内部字段。局部 SP+8 是排队节点，SP+10 是内部消息头，SP+24 是内部 command。目标调用者还提供三个常量：内部 command+38=68、+3c=50160098c、+44=100；它们和 AP 外层 +24/+2c 字段来源分开，前两类通知字段的方向不可混用。

转换函数随后调用真实锁 `9baa8`，再经 `1a7f4` 调用 manager vtable+58=`23dec`，参数为 X0=manager、X1=局部SP+8排队节点、W2=ffffffff。此时消息字节已经由目标指令完整写出，排队交付尚未完成。

## 新增执行结果与边界

新增提升319条目标指令，复用既有2851条映射和同一个 R77 执行器；目标字节、完整指令及各范围见 `runs/ane-set2/map/source-receipt.json`，`build.json` 的 unsupported=[]、returncode=0。

新增两个直接相关案例均 PASS，使用同一 Frame/Bus 对象，保留完整访问序列于 `runs/ane-set2/checks.json`：

1. 实际 AP opcode 写者把初始ffff改为2a；显式运输边界把相同30字节交给固件入口3e280。真实 switch、两次真实2c128映射和后续分支执行至24570，LR=40784；read/write映射结果分别为250000/252000。这里尚未执行 barrier。
2. 独立调用 barrier 后的块40784，显式块 ABI 使用第一例实际产生的两个映射结果和同一原始 packet；实际调用者指令产生完整1a72c参数，再执行完整转换函数至23dec排队服务入口。计数10→11、序号7→8；真实CAS把显式未锁定互斥量的owner写为310000。检查所有内部字段、头0400074c及排队ABI。

第二例是独立的 barrier 后写者案例，并非把第一例停住的24570当作已返回。两例没有伪造 barrier 返回、消息排队交付或设备写入。外层 packet 的原始地址/大小/通知字段、mapper aperture、controller初态和互斥量初态均为明确的有限 fixture；其中通知字节 `6e6f746966790000/13579bdf` 专门保持未绑定且从未被解引用。真实 AP packet、mapper aperture 与 IPC queue/线程调度状态仍缺输入。

当前连续接收路径下一边界是24570，独立转换写者下一边界是23dec。前者会构造内部dispatch -5 barrier消息，经同一个+58方法进入23dec；该方法读取 manager+108（启用状态）、+e8（线程owner）、+68（队列）和+78（同步对象），并调用9c040获取运行线程上下文。这是后续准确的队列/调度连接点。

## 重现

在既有 WSL Python 环境、仓库根目录运行：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_set2/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --output runs/ane-set2
$PY -B research/ane_set2/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --artifact-root "$P" --base-directory runs/ane-ring-setup/map --output runs/ane-set2/map
$PY -B research/ane_set2/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --map-directory runs/ane-set2/map --output runs/ane-set2
```
