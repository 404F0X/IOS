# SEP发送失败与共享panic buffer

目标为21G93的AppleSEPManager；已确认的21G101执行字一致性沿用。
`failure_target.py`绑定目标机器字，`failure.c`是独立可读实现，
`failure.py`把新方法接到既有单Bus运输实现。所有实际缺失读取/调用均保留停止现场。

## 实际调用和字段

`_sendMessageGated`在postMailbox返回offline后调用`K+951ae44`。
该函数读取 **AppleSEPManager+f8** 的`AppleSEPPanicBuffer`：空则返回；
非空调用`9523ac4`，先同步共享channel，随后读取`panicBuffer+20`所指的
一个字节。字节大于31进入`9536014`处理。

`AppleSEPPanicBuffer::create@9523938`实际申请typed view `7d013d8`、大小28；
其返回值由`9518f38`发布到manager+f8。构造方法输入来自manager+118。
这是manager字段，ASC运输类中的相同偏移属于另一个对象布局。

`9522fbc`读取channel及其backing descriptor，经vtable+148/divf4f4取缓冲区
虚拟地址；有效索引按16字节条目读取参数，随后才走channel的同步虚调。
静态format8把`IOSlaveMemory`的相关类方法绑定到`a1449d0`，该方法读取object+10。

目标`8651914`与公开`IOBufferMemoryDescriptor.cpp:851..859`一致：
flags(+20)&f0等于20时返回buffer(+b8)，否则返回ranges(+60)的首个address。
`7ad2770`处的+148槽实际指向该方法，diversity为f4f4。

## 新执行结果

- `Q/sep-panic-buffer/checks.json`：163个新绑定词，5条新输入路径，95条原指令。
  原sender现场直接续6条后停`951ae5c`，缺manager+f8。
  独立空指针方法ABI返回0；非空方法ABI分别停channel backing、descriptor vptr；
  create停真实typed allocator `8581240`。
- `Q/sep-panic-buffer-memory/checks.json`：10个新绑定词，3条新输入路径，208条原指令。
  明确的physical64 descriptor和状态31使检查完整返回0；明确的ranges descriptor
  和状态32进入真实panic处理调用`9536014`；有效同步索引实际读完条目后停
  `9523044`，缺channel vptr。

全部新增执行通过原始A64与lifted代码的完整Frame/RAM/访问顺序比较；
独立C持久RAM与顺序访问相同。第二阶段直接复用第一阶段代码和PASS记录，旧输入未重跑。
边界后的未执行代码保留在绑定图中，C对不支持后继返回明确停止。

新descriptor/channel是单独的有限方法ABI；原sender的manager+f8仍缺。
原生panic buffer构造、共享内存分配/映射、缓存同步及panic处理尚未完成。

## 恢复和继续

`failure.restore(checkpoint, protocol=..., source=send_source, artifacts=P, q=Q)`
恢复该阶段的完整Frame、RAM、PAC profile、架构状态及软件peer，并选择该阶段C库。
继续时使用相邻`map`，从保存PC执行；缺失字段需要真实生产者。
已通过阶段的checkpoint和result均保留，后续新阶段直接读取它们。

```sh
python -B research/sep_ap/failure_check.py --artifacts "$P" --q "$Q"
python -B research/sep_ap/failure_buffer_check.py --artifacts "$P" --q "$Q"
```

上述命令用于尚未有checks.json的新生成目录；已有PASS直接恢复。
