# SEP AP 侧发送、传输与接收

目标为 T8132／iPadOS 17.6.1；新传输及接收使用 21G93 KC，早期发送切片保留 21G101 profile。已有全 KC 对照确认两者可执行字相同。这里实现 AP 上的控制逻辑；SEP 固件正文仍为加密输入。

## 已执行的代码

| 部分 | 目标地址，K=fffffe0000000000 | 本轮范围与结果 |
|---|---|---|
| `_sendMessageGated` | K+951a140..951a4b0 | 220 词；16 组输入，832 条原指令与可读 C 对照 |
| `AppleA7IOP::postMailbox` 及 Nub 分配前缀 | K+884ec10..884ef20、K+884f684..884f6b4 | 208 词；5 组输入，88 条原指令；实际执行入口状态检查及缺失 vptr／分配边界 |
| 取包后分发、endpoint lookup、断言分支 | K+951803c..95181d8、K+9501d50..9501d74、K+951825c..9518270 | 117 词；22 组输入，368 条原指令；20 组可读 C、2 组完整 lookup 叶函数 |

映射与原 A64 比较完整寄存器 Frame、RAM 与有效顺序读写；可读 C 比较实现范围内的 RAM、顺序访问及停止请求。构造函数、IRQ、锁、认证和外部调用均有明确输入边界。各 checkpoint 保存在 Q/sep-ap-send 和 Q/sep-ap-receive。

## 实际状态与数据

- 消息位布局为 endpoint[7:0]、tag[15:8]、type/opcode[23:16]、param[31:24]、data[63:32]。
- 发送 flags bit1 置位时保留消息内嵌 endpoint；清零时将调用者 endpoint 的低 8 位写入新请求。原消息对象保持其原值；请求包含消息 8B 和尾部 0 的 8B。
- opcode12 准备路径实际写 manager+cc=8、全局 pending=1；opcode0c/param4 路径写 marker=1 和状态9。状态8的未就绪分支返回 e00002eb。
- AP 接收 opcode0f/15 的 endpoint0 控制消息，以 CASALB 把 manager+180 的锁存字节从0改为1，再到真实 wake 调用；重复 opcode0f 不重复唤醒。
- endpoint 表位于 K+ad79b00，共32项。真实 lookup 仅使用 W0 的32位索引，超出31返回0。
- endpoint fd 使用 manager+e0；ff 使用 manager+d8，且 type ff 实际将 manager+cc 改为4。普通 endpoint 的回调为对象认证虚表+118。
- 待注册接收队列的锁为 manager+a58，写／读索引为 a60/a64，32个8B槽从 a68 开始。另一个明确的“已持锁”局部 ABI 执行实际 push：next=(write+1)&31，next==read 进入原断言；正常路径写槽和写索引后停于真实解锁调用。

接收输入是成功 popMailbox 之后的寄存器／栈 ABI；队列 push 是独立 post-lock ABI。二者没有冒充已经发生的硬件取包或锁获取。实际注册表写者、已构造 endpoint 和 transport 对象仍待接入。

## transport 身份

目标 Prelink、metaclass、getter、构造器及 format8 绑定表明：AppleA7IOPNub 在 K+884f750 保存 cast 后的 AppleIOP provider，AppleSEPManager 在 K+9516cfc 将其复制至自身+88。AppleASCWrapV6SEP 和 AppleA7IOP 的虚表+590 均指向 postMailbox@K+884ec10，IA diversity=11c7、addrdiv=1。

新 Nub create 先停 K+8581240 的真实 typed allocation（类型 K+7b1eb10、大小98）；后续还需 base constructor K+86194c4 与认证虚方法+250。ready transport 停 K+884ec74 的对象 vptr 读取。

## ASC v6 目标收发

`mailbox_receive*` 已绑定 `+598→884a9c4→+5b8→884aa38` 的单包/批量接收控制器，共274词、13个有限输入路径通过原字和可读C比较。真正的寄存器映射指针来自 transport+100；`+640→884b4ec` 读取控制寄存器 +8114，`+630→884abdc` 读取 +8830/+8838 生产16B输出。控制器后继会清除输出+c，再继续下一包或解锁；活跃追踪缓冲分支停于真实CAS服务857cf9c。

[asc_v6.md](asc_v6.md) 对应52词绑定，四个新输入执行26条原指令。`+638→884abf8` 按消息的两个64位字写映射+8800/+8808；`+5f0/+5f8` 在真实中断/锁服务停止，`+618` 需要真实workloop对象。这里恢复CPU访问代码，软件FIFO副作用由上面的明确环境提供。原生映射、锁/中断实现、对象构造仍为下一步依赖。

[endpoint_registry.md](endpoint_registry.md) 恢复发现目录与对象注册的区别。fd处理对象是 AppleSEPDiscovery；目标callback在+a9的10B行表中保存广告，计数在+a90。TYPE0检查名称/端点冲突，重复进入日志，冲突进入assertion；TYPE1生产active/version并创建nub。457词、8路径494条新原字/C通过，实际新catalog含两项及其计数，再执行到真实typed allocation8581240。32项全局AP对象表的真实写者9501b28已定位，待资源、锁和积压消息处理完成后才能发布。

## 同一上下文的完整调用

[pipeline.md](pipeline.md) 记录本轮实际连接：ready方法ABI上的完整postMailbox执行中断/锁、发包、trace、解锁与状态读取；3组新上下文571条原指令/C通过。另一个从零填充原始存储开始的上下文，以84条真实构造指令生产vptr，再用94条发送指令认证并调用该对象的postMailbox，实际返回offline并停真实错误处理。这个新构造→发送链没有预填vptr，完整分配/start/映射仍待生产。

新增端点superclass和typed allocator前缀160词/61条原字、映射链262词/61条原字，以及ASC继承构造159词/211条原字均保留各自来源和暂停帧。中断/锁62个新词、110条原字已在同一Bus完成锁/解锁往返。完整调用与未返回分支均按当前生命周期状态使用。

## 原子操作与回调边界

接收可读 C 使用单独 CAS8 环境操作；Python State 对同域读／写／CAS持同一 RAM 锁。Unicorn 在比较失败时发出的旧字节写回回调保存在 checks.json 的 oracle_failed_CAS_writebacks；只在精确 PC9518090、比较失败且写回等于刚读取旧值时，独立计作 oracle 观察。成功 CAS 的 store 全部保留在有效顺序比较内。M4 对失败 CAS 的实际总线事务仍未知。

Claude 针对这一新分歧咨询一次，采纳分离“架构状态变化”和“Unicorn 写回回调”的建议。一次 diff 审查发现 ctypes 会吞掉回调异常；发送／传输／接收包装已改为返回停止信号，并在 C 返回后重新抛出原异常。8项针对异常路径的 C-only 检查通过，没有重跑原 A64。

## 社区原实现

[m1n1 hw/sep.py](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/sep.py) 已公开 SEPMessage 五字段、ASC收发、共享内存和 endpoint 发现代码。[src/sep.c](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/sep.c) 实现 ROM 端点的随机数请求。其公开消息布局与这里目标机器码恢复出的五字段一致；平台启动与硬件值按目标版本另接。

[community_codec.py](community_codec.py) 已实际运行原始完整 utils.py/Register64 和原 SEPMessage 类定义，未手写第二套字段 codec。43次保存消息的解码/回编与27项范围检查通过，实际产包、TYPE读取和队列写入均与原类一致。源代码、LICENSE和结果已保全；接口与边界见 [community_codec.md](community_codec.md)。接收暂停 Frame/RAM 的三组直接恢复检查通过，零目标指令重跑。

[community_session.py](community_session.py) 进一步直接运行原 `SEP`、`ASCRegs` 和端点发现方法，软件端口、消息队列、名称表和中途寄存器配对状态可保存恢复；8组新增检查通过。原社区代码将发现 PARAM 作为8位编号，旧名称反向别名保留，目标32项对象表的注册规则由目标实现另接。接口见 [community_session.md](community_session.md)。

[community_target.py](community_target.py) 将同一个明确的软件邮箱环境接到目标的 `+638` 写入、`+630` 读取和 `+640` 状态读取叶函数。五个已保存的目标产包、五个新输入消息经16次目标map叶调用后，全部端口访问顺序和值与原 m1n1 一致；目标读取的消息再交给原发现/队列方法，协议状态一致，3组连接检查通过。映射VA、对象和包存储采用明确的局部ABI，FIFO提交/出队副作用来自软件环境。原生provider构造、映射发布与SEP固件执行仍待连接。结果位于 Q/sep-community-target/，已有原字对照案例未重跑。
