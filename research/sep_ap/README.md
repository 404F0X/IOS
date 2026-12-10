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

## 原子操作与回调边界

接收可读 C 使用单独 CAS8 环境操作；Python State 对同域读／写／CAS持同一 RAM 锁。Unicorn 在比较失败时发出的旧字节写回回调保存在 checks.json 的 oracle_failed_CAS_writebacks；只在精确 PC9518090、比较失败且写回等于刚读取旧值时，独立计作 oracle 观察。成功 CAS 的 store 全部保留在有效顺序比较内。M4 对失败 CAS 的实际总线事务仍未知。

Claude 针对这一新分歧咨询一次，采纳分离“架构状态变化”和“Unicorn 写回回调”的建议。一次 diff 审查发现 ctypes 会吞掉回调异常；发送／传输／接收包装已改为返回停止信号，并在 C 返回后重新抛出原异常。8项针对异常路径的 C-only 检查通过，没有重跑原 A64。

## 社区原实现

[m1n1 hw/sep.py](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/sep.py) 已公开 SEPMessage 五字段、ASC收发、共享内存和 endpoint 发现代码。[src/sep.c](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/sep.c) 实现 ROM 端点的随机数请求。其公开消息布局与这里目标机器码恢复出的五字段一致；平台启动与硬件值按目标版本另接。

[community_codec.py](community_codec.py) 已实际运行原始完整 utils.py/Register64 和原 SEPMessage 类定义，未手写第二套字段 codec。43次保存消息的解码/回编与27项范围检查通过，实际产包、TYPE读取和队列写入均与原类一致。源代码、LICENSE和结果已保全；接口与边界见 [community_codec.md](community_codec.md)。接收暂停 Frame/RAM 的三组直接恢复检查通过，零目标指令重跑。
