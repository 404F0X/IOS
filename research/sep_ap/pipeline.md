# SEP 同一 Bus 的调用链

当前有两种分别保留前置条件的执行路径。它们使用同一套目标原字函数和独立可读 C，已有组件案例没有重跑。

## 完整 postMailbox

`pipeline_target.py` 将已有 transport、中断/锁和 ASC 叶函数放进同一目标 map，并新增状态查询 `884ac5c..884aca4` 和发送 trace 入口 `8851978..8851990` 共24词。

`pipeline_check.py` 的方法入口明确提供 ready 对象字段、映射 VA、未占用锁、线程、DAIF，以及由目标 format8 定义产生的软件运行态虚表签名。对象构造和映射发布是这一入口的前置条件。执行全程共用一个 State、Frame 和软件 PAC profile；外部调用由真实认证后的目标函数实现。

成功路径依次执行：

```text
postMailbox
  → +5f0：ml_set_interrupts_enabled(false) → lck_spin_lock
  → transport+148 剩余计数 2→1
  → +638：消息低/高64位写 INBOX0/INBOX1
  → 8851978 → 8851694：真实 NULL trace-buffer 路径返回
  → +5f8：解锁、恢复抢占计数和 DAIF
  → +688 → +640：读取显式输入 INBOX_CTRL，提取 bit17
  → postMailbox 返回0
```

三个新上下文共执行571条原指令，对照完整 Frame、RAM、架构状态和有序访问；可读 C 对照持久 RAM、架构状态、原子与端口序列，全部通过：

- 正常路径写出消息并解锁；抢占计数1→2→1，DAIF200→3c0→200。
- 缺少最后的 INBOX_CTRL 输入时，保留已发消息及已解锁状态，停真实寄存器读取。
- 非空 trace-buffer 路径停真实 CAS 服务857cf9c；已发消息保留，锁仍由当前线程持有，DAIF仍为3c0。

INBOX_CTRL 是显式有限输入，FIFO 提交由原社区软件邮箱约定提供。这里执行 CPU 调用代码；硬件 IRQ 投递与多核调度仍有独立输入依赖。

## 构造产生的 vptr 接入发送

`constructor_pipeline_check.py` 使用另一独立的新 Bus，从符合 `Z_WAITOK_ZERO` 的明确原始存储 ABI 执行六层非分配构造器。84条原指令产生 refcount、字段以及六次真实 PACDA/STR，最终得到 ASCWrapV6SEP vptr。初始存储中没有预填 vptr。

随后在同一 Bus 上进入真正 `_sendMessageGated`。调用者提供 manager、保留控制端点fe及消息参数；provider 指向刚构造的对象。目标生产16B请求、认证构造所得 vptr 和真实虚表+590，进入 postMailbox。尚未执行 provider start 的对象 +108 为0，因此实际返回 `e00002d7 offline`，发送函数随后停在真实错误处理951ae44。该94条新发送链也通过原字/可读C比较。

原始存储、调用者参数及软件 IA/IB/DA key 均为明确组件输入。真正 typed allocation、MetaClass实例计数、provider start 和映射生命周期继续保留在总目标中。虚表槽的软件签名使用实际 format8 的目标、地址区分和 diversity；vptr由目标构造指令产生。

检查器保留已经通过的构造阶段及三个独立 oracle 状态于 `constructed.json.gz`。后续发送阶段调试复用该现场。状态2最初使用普通端点5时实际进入状态错误日志；改为真实支持的保留控制端点fe，作为新的调用参数输入。

## 映射与端点的实际依赖

`mapping*` 已恢复 provider `mapDeviceMemoryWithIndex(0,0)` → `IODeviceMemory` 数组 → descriptor映射 → `IOMemoryMap::getVirtualAddress` → transport+100 的链。新增262词、有限输入及同 Bus getter续接共61条原指令通过。初始化阶段将调用者 atAddress=0 写入 map+28；此时 getter实际返回0，真正有效地址还需要 `IOGeneralMemoryDescriptor::makeMapping@8661a04` 完成。归档DT资源的物理地址继续由物理descriptor工厂消费，未充当 VA。

`endpoint_init*` 新增160词、61条原指令通过。真实 `IOSlaveEndpoint::_init` 经公开 `IOEventSource::init/setAction` 写出 owner后，停在尚未生产的 action flags；另一个既有激活现场继续 typed allocator，在真实 view.zone 指针读取处停止。原来的 A5 存储未被当作已清零的活态对象，注册表尚未发布。

## 保存和恢复

结果及暂停帧位于 Q/sep-pipeline/ 与 Q/sep-constructor-pipeline/。`pipeline.restore` 恢复自己的完整 Frame、稀疏 RAM、架构和邮箱状态，保留错误码及缺失依赖，不执行目标指令：

```python
saved, state, abi, frame = pipeline.restore(
    checkpoint, protocol=protocol, source=source_profile,
    artifacts=P, q=Q,
)
```

构造→发送最终现场的零指令恢复已通过，原始停止点仍为951ae44。map所需源码和receipt随恢复包保存，`.so`可由各构建命令重建。
