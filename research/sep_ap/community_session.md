# 原始 m1n1 SEP 协议状态

`community_session.py` 直接执行固定 m1n1 提交
`1c6e5d8914628250709350418546f6bdc426f8cd` 中的原类定义：

- [hw/asc.py](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/asc.py) 的 `ASCRegs` 和寄存器类型。
- [hw/sep.py](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/sep.py) 的 `SEP`、`SEPMessage`、启动消息枚举。
- 原完整 `utils.py`，由已有 `CommunitySEPCodec` 装入。

AST 只选择原类、保留原文件位置；方法体没有重写。源码保留在 P/sources/m1n1-PIN，原许可证随恢复包保存。协议对象使用原构造器中的三个空字典及原 `ASCRegs`；设备初始化、启动、DART 和共享内存配置有各自的输入依赖。

## 可运行接口

```python
from research.sep_ap.community_session import (
    OriginalProtocol, SoftwareMailbox, CommunitySEPSession,
)

protocol = OriginalProtocol(source_root)
mailbox = SoftwareMailbox(protocol, base=0)
session = CommunitySEPSession(protocol, mailbox, base=0)
session.send_raw(message)
mailbox.supply_outbox(reply, 0, origin="explicit incoming message ABI")
session.pump()
received = session.receive(endpoint)
saved = session.snapshot()
restored = CommunitySEPSession.restore(protocol, saved)
```

`base=0` 是软件相对寄存器空间。`SoftwareMailbox` 明确定义：INBOX0 锁存、INBOX1 提交；OUTBOX0 观察队首、OUTBOX1 出队；OUTBOX_CTRL 的 EMPTY 来自软件队列。其他寄存器值要求调用者提供，宽度不符或未提供的访问抛出 `NeedInput`。这些副作用是软件环境约定；原生映射 VA 和实际寄存器状态由目标驱动另接。

每次方法调用有限额寄存器操作。超出限额会保留已经发生的端口操作、待配对状态及队列；checkpoint 保存这些状态，后续方法调用从保存的协议状态继续。checkpoint 没有保存原 Python 调用栈。

## 新增结果

Q/sep-community-session/checks.json 的八组新增检查通过：五个目标实际产包经原 `send_msg` 写入两端口；原接收方法按 FIFO 分流并处理 fd/TYPE0 发现；两个已保存的目标队列写入消息原样接收；名称表、队列和中途端口状态可恢复；未知寄存器和错误宽度停止。

原社区发现方法将 DATA 按大端 FourCC 解码、PARAM 作为 8 位端点号，并保留旧名称反向别名。目标 AP 普通端点 lookup 是 32 项表；这两个规则分别实现，目标注册过程由 `endpoint_registry*` 恢复。全部八组检查复用已保存目标证据，目标原指令及硬件操作均为零。

复现命令（仅在实现或输入变化后运行）：

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/sep_ap/community_session_check.py --artifact-root "$P" --q "$Q"
```
