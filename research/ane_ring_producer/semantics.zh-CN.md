# 从完整 constructor 生产 ring 字段

本次从真实入口 `0x261a4` 开始，经参数 forwarder 进入完整 constructor `0x25e50..0x26110`，再执行 `0x323c4..0x3273c` 的完整基类构造。新增721条指令，复用之前1733条；实现仍使用原 R77 Frame/Bus。新接入案例完成构造后，在同一 Frame/Bus 执行既有 message→dispatch→SendBufMsg→fill→sequence→index pool→ring writer 链，停止于 `0x267cc`。

## 实际生产链

constructor 的 `0x25e80` 调用基类构造，后者在 `0x323fc` 调用分配服务 `0x940b4`，请求0x30字节。分配服务读取 `uint64[0x50a408]` 的 heap 指针，调用 `0x9baa8` 锁住 `0x50a418`，在 `0x9bae0` 以目标 CAS 取得锁，再执行 `0x9a3c4` 的实际空闲链查找、摘链和块头更新。`0x9b964` 的 CAS 解锁。案例中返回的 descriptor=`0x270108` 由实际空闲块地址加8算出。

基类随后调用 `0x32f4c`→`0x32e04` 构造 descriptor。其第二次分配 `0x93ac8` 请求0x10字节，复用相同锁和 allocator，实际得到 parent-link=`0x270008`，并将它链接到上游 parent descriptor。基类虚调用从目标 vtable 槽 `0xd4e90` 解析为 `0x2cf5c`，写入日志等级20，再真实返回 ring constructor。

constructor 接着在目标指令中生产：

| 字段 | 来源与目标写入 |
|---|---|
| writer+40 | X3→X21；`0x25eb4` STR shared 指针 |
| writer+98 | 入口 SP+0→FP+10→X11；`0x25ec8` STP 的第二个元素 |
| writer+a0 | 入口 SP+8→FP+18→W10；`0x25ecc` STR 通知值 |
| writer+50 | uint32(W4)-c0；`0x25f34` STR 数据容量 |
| shared+0 / +4 | `0x25f58` 写容量、`0x25f60` 写版本70000 |

writer 分支 W5=0，header-init=1；它实际调用已有目标 fill 清共享头0xc0字节。W6=ffffffff 使构造跳过可选外部注册，真实返回 `X0=writer`。没有注入 malloc 或 constructor 返回值，也没有跳过基类调用。

## 新案例输入与结果

上游 constructor 参数显式提供：writer=`0x230000`、name=`0xc29e1`、parent-manager=`0x200000`、shared=`0x250000`、总长0x10c0、reader=0、registration-id=ffffffff、通知地址=`0x40000000`、通知值8、header-init=1。最近实际 outbound caller `0x17dd8..0x17e30` 表明 shared、总长、通知地址和值分别从其 command+20/+28/+2c/+34 读取，构造后在 `0x17e2c` 将对象放进 manager 的 endpoint outbound-ring 槽。本案例以这些 constructor 参数为输入边界，未执行该 caller。

有限堆输入为 heap=`0x260100`，free-head 指向一个0x20块和一个0x38块；两个块的头、尾、前后链均明确映射。mutex初态0，owner标识 `uint64[d9e28]=0x310000`，parent descriptor=`0x260000`，可选日志回调为空，缓存开关 `uint32[d9d70]=0`。这些是合成运行初态；CAS比较、写入、空闲块选择和返回地址计算均由目标指令执行。R77 atomic协议在此提供单执行流的事务边界。

新案例 PASS：两个空闲块实际消耗，heap+90变为0，锁最终回到0；writer+10指向实际分配的 descriptor，parent+20链接到实际分配的 link，parent+28从0变1。共享头由真实构造清零并写入 size=1000、version=70000；其后 writer 复制212字节消息并发布 write offset=100。详细构造访问、四次 CAS 事件与字段写入均保存到 `runs/ane-ring-producer/checks.json`。

下一边界仍为 `PC=0x267cc` 的 `str w9,[x8]`，X8=`0x40000000`、W9=8，SP=`0x304a70`、LR=`0x26768`。该通知地址沿 constructor 参数进入对象，设备身份尚未绑定；Bus 在未映射写入处停止。缓存开关非零和竞争锁路径保留实际未实现服务边界。

## 重现

在仓库根目录的现有 WSL 环境运行新增案例：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_ring_producer/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-ring-producer
$PY -B research/ane_ring_producer/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-ring/map --output runs/ane-ring-producer/map
$PY -B research/ane_ring_producer/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --producer-directory runs/ane-producer/map --map-directory runs/ane-ring-producer/map --output runs/ane-ring-producer
```
