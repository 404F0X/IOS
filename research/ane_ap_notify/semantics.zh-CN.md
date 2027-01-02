# AP notification 地址生产者

目标是既有 T8132 kernelcache，版本 `xnu-10063.142.1~1/RELEASE_ARM64_T8132`，top UUID `db1cf903-19a2-4b68-6ce7-ce4e1131bfa1`。本次只查看其 AppleH16ANEInterface、AppleT8132ANEHAL、RTBuddy组件，定位到 AppleH16ANEInterface 的 `IPC_initEndPoint`：完整目标范围 `fffffe0008f05998..fffffe0008f05c04`。

## 实际地址和值来源

`IPC_initEndPoint` 读取 `driver=uint64[H11ANEIn+220]`，按 `uint32[driver+e118]` 的硬件类型分支；部分分支再读 `uint32[driver+15c]`。目标常量经 MOV/MOVK 组成通知地址，`fffffe0008f05b80` 写入 `H11ANEIn+endpoint*48+1b8`。例如硬件类型e0、子字段200分支选择 `401660000`。这些输入字段的运行值尚未绑定到本机T8132，不能将这个分支结果认定为当前硬件地址。

通知值来源是目标字面量 `fffffe0007326688` 的8字节值1，函数在 `fffffe0008f059f8` 读入D8，于日志调用之后的 `fffffe0008f05bb0` 写入 `H11ANEIn+endpoint*48+1c0`。

`fffffe0008f04c14..4c28` 从 `H11ANEIn+endpoint*48+190` 向调用者提供的缓冲复制48字节endpoint descriptor；其中通知地址和值相对descriptor偏移分别为28和30。这给出了目标AP字段向外部endpoint表导出的准确入口。

## 协议边界

AP的 `enableFWIPCEP_gated` 在 `fffffe0008f05fc8/5fcc` 将opcode设为2a，目标日志名为 `CSNE_CMD_IPC_ENDPOINT_SET2`；`fffffe0008f06014` 调用 `fffffe0008f021d4`，发送长度0x30，源为 `H11ANEIn+endpoint*a0+b8`。

固件 `17a9c` 来自内部dispatch index2，inline setup布局读取到command+44；AP外层SET2 opcode为2a、长度为0x30。后续已实现的外层到内部转换及线程边界见 [SET2](../ane_set2/semantics.zh-CN.md) 和 [队列](../ane_set2_queue/semantics.zh-CN.md)。本地址选择模块计算字段，设备通知副作用仍待实现。

## 同配置Bus上的T8132输入

`t8132.py`消费`ane-program-variant/continued`中实际DT/配置指令生产的
`driver+15c=100`与`driver+e118=c0`，在独立receiver链接/endpoint目的存储ABI下
执行同一选择窗口；23条新增原字的全Frame/RAM及可读C顺序读写对照通过。
目标写出通知地址`501660000`，原DMA和配置分配Frame仍保留。

原始j717ap设备树的ANE首项reg为`300000000/2000000`；其父arm-io的ranges
为`child0→parent200000000,size3a0000000`，转换后主资源为
`500000000..502000000`。实际目标结果位于该资源偏移`1660000`。
这绑定了目标归档设备的地址资源；receiver完整构造、通知值字段、MMIO写入和
endpoint激活尚未完成。结果在`Q/ane-notify-t8132/checks.json`，代码入口列出了全部参数。

## 新增可执行案例

完整地址选择区间 `fffffe0008f05a40..fffffe0008f05b84` 共81条指令，已使用现有R77 Frame/Bus提升。它从driver对象加载硬件类型和子字段，在真实分支上执行MOV/MOVK/MADD/STR，停在选择区间末端。完整init函数的后续日志、初始化循环和返回保持在执行范围之外。

只新增一个案例，显式提供H11ANEIn对象指针、endpoint1、driver对象字段e0/200，以及来自函数前文的局部stride48、类型偏移e118。最终通知地址没有作为输入提供。案例PASS，实际读取三项内存、写入一次8字节值 `401660000`，停止PC=`fffffe0008f05b84`。fallback栈槽、通知地址及硬件寄存器均未映射。

`runs/ane-ap-notify/discovery.json` 保存完整init函数、选择区间、SET2发送和descriptor导出的原始目标字节与反汇编。`checks.json` 保存新案例的精确四次内存访问和显式运行输入。剩余缺口是driver硬件类型字段生产者、SET2/endpoint表到固件setup的转换，以及通知设备身份。

## 重现

在仓库根目录的现有WSL环境执行：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_ap_notify/discover.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --output runs/ane-ap-notify
$PY -B research/ane_ap_notify/build.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --artifact-root "$P" --base-directory runs/ane-ring-setup/map --output runs/ane-ap-notify/map
$PY -B research/ane_ap_notify/check.py --artifact-root "$P" --map-directory runs/ane-ap-notify/map --output runs/ane-ap-notify
```
