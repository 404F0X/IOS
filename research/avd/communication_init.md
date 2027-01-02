# Communication 构造续接与帧缓冲区失败分支

从 `Q/avd-decode-wrapper/checkpoint.json` 的
`retained_native_frames.communication_constructor_after_inner` 原样恢复：
PC=`85ed560`、X0=`7b5f430`、X1=`10000`、LR=`89d9168`、SP=`787dd0`。
本批新增 **1486 条目标原指令**，Unicorn 执行、独立 C 对象语义及 delta
恢复检查均 PASS。旧3535/268/324输入执行0条。

## 实际生产的字段

|目标写者|字段与来源|
|---|---|
|`89d9168`|communication `580000+120`=`8000000`，64KiB backing|
|`89d9198`|`+8d8`=0，进入帧资源初始化|
|`896cc10`|第一个 `+130+20`=`8010000`，50B `kern_mem_info` 跟踪对象|
|`89d9284`|失败分支完整跑过8轮后 `+570`=`b88d8`|
|`89d91cc`|失败分支 `+8d8`=1|
|`89d91d4`|失败分支真实配置写者 `+5b8`=4|
|`89d91d8`|失败分支 `+5cc`=1|

64KiB 是原调用参数，不扩大旧块。目标 `85ed560..574` 将 flags 设为
`001f1004`，包含 `Z_ZERO=4`；公开 XNU
`iokit/Kernel/IOLib.cpp:1253` 的 `IOMallocTypeVarImpl` 同样要求 Z_ZERO。
新软件分配返回按该契约提供完整64KiB零存储；实际目标指令发布指针。
`site.kern_mem_info` 的目标声明大小为50B，固定分配 wrapper 的4/8004
也包含 Z_ZERO。原生 typed-view flags/zone/stats 的缺失 Frame 独立保存。

## 三个可恢复分支

`communication_init.restore(kernel, checkpoint)` 返回
`bus/frame/code/caller_frame/retained_native_frames/input_abi/stop`。
每份 checkpoint 只保存相对3535祖先的连续 delta，gzip 压缩；完整GPR、SIMD、
NZCV、FP状态与调用栈字节均保留。没有搬入其他 Bus 的库存或 provider。

1. `Q/avd-communication-init/native-constructor-needs-page-size.json.gz`：
   实际前99条后停 `896cd14`，缺 `page_size@aba3a70`。保存了64KiB/50B
   fresh allocation-return 与有限 void 日志返回服务，未加入软件页大小等配置。
2. `Q/avd-communication-init/checkpoint.json.gz`：显式软件方法环境增加
   `page_size=4000`、原 owner `520000+1b0` 的 revision198、`owner+c8` 的
   opaque DMA-command 引用8020000。目标执行真实 rounding/类型分支/jump table，
   以 `options=403, capacity=bc000, alignment=4000` 调
   `IOBufferMemoryDescriptor::withOptions@8653214`，停 `865323c` 读取
   原生 metaclass@aba3f60。该正常前缀共182条；没有产生帧 descriptor、映射或DMA。
3. `allocation-failure-constructor-return.json.gz`：在上述实际 factory
   调用处，单列明确软件 **分配失败返回0** 服务。八次真实请求均失败；每轮执行
   原错误分支、错误返回 `e00002bd`、释放跟踪对象的有限服务和实际清空record+20。
   原 `89d91f0` 循环忽略这八个状态，写 `+570` 并返回；剩余真实 ctor
   写 readiness/modulus 后 `RETAB` 返回祖先原 ABI `7fffa000`，SP恢复787e00。
   这是完整的资源分配失败控制流；成功帧资源数为0。

日志/trace 的有限 void 服务、跟踪对象分配/释放、factory 失败服务均在
checkpoint 的 `input_abi.services` 按调用次序保存。原生日志指针、typed
allocator、page-size、IOBuffer metaclass 的严格 Frame 仍可独立恢复。
前四个严格停点分别有 `native-buffer-allocation-stop`、`native-first-log-stop`、
`native-inventory-log-stop`、`native-tracker-allocation-stop` gzip checkpoint；
其中 RAM 是该停点的原栈历史，不能将最终 ctor 重用后的栈配给早期 allocator Frame。
`preserve_native_prefixes` 从已保存 target writes 生成这些恢复文件，执行 guest 0条。
开发过程中未绑定的 type1 jump-table 分支与 trace-service 入口停点留在各自
stage 中，后继从同 Frame 续接；已有前缀未重执行。

## 与真实 DECODE caller 的连接及剩余依赖

同 Bus 原完整 `89755dc` caller Frame 作为 `caller_frame` 保留在
`8919448`，仍需 `provider590000+10` 的 mapped-base。本批 ctor 更新与该
caller 使用同一通信对象580000；没有另调 transport。

已完成的 `community_provider_mapping.md:3` 给出实际 getter
`IOMemoryMap::getVirtualAddress@865debc..865dec8`，读 map+20 的 fAddress；
原发布链是 `8964740→SP+48→8965ff0→891916c→provider+10`。
该 map 的实际上游 `IOMemoryDescriptor::map@865e39c` 在 `865e3b8` 需要
`kernel_task@7ad2790`，随后还需 map allocation 与 VM makeMapping 生产真实
fAddress。`IOBufferMemoryDescriptor::withOptions` 的公开实现位于
`iokit/Kernel/IOBufferMemoryDescriptor.cpp:571`，同样先构造对象、再以
kernel_task 调 `initWithPhysicalMask`。这些依赖继续保留，硬件读写完成数为0。

独立 C 验证完整8e0通信对象的新增写入、64KiB零存储、50B跟踪存储、页对齐几何
及完整失败循环后的字段，恢复检查覆盖后两份最终 checkpoint 的实际 Frame/RAM。
执行命令使用现有 WSL venv：

```text
python -B research/avd/communication_init.py --kernel P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --results-root Q --output Q/avd-communication-init --page-size 0x4000 --revision 0x198 --allocation-failure-branch
```
