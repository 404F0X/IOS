# 正常通信构造：IOBuffer metaclass → 真正 zone_create

新增 **143条目标原指令**，Unicorn、独立 C 元数据/注册结构模型、checkpoint恢复
检查 PASS。直接恢复 `Q/avd-communication-init/checkpoint.json.gz` 的正常路径，
旧1486/3535/268/324输入执行0条。

原 `withOptions` Frame=`865323c`、通信 ctor 祖先Frame、完整 DECODE caller
Frame=`8919448` 都保留在同一 Bus。该 Bus 原先没有 IOBuffer metaclass、
`sStalled`、class accounting、ExpansionData view flags 等运行态字段。

## 实际执行与生产

|阶段|原目标与状态|
|---|---|
|IOBuffer metaclass ctor|`8652c64`，X0=`aba3f60`；原指令给出 name=`70a6002`、super=`aba2bd0`、实例大小e8，并进入 `OSMetaClass@857d86c`|
|base ctor|实际 PACDA 写base vptr=`7a90b00`，实际写size=e8/count=0/super；严格停 `857d8bc` 缺ExpansionData runtime flags=`7ae47c8`|
|preModLoad|独立栈执行 `857e6b4`，保留原生lock/两次allocator/accounting停点；真实代码发布 `sStalled=8030000`、classes=`8030100`、capacity10、count0、accounting112|
|base return|明确24B ExpansionData allocation-expression返回后，从实际 `857d8d4` 续写reserved/name，将metaclass加入真实classes[0]，count变1，再按原栈返回派生ctor|
|class policy|严格停 `8652c94` 读取原生 `gIOKitDebug` byte2=`ab3f41a`；该native值缺失现场单列|
|正常zone分支|显式软件方法参数 byte2=0，沿实际 `8652cb4→808a2f8` 请求e8大小zone；严格停 `808a34c: MRS X20,TPIDR_EL1`|

`zone_create` 当前完整Frame：X0=目标zone-name literal、X1=e8、X2=02000000、
X3=ffff、X4=0；目标实际计算X26=e8。下一条需同CPU的TPIDR_EL1，继而读取
thread+1a8、增加抢占计数、进入真实zone锁与库存路径。

IOBuffer zone@7a99908尚无值，派生metaclass vptr写者 `8652cd8` 尚未到达；
完整static ctor和正常通信ctor均未返回，成功帧资源数为0。

## 有限服务与来源

metaclass的40B初始零存储来自目标 `__DATA,__common` 的冷静态对象ABI；该ABI
明示只初始化尚未构造的本class存储，后续字段由真实writer产生。
32B StalledData、80B classes array、24B ExpansionData采用明确fresh Z_ZERO
allocation-return服务；没有用镜像view.flags/zone/stats代替运行态值。
`preModLoad` 的 serialized class-load critical-section 和独立初始0 accounting
是明确软件方法ABI；原生缺失停点各有独立Frame/RAM。

源码依据：公开 XNU10063.141.1
`iokit/Kernel/IOBufferMemoryDescriptor.cpp:79,571`；
`libkern/c++/OSMetaClass.cpp` 的constructor/preModLoad；
`libkern/libkern/c++/OSMetaClass.h` 的WithZone宏。
沿用原AVD Bus 的既有IA/IB/DA软件PAC profile，未引入ANE或其他Bus的key/RAM。

原生gIOKitDebug值缺失时的 `native-class-debug.json.gz` 保留在提供方法参数之前。
软件byte2=0表示本函数的正常zone-enabled方法环境，原生值继续未知。

## 恢复与运行

`communication_frames.restore(kernel, checkpoint)` 返回同Bus、当前zone Frame、
code、`caller_frame`、`constructor_ancestor_frame`、`factory_frame`、native Frames与
明确输入ABI。Q=`C:/Users/Color_Fox/apple-research-generated/20261210`。
`constructor_ancestor_frame` 是parent已经续跑过的85ed560历史入口；当前恢复位置是
`frame` 的class/zone producer，待其完成后续 `factory_frame`，不重放历史入口。

- `Q/avd-communication-frames/checkpoint.json.gz`：当前zone CPU严格停点。
- `native-class-ExpansionData-flags.json.gz`、`native-preModLoad-lock.json.gz`、
  `native-StalledData-allocation.json.gz`、`native-classes-allocation.json.gz`、
  `native-class-accounting.json.gz`、`native-class-debug.json.gz`：各停点自身的原栈RAM。
- `target-bindings.json`：全部实际word、零填充section和不可变context initializer。
- `checks.json`：143条、独立C、三份关键checkpoint恢复结果。

```text
python -B research/avd/communication_frames.py --kernel P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --results-root Q --output Q/avd-communication-frames --class-debug-byte 0
```

C核对完整40B metaclass、32B context、80B class array、24B ExpansionData；
目标 `preModLoad` 使用独立栈，暂停class ctor的全部已知栈字节与未知空洞保持原样。
首次全局页尚未绑定的失败store记录保留，补页后从准确PC续接；未退休的失败store
计数为0，其前3条不重跑。

下一步接同Bus实际CPU/thread与zone锁/库存生产，待真实zone返回后才能到达
`8652cbc` 的zone发布、`8652cd8` 的派生vptr发布，并恢复原withOptions Frame。
其后仍需真实 `kernel_task`、IOBuffer backing/descriptor 与VM映射；原DECODE
caller停在provider590010的mapped-base读取，当前硬件读写完成0次。
