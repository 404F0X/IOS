# Fresh H11ANEIn constructor

结果在 `Q/ane-driver-constructor/checks.json`：新增 5 路径、497 条实际目标指令，104 个绑定原字；旧检查重跑 0。三方分别为原字生成的 C 状态机、独立可读 C、Unicorn 原字执行，核对全部 GPR/SIMD/SP/PC/NZCV、完整 RAM 及有序读写；可读 C 核对持久 RAM、有序读写及 PACDA 产值。

来源为 `P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`，AppleH16ANEInterface 的 H11ANEIn：类名 `B+731cb40`，实例大小 `e380`，metadata `B+acb9e08`，vtable `B+7c26f60`；`B=fffffe0000000000`。精确原字、窗口及调用点见结果目录 `target.asm`、`source.json`、`map/source-receipt.json`。

## 实际执行

1. `8ea22e8` 原分配包装：在 `8ea2300` 调 `8581240`，实参 typedview `7c2c970`、size `e380`，原生 allocator 保持待输入，未接成功返回。
2. 独立 fresh postallocation ABI 从 `8ea2338` 开始，X0=`490000`，SP=`747f00`，X30=`7fff8900`。新 `e380` 字节原始存储采用 CC 哨兵，不复用已配置对象。执行 `86194c4`，生成 refcount=1 和基类签名 vptr，随后生成 H11ANEIn 的 PACDA vptr。零写范围为 `3b2a..3b32`、`3b38..3b4f`、31 个 QWORD `3b50..3c47`、16 字节 `3c80..3c8f`。
3. `8ea23d8` 调用的真实 `857ee2c..857ee48` 完整恢复：`LDADD [meta+24]` 原子加一；旧值为零时读取 `[meta+10]`，对非零 parent 重复；旧值非零时返回。它依赖已初始化 metadata，无其他隐藏服务调用。默认在 `857ee38` 缺 metadata+24 停；只显式供初值 0 后，在 `857ee40` 读取 parent `acb9e18` 停，计数真实变为 1。
4. 完整功能分支的明确 counter 服务 ABI 提供 `[acb9e2c]=1`（已有实例计数输入），原生 LDADD 产 2，未读取 parent。构造完整返回，X0 仍为 fresh object；最终 vptr=`61f1fe0007c26f60`，独立 APDA 认证还原真实 vtable。该计数输入属于方法 ABI，不代表 metadata lifecycle 已完成。原 metadata 构造 `857d86c` 的 typeview flags `7ae47c8` 仍缺。
5. 单独依赖探针在已返回构造的同一 State/Bus 上进入 config `8eb1904`，执行 3 个字段零写，在 `8eb194c` 读取尚未被初始化 producer 发布的 object+1f0 停。CC 原始存储不被解释为 provider 指针。正确集成顺序是 **fresh ctor → 实际 init/provider/registry → config**。config 尾部 registry `setName` 的依赖由主线继续。

APDA/APIB 复用 `sep_ap/constructor.py` 的独立软件 LAB 配置，PACDA 不扩展 Formatter APIA/APIB 字典；AUTIBSP 明确使用 APIB。原生 PAuth keys 不在已有材料内。

## 接续接口

`load_checkpoint(Path(Q)/'ane-driver-constructor/fresh-full-constructor-counter-ABI.json.gz', P)` 返回 `(saved, state, abi, frame, bus, arch)`。`frame` 是原构造真实返回帧，`state.memory`/`bus.state` 就是该对象完整独立存储；原分配器/metadata 检查点分别保存，不能合并 RAM。下一组件应在此对象上调用真实初始化入口，补入其实际消费的来源字段，再进入 config。`same-Bus-fresh-ctor-then-config-provider-pending.json.gz` 是故意提前调用的依赖探针，不能当作已初始化对象。

执行命令（R 为工作目录）：

```powershell
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_constructor_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --artifacts ../recovered-artifacts --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-constructor
```

实验假设先记在结果目录 `experiment.json`；全过程未导入旧 DMA/config/allocator Bus 的 RAM。
