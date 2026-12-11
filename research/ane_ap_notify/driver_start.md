# 已 init 的 H11：真实完整 start 入口与新 provider

新增 **1095 条目标原指令**的保存路径通过 Unicorn 原字执行及独立 C 检查。
从 `Q/ane-driver-registry/completed-init.json.gz` 恢复的同一 H11 对象，在此 Bus
真正构造并初始化新 AppleARMIODevice，然后从完整 `H11ANEIn::start(provider)`
入口执行。原 `8eb3158` 发布 `driver+1f0=4b0000`，原 `8eb3164 BL` 调用
initializer；真实 snprintf 返回 12 并写出 `/arm-io/ane0\0`，最终在
`8eb1388` 读取尚未发布的 `gIODTPlane[aba4208]` 暂停。

此分支的 allocator/counter、线程、锁、early_random 和 logging backend
是明确的 LAB 服务 ABI。完整 start 尚未返回，initializer 尚未返回，
原 `8eb316c→8eb1904` config 调用仍待前者完成。

## 本次真实状态

地址均相对 `B=fffffe0000000000`，原字来自 21G93 KC。

* H11 driver 仍为 `490000`，vptr=`4193fe0007c26f60`。父 init 产生的四个
  registry/IOService 指针及原 caller 栈保留，原 driver 全对象仅新增 `+1f0` 发布。
* provider=`4b0000`，size=`d8`。以 fresh zero postallocation 契约提供存储后，
  实际执行完整 `88b0980..88b09d8` ctor，调用实际 base ctor 和 instanceConstructed。
  class counter 服务输入为 1，原 LDADD 产 2；vptr 为统一 APDA 重新实际签出的
  `AppleARMIODevice` vtable `7b3ed90`，并非迁入旧 provider 对象。
* provider 的真实 vtable `+a8` 解出 `8613000 IOService::init(OSDictionary*)`。
  复用 driver_registry 已实现的原方法和 fresh services，实际执行完整 provider init，
  返回 `X0=1`；未直接写最终 registry 字段。

| provider 字段 | 本 Bus 新产物 |
| --- | --- |
| +10 | registry ExpansionData `510000` |
| expansion+0 | recursive lock `511000` |
| +20 | property dictionary `512000` |
| +18 | registry dictionary `513000` |
| 两个字典的实际 PACDA buffer | `514000` / `515000` |
| +28 | IOService ExpansionData `516000` |

新 dictionary 的构造、initWithCapacity、buffer PACDA、真实字段 STR 均由原字执行。
新 lock 消费父 Bus 已真实构造并发布的 IOKit group，原子计数由 2 增至 4。
复用的是代码与契约，分配库存、provider RAM 和结果均来自本次恢复的 Bus。

## start 调用顺序与明确服务

真实完整 start 入口为 `8eb30a4`，新函数调用 ABI 为
`X0=490000, X1=4b0000, SP=753e00, LR=7fff8900`；
其基底是父 init 已返回的 Frame，关联保存在每个新 checkpoint 的 `parent`。
并未从旧 caller slice `8eb3118` 发起。

首次原生路径在 `8eb30d4` 缺 `[ab4d000]` 停，保存为 `native-start-guard.json.gz`。
随后独立的 LAB 分支把明确 `early_random()` return `fedcba9876543210` 交给原
`814fe28..814fe38` 四词，`814fe34 STR` 实际发布 guard=`fedcba9876540010`。
从同一已停 start Frame 续接，真实执行：

```text
8eb3114 BL85cbe00 logging wrapper
  → 85cbe18 真实 CNTVCTSS_EL0 读取边界（软件 timestamp ABI）
  → 85cbe44 BL85cbe54（detached logging backend return ABI）
  → 实际 wrapper epilogue/RETAB
8eb3138 → 完整 IOService::start 860acfc，返回 true
8eb3154 → 完整 safeMetaCast 857da14
  → provider 真实 vptr/认证 slot/getMetaClass 88b08ac
8eb3158 STR checked provider → driver+1f0
8eb3164 BL8eb1308 → 完整 initializer 入口
8eb1384 BL8497994 → 实际 snprintf/_doprnt/callback
8eb1388 → 缺 gIODTPlane[aba4208]
```

logging backend 的服务返回不产生 driver/registry 字段。formatter 的 callback PACIA
使用独立明确的统一 APIA；APIB/APDA 沿用父 Bus profile。formatter 原只读跳表、
数字字面量和 `/arm-io/ane%d` 均取目标镜像；`_doprnt_truncates=0` 是既有
Mach-O `__common S_ZEROFILL` 静态初始化绑定，单独记录来源。

## 原生 provider 与恢复边界

额外执行原 `88b096c` operator-new thunk，调用完整目标 `8581240`，在
`8581254` 读取 `typedview[7b51b30]+2c = 7b51b5c` 时严格停止。
这读取的是带 size-class 编码的 live `kt_size`，没有把 class size `d8` 当成其活态值。
该原生 allocator Frame/缺项及独立 `752e00` 调用栈保留在 `phase-000.json.gz`，
也作为 `current-start.json.gz.pending_provider_allocation` 保留。
native allocator 返回与全 metadata lifecycle 尚待运行状态；本次已构造对象走明确
postallocation/counter 服务分支。

```python
import driver_start
saved, state, frame, code = driver_start.restore(
    q / 'ane-driver-start/current-start.json.gz')
# 同一实例的完整 RAM、written provenance、统一 PAC keys、原字 code 和 raw Frame。
# frame['pc'] == B+0x8eb1388；先生产 gIODTPlane，再恢复这个 Frame。
# 父 init 返回帧：saved['parent']['returned_frame']。
```

`load(path)` 返回 `(saved,state,frame)`；`restore(path)` 再返回保存的原字 code。
pending allocator 栈和父 init caller 栈的逐字节保留已检查。局部续跑缓存对照所有
原字及按访问顺序的每次 load，只重用本次新执行的 store receipt，保持当前 RAM
字典及其他暂停栈；不会换入旧 provider/checkpoint RAM。

## 检查与下一输入

`checks.json` 为 `PASS_FULL_START_TO_INITIALIZER_DT_PLANE_BOUNDARY`。
`driver_start_check.py` 只读新保存结果并运行独立 C，验证：provider ctor 的完整
持久 RAM；provider 完整 init 的所有对象字节及 PACDA；整个 H11 对象的实际
provider 发布；guard mask、32B snprintf 输出；真实完整入口与调用顺序；
父 Frame、两类暂停边界、独立栈及完整 checkpoint/原字恢复。
`independent-checks.json` 全 PASS，检查阶段目标指令重跑 0，旧 377/338069 输入重跑 0。

下一输入是 `gIODTPlane` 的真实生产；已有代码入口见
`research/ane_sender/initializer_registry.md` 的
`IODeviceTreeAlloc 85ef82c → makePlane 85fdd6c → OSSymbolPool`。
本实例尚无该 plane/注册关系，不能用 provider 指针或其他 Bus 的 DT 对象代替。

在 R 的 WSL 路径执行过：

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_start.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --artifacts ../recovered-artifacts --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210 --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-start
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_start_check.py --artifacts ../recovered-artifacts --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210 --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-start
```
