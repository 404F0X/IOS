# H11ANEIn init 与真实 provider 发布者

结果：`Q/ane-driver-initialization/checks.json`，新增 **5 路径、377 条目标原指令、459 个绑定原字 PASS**。原字生成状态机与 Unicorn 的全 Frame、RAM、有序读写一致；独立 C 核对 fresh ctor、provider ctor、cast→发布组件的持久状态。旧 497 条与其他既有检查重跑 0。

## +1f0 的实际含义和调用链

目标为 21G93 KC 的 `com.apple.driver.AppleH16ANEInterface`，B=`fffffe0000000000`。

* H11ANEIn address-point vtable=`7c26f60`，`+a8→8ea47e0` 是 dictionary init。此完整 thunk 通过 GOT `7c26e38→7ad4048` 和原 vtable `+b8` 调入 `IOService::init(OSDictionary*) 8613000`，再调用 `IORegistryEntry::init 85fb490`。原生停在 `85fb4b8` 读取 `7ae5608` 的 registry ExpansionData runtime type-view flags。
* H11 vtable `+2b0→8eb30a4` 是 start(provider)。`8eb3138` 调用 base-vtable symbol `7ad4048+2c0→860acfc`；该完整目标 IOService::start 为 BTI/MOV W0,1/RET。
* `8eb3148` 的 GOT `7c26dc8→7b3ed70→ac85c48` 指向 **AppleARMIODevice** metadata。`8eb3154→857da14` 是完整 safeMetaCast：读 provider vptr、真实 getMetaClass slot+38、沿 metadata+10 父链匹配 expected metadata。`8eb3158 STR X0,[X19,#1f0]` 存的是 **通过类型检查的 start 入参 provider**。
* 该字段的值不是新建 HAL 返回值。caller 紧接着 `8eb3164→8eb1308` 执行初始化器，返回后才在 `8eb316c→8eb1904` 执行 config。

公共源码对照：`P/sources/xnu-xnu-10063.141.1/iokit/Kernel/IOService.cpp:783` 的 init 先 registry init 后 service ExpansionData；`IORegistryEntry.cpp:289` 生产 expansion、递归锁和两个字典；`IOService.h:309` 说明 init→attach/probe→start。目标 runtime flags/allocator/registry 未完成时保持原 stop。

## 新输入与实际可执行组件

root 明确要求统一主 ANE PAC profile。旧 SEP ctor checkpoint 的 APIB/APDA 与主线不同，保留原样；本次在新 fresh Bus 上用统一 APIA/APIB+pool APDA 真正执行 ctor，未对旧 vptr 重新签名。原始新分配存储为 0：公开 `OSObject.cpp:335` 为 typed `Z_WAITOK_ZERO` 合约，目标 `8581284` 确实传 W1=4；原生 allocator 本身仍缺运行态输入。

新 driver=`490000`、size=`e380`，统一 profile 产 vptr=`4193fe0007c26f60`。此对象进入完整 init 链，在上述 registry flags 停。

独立 provider 函数组件采用新的 zero postallocation ABI，地址=`4b0000`、size=`d8`，真实 `AppleARMIODevice` 构造 `88b0980..88b09d8` 生产 refcount/vptr，并执行真实 instanceConstructed。该类元数据及类名来自 AppleARMPlatform 的原始构造/静态声明，getter `88b08ac..88b08bc`，vtable=`7b3ed90`。两个类的 counter 服务 ABI 均明确提供已有实例计数 1，原 LDADD 分别产 2。

原生 start 全入口在 `8eb30d4` 缺 live guard `[ab4d000]` 停。另一个明确的 caller 组件 ABI 从 `8eb3118` 进入：X19 为本 Bus 的已构造 driver，X20 为本 Bus 真正构造的 provider，使用独立 SP；真实执行 base-start、safeMetaCast、getter 和 `8eb3158`，产 driver+1f0=`4b0000`，随后在初始化器 `8eb1340` 读取同一 live guard 停。未直接回填 +1f0，也没有绕过初始化器进入 config。

该 caller 组件保留 init 尚未完成的事实；它与完整 native start 是两条明确入口，不能称为完整原生启动。init、native-start、caller-component 使用互不覆盖的栈窗口，保留各自待输入 Frame。

## 继续方法

`driver_initialization.load_checkpoint(Q/'ane-driver-initialization/real-provider-cast-publication-to-initializer-guard.json.gz', P)` 返回 `(saved,state,abi,frame,bus,arch)`，最后 Frame 停在真实 initializer guard 读取处。同一 checkpoint 的 `pending_native_frames` 保存 init/start 原停帧；恢复相应 Frame 继续时使用此同 Bus，不合并另一 checkpoint 的 RAM。

正确完整生命周期仍需 native registry flags/allocator/lock/dictionary、真实 provider attachment/state、live guard，之后才是 initializer→config；已有组件产出的原始字段和真实停点都可保留续接。

执行命令（R 为工作目录）：

```powershell
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_initialization_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --artifacts ../recovered-artifacts --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-initialization
```

实验假设、原字、loader fixup、所有 Frame/RAM/写序列分别在结果目录 `experiment.json`、`target.asm`、`source.json` 与分阶段 `.json.gz`。
