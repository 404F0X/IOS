# H11ANEIn init：同 Bus registry 生产

结果：从统一 PAC fresh constructor 后的真实 H11 init 暂停 Frame 续接，
`8ea47e0 → 8613000 → 85fb490` 的调用栈最终返回 `X0=1`。
本分支明确采用 fresh allocator-return、detached lock/thread/ID 服务 ABI；
所有 driver registry 指针由目标原指令写入。原生 flags、zone、metaclass、
锁运行环境的首次缺项 Frame 仍独立保留。

地址均相对 `B=fffffe0000000000`；目标为 21G93
`kernelcache.release.ipad16.payload`。完整代码原字及 fileset 在
`Q/ane-driver-registry/source.json`，每阶段 Frame/RAM/读写记录在
`phase-000.json.gz` 至 `phase-021.json.gz`。

## flags 的真实来源

`7ae5608` 是 `7ae55e0+28`，目标 init 的 typed allocation 对应
`IORegistryEntry::ExpansionData`，编译声明字面名为 `site.ExpansionData`，
原 flags=`64`，size=`20`。另两个实际消费声明为：

| view | 类型 | 声明 flags / size |
| --- | --- | --- |
| `7ae54a0` | `_IORecursiveLock` | `64 / 28` |
| `7ae5aa0` | `IOService::ExpansionData` | `64 / 40` |

复用 `research/typed_heap/sep_views.py` 的代码生成和独立 C 模型，在本实例
自己的 Bus 引入目标编译声明与配置字节，执行完整 `872f090..872f0e0` DLUT
生产者及 `872ee28..872f05c` 声明 parser。新 seed=`83f1c2d4`；
`872ef08` 实际写出 `KT_PROCESSED` 后 flags=`8064`，`872ef28` 写 size index。
`8026b28` 是后续 zone assignment writer，当前 zone/statistics 字段仍缺失。
这些是独立 pre-ingestion 声明组件的真实输出，live typedview 的值仍待启动链输入。

## 实际生产链与有限服务边界

* `8027108` typed allocator 在 `802711c` 读取 view 的 zone 时暂停。
  服务 ABI 只授予 fresh zero storage，并从 `8027164` 原 allocator epilogue
  续接；真实 caller 的 STR 负责发布对象字段。
* 原 `lck_grp_init 802b5d0..802b6c4` 构造 fresh `IOKit` group，使用镜像原字符串、
  原 `strlcpy/strlen/bcopy`。缺省运行锁模式、TPIDR_EL1 和 group ID 的原始停点
  分别保留；detached ABI 明确输入 mode=4、software TID=17、local ID return=1。
  真正 `802b640 CASA` / `802b680 CASL` 先后写 detached owner `17` / `0`。
  再执行 IOLibInit 的原 `85ec000..85ec008`，由 `85ec004 STR`
  发布 `IOLockGroup[aba20b8]`，随后原 IORecursiveLockAlloc 消费它。
* 两个 dictionary 先保留原 metaclass 分配和具体类 typed allocator 停点，
  fresh zero allocation 后执行真实 `8589d94` postallocation ctor；独立的类计数
  ABI 初值为 1，实际 LDADD 更新。将实际构造返回值接回各原 factory-return
  continuation，再执行完整 `8588eec initWithCapacity(4)`。
  字典 buffer 的真实 allocator-return ABI 为 `(X0=fresh 64B, X1=64)`。
  实际 PACDA 为 vptr diversity=`cda1`、buffer diversity=`a486`，均使用
  统一 APDA key 和原地址 modifier。
* detached accounting 初值 0、optional bootstrap name key=0、软件 thread、
  有限 registry rwlock 服务均在 `services.json` 单独列出。
  真实 registry init 从这些输入计算并写字段；原 allocator/meta/锁原生入口
  不由合成指令或完成位替代。

公共源码对照为 `P/sources/xnu-xnu-10063.141.1/` 下
`iokit/Kernel/IORegistryEntry.cpp:289`、`IOService.cpp:783`、`IOLib.cpp:186`
及 `libkern/c++/OSDictionary.cpp:84`。复用 AVD registry 的执行接口与代码
receipt，原字重新绑定本 KC；其 Bus RAM 未作为输入。

## 已产状态及后继接口

driver=`490000`，完整 init 返回 true，vptr 保持 `4193fe0007c26f60`。

| 原字段 | 产物 | 实际发布 PC |
| --- | --- | --- |
| driver+10 | registry ExpansionData `4d0000` | `85fb4d0` |
| expansion+0 | recursive lock `4d2000` | 原 registry init |
| driver+20 | property dictionary `4e0000` | `85fb5bc` |
| driver+18 | registry dictionary `4e1000` | `85fb6e4` |
| driver+28 | IOService ExpansionData `4e4000` | `861304c` |

两字典 count=0、capacity/increment=4，实际 PACDA buffer 分别指向
`4e2000` / `4e3000`。lock/group 的完整结构也已由原构造和实际原子写者生产。

```python
import driver_registry
saved, state, frame = driver_registry.load(
    q / 'ane-driver-registry/completed-init.json.gz')
# state.memory 是恢复后的这一实例 Bus；不与旧 config/provider Bus 合并。
# frame 是 raw_target 格式：整数 x[31]/q[32]/pc/sp，nzcv 为架构位值。
```

keys 是主 ANE 统一 APIA/APIB/APDA、QARMA5/base/VA48。
后继应在此同一实例执行 attach/start/provider 生产者，再进入 config。
当前 `driver+1f0` 尚未发布；真正 provider、live stack guard 和原生 allocator/
锁域仍是下一输入。

`driver_constructor.State` 新增持久 `.written` 字节集合、
`snapshot_written()` / `restore_written(ranges)`。原指令 store 自动记录；
清空阶段 trace 不会清空字段来源。新 checkpoint 需保存
`written_ranges=state.snapshot_written()`；本文件的 `save/load` 已落实。
旧 ctor loader 在无该项时从保留的原 store trace 导入来源。
config 的 `+1f0` 检查使用此集合，raw allocation 的字节存在性仍不构成发布。

## 新检查与命令

新原指令共 **338069** 条：DLUT **337334**，三个 parser 各 **73**，
registry/init/group/字典新增阶段合计 **516**。
DLUT/parser 与独立 C 的完整持久 RAM 和有序访问一致。
`driver_registry_check.py` 另用独立 C 比较完整 driver、ExpansionData、lock、
group 和两个字典的所有字节，并验证真实字段发布 PC、CASA/CASL、
返回 callee-saved/SP、两类 PACDA、trace 清空和 checkpoint 往返后的 provider 来源。
`checks.json` 与 `independent-checks.json` 均 PASS；旧 guest 检查重跑数 0。

在 R 的 WSL 路径运行：

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_registry.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --artifacts ../recovered-artifacts --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210 --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-registry
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_registry_check.py --artifacts ../recovered-artifacts --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210 --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-registry
```

后一个命令只读新保存状态并执行独立 C，原指令重跑数为 0。
