# AVD 地址 accessor 与 H16 producer

新增 `accessor.py` 实现 `0xfffffe00086682e0` 的完整本地 wrapper 行为及其 map-method
callee `0xfffffe000865dda0`，并把返回的 uint64 经真实调用关系接到现有 H16 selector。
接口现在从显式内存、线程与认证状态求值；新 CLI 没有直接指定最终 X25 的选项。

## 真实 ABI 和对象路径

`AppleAVD::start` 中 `8964748` 将 `*[X19+0x100]` 装入 X0；`896474c` BL accessor；
`8964750` 将 accessor 返回的 **完整64位 X0** 放入 X25。

wrapper `86682e0..8668318` 是尾调用，没有返回 bool：

1. 读取 `[X0]`，以 DA／`blend(X0,0xcda1)` 认证 vtable。
2. 读取 vtable `+0x80`，以 IA／`blend(slot_address,0xacfe)` 认证目标。
3. 设置 X1=0、X2=NULL、W3=0，以 BRAA 尾调 `(map_object,0,NULL,0)`。

目标镜像中 `0xfffffe0007a9aad8` 的原始 format8 指针为 `0x8011acfe01659da0`；
cache base=`0xfffffe0007004000`，target30=`0x1659da0`，目标为
`0xfffffe000865dda0`。运行 state 认证出的目标必须等于该实现，其他 override 精确停止。
这项镜像槽值没有被当作当前运行对象的 vptr。

该 map-method 的本地源逻辑：

```c
recursive_lock(gIOMemoryLock);
descriptor = *(uint64_t *)(map_object + 0x10);
offset = *(uint64_t *)(map_object + 0x20) + supplied_offset;
address = descriptor->vtable[0x98 / 8](descriptor, offset, length_pointer, options);
recursive_unlock(gIOMemoryLock);
return address;
```

当前 wrapper 的 supplied_offset=0、length_pointer=NULL、options=0。
descriptor vtable 也经过 DA 认证；其 `+0x98` 方法使用 IA diversity `0x649a`。
`0xfffffe000865de48` 的准确服务 ABI 是：
**X0=descriptor，X1=map+0x20 字段，X2=NULL，W3=0，返回 X0=uint64 address**。
它是 descriptor 提供的地址；当前没有根据名字把它认定成已观测硬件 PA。

公开基线的同构接口见 Apple
[IOMemoryDescriptor.cpp 的 getPhysicalAddress 与 map getPhysicalSegment](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp#L5093)。
目标行为以本次保存的实际指令为准。

## 本地状态与明确边界

`State.from_json()` 的 `memory` 是显式 byte blocks：`address`、`data_hex`。
其他字段为 `driver_this`、`tpidr_el1`、`authentications`、可选 `services` 和输入来源
`provenance`；数值支持整数或 `0x` 字符串。

`authentications` 每项明确给出 `key`、`raw`、`modifier`、`result`，作为外部认证结果。
没有匹配记录时停止在精确 AUTDA／BRAA PC。
未展开的外部服务通过 `service_provider(state,event)` 或显式 `services` 提供；
JSON 服务记录必须匹配 `target`、`args`，另给 `return_x0` 与可选内存 `writes`。
这些记录是服务输入，不算该服务源码恢复。

map-method 的真实锁逻辑已实现为串行本地状态操作：global pointer 位于
`abf7e90`；owner=`lock+0x18`；递归计数为 `lock+0x20` 的 uint32；线程指针来自
TPIDR_EL1，线程 ID 为 `thread+0x4a0` 的 uint32。首次获取使用 8B CASA，最终释放
使用 4B CASL，顺序属性记录在 trace。争用／释放慢路径分别停在 `802bd98` 和
`802ca00` 的显式服务，当前没有原生原子或 PAC 执行。

任何内存／寄存器／认证／服务缺失都会返回 `needs_accessor_state`，包含精确地址、
宽度、PC 或调用 ABI，保留停止前已发生的状态写入。重新运行需要原始输入状态；
当前接口不提供从停止点恢复执行。

目标归档里没有运行中的 map／descriptor 对象快照，因此 descriptor 的实际 vtable
`+0x98` 目标尚未绑定。继续这一层需要 map+0x10 指向对象的实际 vptr 及其认证后槽值；
当前实现停在这个准确动态服务边界，没有选取第一个 descriptor 类型。

## 接线与本轮运行

```python
from accessor import State, select_h16_from_state
result = select_h16_from_state(
    avd_version_bytes, soc_generation_bytes, State.from_json(explicit_state),
    mmio_word=observed_word,
)
```

成功取得地址后，函数把返回值交给现有 `select_h16`。
`mmio_word` 继续是 mapped AVD base `+0x1100000` 的显式运行输入。

从仓库根目录运行：

```powershell
python -B research/avd/accessor_select.py `
  --kernel '../../research_artifacts/apple-m4-ipados-17.6.1-20261202/vm-vfs-upl/evidence/target/kernelcache.macho' `
  --selector-observations research/avd/.local/selector/selector-observations.json `
  --output runs/avd-accessor
python -B research/avd/check_accessor.py --output runs/avd-accessor
```

有实际状态时追加 `--state <state.json>`、`--mmio-word <u32>`。
第一条命令只检查本次新实现的三个代码窗口和一个 vtable 槽，保存原始字节与反汇编到
`runs/avd-accessor/accessor-observations.json`，没有重跑定位／构造器扫描。
本轮真实目标字节检查 exit0；当前输入停在缺 X19（AppleAVD this），没有硬件状态快照。
沿用的 DT 明确标为归档输入。

新增的两个有限 case 均已通过，结果在 `runs/avd-accessor/checks.json`：

- 正常：明确合成的 descriptor 服务按 fixture 内存计算地址，验证非零 map offset
  和准确四参 ABI、64位返回、获取与释放锁、X25 接线及 revision `0x1a0`。
- 缺输入：同一内存省略 descriptor 服务，停在 `865de48`，返回准确四参请求。

正常 case 的 descriptor 服务是协议 fixture，未计作目标 descriptor 实现。
旧六项 locator 与五项 selector 结果直接复用。
