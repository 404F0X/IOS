# 原始 m1n1 DART → ANE segment 边界

本组件直接加载并执行 AsahiLinux/m1n1 固定提交
`1c6e5d8914628250709350418546f6bdc426f8cd` 的完整原始模块，完成
IOVA → 物理页区间及 backing 读取。新增 11 项检查 PASS；目标原生入口停在
缺少 `ENABLE_STREAMS[0]` 的物理寄存器 `0x501800c00`。

## 原码与目标配置来源

原码位于 `recovered-artifacts/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/`：

| 原始路径 | 实际调用 |
| --- | --- |
| `proxyclient/m1n1/hw/dart.py` | `DART.__init__:18`、`ioread:39`、`iotranslate:79` |
| `proxyclient/m1n1/hw/dart8110.py` | `DART8110.__init__:255`、`iotranslate:352`、`get_pt:438` |
| `proxyclient/m1n1/hw/dart8020.py` | 原始 `dart.py` 的导入依赖；未执行 DART8020 翻译 |
| `proxyclient/m1n1/{utils,malloc}.py` | 原始寄存器模型、私有 IOVA Heap 构造依赖 |

`OriginalSource` 校验上述五个文件的固定 SHA-256 后，在独立 Python package
中加载完整原文件。没有重写页表 walker。原码 SPDX 为 `GPL-2.0-or-later`；
完整摘要与原函数行号见 `Q/dart-community-code/source.json`。

目标身份来自归档 `recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload`
（21G101 归档 DT；STATE 的 build_compare 已确认与 21G93 的 DeviceTree
manifest/ZIP 身份一致）。`target_binding` 复用
`research/sptm_startup_memory/device_tree.py:project_template` 的解析函数：

- `/arm-io/ane`：`ane,t8132exclave`、`ane-type=0x100`；
  `iommu-parent` 的 `0xcd → dart-ane/mapper-ane → SID 0`、
  `0xd2 → dart-ane/mapper-ane-mpm → SID 11`。
- `dart-ane`：`dart,t8110`、16 KiB 页、16 个 SID；`sid=[0,10,11,15]`，
  `exclave-sid=[1,2,3,4]`，`dart-options=0x25`。
- 经过 `arm-io/ranges` 转换，DART 0/1/2 的**物理** MMIO 为
  `0x501800000/0x501820000/0x501840000`，各长 `0xc000`；
  `0x501810000+0x4000` 是 DAPF，不作为第四个 DART。
- DT aperture 为 `vm-base=0x10000000000`、`vm-size=0x30000000000`。
  原码 36 位模式会截断该高地址；适配器在调用 walker 前明确暂停。
  实际 TCR、地址域及运行配置尚缺。软件案例显式输入 `TCR=9`
  （TRANSLATE_ENABLE + FOUR_LEVELS），没有从 DT 推断目标的 TCR。

## 可恢复接口及消费边界

`TranslationSession(source, binding, input_kind=...)` 要求显式选择
`native_missing` 或 `software_abi`。DT 只提供身份、物理资源范围及 aperture，
不提供运行期寄存器值、TTBR、页表或 backing。

```python
source = OriginalSource(source_root)
binding = target_binding(device_tree, mapper_index=0, instance=0)
session = TranslationSession(source, binding, input_kind='native_missing')
state = session.translate_segment64(segment16, origin='真实 OutputHost64 的来源')
checkpoint = json.loads(json.dumps(session.snapshot()))

session = TranslationSession.restore(source, checkpoint)
# 仅在拿到所要求的真实输入后，显式补充对应物理地址及来源：
session.inputs.supply_register(register_pa, value, origin=register_source)
session.inputs.supply_physical(table_pa, table_bytes, origin=table_source)
state = session.resume()
```

`state.status='pending'` 给出 `register` / `physical_bytes` 的物理地址、
长度、首个缺失字节，或 `unmapped_iova` / 不支持模式等边界。
完整 16 KiB 页缺任一字节就暂停。checkpoint 保存输入来源及原码 `pt_cache`；
恢复后重入只读原方法，不声称保存 Python 调用栈。所有底层写接口拒绝写入。
每次继续未完成请求时，适配器从显式输入重新读取 8 个 ENABLE_STREAMS 字，
刷新原引擎缓存的 enabled_streams；原始页表缓存保留。输入仍为 0 时保持暂停。

`translate_segment64` 接受既有 `OutputHost64` / IOVM segment 的 `<QQ>`
IOVA、长度。完成后 `to_ane_segment(handle=..., tile=...)` 实际构造并调用
现有 `research/ane_ap_notify/community_ane.py:TargetSegment.decode`，把
**原输入 IOVA、长度、来源**交给该 segment 消费者；翻译出的
`physical_ranges[{iova,physical_address,length}]` 作为独立验证结果。

这一值接口对应 `research/ane_sender/program_surface.py` 已恢复的
`IODMACommand` prepared-DMA helper `B+0x8ea7b0c` /
`OutputHost64@B+0x8656dc0` 边界。它不生产 IODMACommand、IOVA、原生 mapper
关联或硬件映射。软件页表、PA 和 backing 始终留在本组件输入对象中；
原 DMA/allocator Bus 没有导入这些输入。现有社区 `ane_submit` 的 u32 IOVA
接纳检查仍会拒绝本例高地址；PA 不能替换该 IOVA。

原始 walker 只提供地址翻译，未检查 PTE 的 subpage 和访问权限；原码的 bypass
分支标记 FIXME，REMAP 未用于地址转换，本组件对此类配置明确暂停。

## 新执行结果

实验假设、判据在运行前写入 `Q/dart-community-code/experiment.json`。
新案例执行原始 `DART.iotranslate` / `DART8110.iotranslate` 各 13 次、
`get_pt` 73 次、`DART.ioread` 2 次，原构造函数各 7 次。
`checks.json` 和 `cases.json` 记录 11 项 PASS：

- 缺 ENABLE_STREAMS、TCR、TTBR、逐级物理页及 backing 的 JSON 暂停/恢复；
  原生入口保留零页表字节。
- 显式软件 ABI 页表跨 L1 边界、合并连续 PA、保留不连续 PA；
  24 KiB 请求得到 `0x1000003000+0x5000`、`0x1100000000+0x1000`。
- 原始缓存跨恢复保留；无效 PTE 由显式替换页修复后，原码的失效项刷新生效。
- 原 `ioread` 按两个物理区间读取完整 24576 字节。
- SID 0/11 身份选择；原 segment 消费者保留 IOVA `0x10001fff000` 和长度 `0x6000`；
  36 位截断及未知 REMAP 配置停在明确边界。

实际命令（WSL 现成环境）：

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/dart/community_check.py --source-root /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd --device-tree /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/dart-community-code
```

输出 `status=PASS,cases=11,native_page_table_bytes=0,native_Bus_writes=0`。
本轮旧 ANE/SEP 检查执行次数为 0。下一依赖是真实运行期
ENABLE_STREAMS/TCR/TTBR、其引用的物理页表字节以及真实 prepared-DMA segment
和 backing 来源；未知的是 live 运行配置，DeviceTree 构建身份已确认一致。

## ENABLE_STREAMS 状态恢复修正

新增单独入口 `--resume-enable-only`，复用上面已通过的软件页表 fixture，
只运行一个新状态变化案例，不运行原 11 项。修正前真实执行在首次显式启用
SID 后仍返回 `stream_disabled`；修正后测试以下连续状态：

1. 首次原构造函数读取的 8 个 ENABLE_STREAMS 字全部显式为 0，保持暂停。
2. 显式补入 SID enable 位后 resume，由原始 walker 完成翻译并形成缓存。
3. 显式关闭该位后发起下一请求，重新暂停。
4. JSON 保存/恢复后显式开启该位，原始 walker 使用保留的 4 页缓存完成翻译，
   新增物理页读取为 0，所有物理输入字节保持原样。

执行命令为上方命令追加 `--resume-enable-only`。
独立结果 `Q/dart-community-code/resume-enable-checks.json`：
`PASS,new_cases=1,old_cases_executed=0,original_cached_pages_preserved=4`。
过程恢复点均以 `resume-enable-` 为前缀。
