# T8132 原生 secondary mapper 发布者

`driver+0x360` 的写者是目标 AP 驱动 `start()` 的 `8eb4d44`。
它保存真实内核服务 `IOMapper::copyMapperForDeviceWithIndex(provider, 1)`
的返回值；同一服务的 index0 返回值由 `8eb4a54` 保存到 `driver+0x358`。
这些 index 是设备 mapper 索引，和社区 Linux task 的 qid/NID/BAR 无字段绑定。

| 原始地址（省略 `fffffe000`） | 实际数据流 |
|---|---|
| `8eb30c4` | `X20 = start()` 的原始 `X1/provider` |
| `8eb316c` | 调用 `initializeANESoCConfig@8eb1904` |
| `8eb21fc` | T8132 分支调用 96B 类型化分配，返回后写配置表 |
| `8eb2288` | 中间还有 `OSString::withCString` 调用 |
| `8eb22fc` | `STRB W8,[X19,#11c]`，同块 `22bc` 产生 `W8=1` |
| `8eb4d30/34` | 读 `driver+11c`；为零跳过 secondary mapper 路径 |
| `8eb4d38/3c/40` | `X0=X20; W1=1; BL 8658ae0` |
| `8eb4d44` | 实际 `STR X0,[X19,#360]`；空返回走 `52bc` 失败分支 |
| `8ea7ba4/a8/ac` | DMA 消费 `+360` 并与原输入 mapper `X22` 比较 |
| `8ea7bb0 / 8ea7c58` | 不相等用 `+368` command pool；相等用 `+370` |

内核 `8658ae0` 的完整原字保存在输出 `discovery.json.mapper_service`。
公开语义基线是已保存源码
`recovered-artifacts/sources/xnu-xnu-10063.141.1/iokit/Kernel/IOMapper.cpp:173-239`：
先 `device->copyProperty("iommu-parent")`，再经类型转换、OSData 的 index
选择和 IOService 匹配取得 mapper。该公开版本和目标内核构建不同，组件执行
目标指令，不把公开源码的运行对象或返回值当目标原生结果。

`mapper_association.py` 复用 `program_variant.prepare`、原指令 lifter 与原
`Frame/Bus` ABI，加载原 DMA、配置和 allocator 的相对引用及实际 RAM 差量。
`resume_publisher()` 接受真正 `start()` 调用 Frame，从 `4d30` 运行到缺失
输入；新 map 覆盖 caller 和 `copyMapper` 入口共24词。当前服务 map 的末端是
`8658b24` 之前，继续执行该 `AUTDA` 还需要真实 APDA 上下文。

本次实际检查是同一个保留 Bus 上的**单条 gate 读探针**：复制 DMA 寄存器
Frame，仅将 PC 改为 `4d30`，原 `X19/driver` 保持原值；在下一条指令前强制
边界。它不是恢复完整 `start()` caller 的 ABI，绝不执行后续 `MOV X0,X20`。
原生 map 和 Unicorn 都在 `LDRB` 的实际读 `0x29011c/1B` 停止，全部
GPR/SIMD/SP/PC/NZCV、完整保留 RAM 和失败读地址/宽度一致。
**尝试原指令1条，完成原指令0条；DMA 仍在 `8ea7ba4`，mapper 尚未发布。**

实际命令（WSL `Codex-AppleResearch`，用户 `researcher`，既有 venv）：

```sh
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
P=$Q/source-recovery/recovered-artifacts
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mapper_association_check.py \
  --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" \
  --payload "$P/firmware/h16_ane_fw_leto_j7x.im4p.payload" --artifact-root "$P" \
  --dma-checkpoint "$Q/ane-target-task/dma-checkpoint.json" \
  --allocator-checkpoint "$Q/ane-program-variant/allocator/checkpoint.json" \
  --base-map "$Q/ane-target-task/dma-map" --output "$Q/ane-mapper-association"
```

结果 `ane-mapper-association/checks.json` 为 `PASS_STRICT_BOUNDARY`，关联状态
`BLOCKED`；原字静态提取64词，新 map24词，unsupported为空。checkpoint 保留
原 DMA Frame、配置 Frame 及更深入的 allocator Frame（`8026c88`），RAM
差量为空。检查没有重跑旧246条、社区原函数或 formatter 案例。

下一依赖是现有 96B 分配所需的活态 type-view flags `7c2f008` 与分配器，
随后让配置表/OSString 调用返回，执行真实 `22fc` flag 写者；完整 `start()`
还需其真实 provider Frame、`iommu-parent` 属性及 IOMapper 服务生命周期。
这些生产完成后，直接调用 `resume_publisher()` 让原 `4d44` 发布关联，再接
现有 DMA map；当前配置分配尚未返回，不能提前发布 `+11c` 或 `+360`。
