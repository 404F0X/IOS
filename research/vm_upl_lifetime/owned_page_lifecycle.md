# 同域 SPTM 所有页 → AP 插页、完整释放与重新取页

本组件实际跑通：恢复的整域 SPTM 祖先 → `884C8/87B68` AVAILABLE 重分类 → `76024` 实际元数据导出 → AP `libsptm_init` → 页初始化 → 对象锁 → 插页 → 完整 `vm_page_free_unlocked` → 对象解锁 → `vm_page_grab_options`。最终返回原页描述符 `fffffe0016100000`，其 PPN 是实际重分类资源 `8002B8000 >> 14 = 2000AE`。

## 来源与有序前置

原 `apfs-available-retype/continued.ram.bin` 已丢失。本次从 `recovery-data/20261210-rebuilt-sptm-checkpoints.tar.gz` **只提取** `runs/rebuilt-sptm-boot-base/` 下四个现存成员至 `Q/vm-owned-page-lifecycle/ancestor/`：`continued.json`、`continued.physical.bin`、`continued.caller-stack.bin`、`production-receipt.json`。保留 4 MiB PA backing、实际区域映射、独立 64 KiB 栈及原架构/有限 TLB 请求状态；恢复调用 `restore_base`，执行的原旧启动词数为零。

该祖先实际 dense 指针是 `fffffff027140000`，物理范围 `800000000..800400000`，flags `37B`。本次显式 `884C8(name=实际AVAILABLE名称指针, old=0, new=11)` 函数 ABI 消费其真实三行描述符、metadata、页表及有限维护域；160 个 AVAILABLE 页中实际重分类 **82** 页，产生 **82 个 PTE store、82 组 ISHST/VAALE1IS/ISH/ISB**。没有复用丢失输出中的147页、旧 dense 地址或页种类值。

**与 STATE 的 EXCLUDED 绑定：**这里继承的是早期 **4 MiB LAB 物理地址假设**，域为恢复文件中的 SPTM finite component（VMID7，既有执行/维护上下文原样恢复）。完整 BootArgs 是在 `fffffff027460000` 声明的1160 B 软件函数输入；DeviceTree 是在 `fffffff027410000` 的真实299284 B payload 加 length-bit31 loader 投影。该 LAB managed 范围 `800000000..800400000` 与模板 `pmap-io-ranges` 的 PCIe row1 `800000000..A00000000` 冲突，`caller_prefix_continue.py:25` 已记录这一资源缺口，STATE 因而将其原生 VM 映射分支列为 **EXCLUDED**。本次82页和后续 AP roundtrip 是这个明确 LAB component 域内原算法的执行结果；原生 VM/pmap 地址范围准入仍是 EXCLUDED。`ancestor-classification.json` 记录两者的来源绑定，checkpoint 标记 `native_mapping_admissible=false`。

恢复祖先曾在区域指针转换前执行过导出，其 Args 仍存旧 dense 指针 `27180000`。因此本次在真实重分类之后，重新以明确的 interior-function 地址寄存器 ABI 执行 `76024..760F0`，由原 `76098` 写入当前实际 dense 指针 `27140000`。没有直接修 Args 数据。

## AP receiver 与同域连接

AP 从 `Q/vm-page-lifecycle/input.json.gz` 的 **virgin INPUT** 声明空对象、hash、页描述符、线程/CPU；在全部 AP 调用之前，明确声明一色空 free queue、空 per-CPU cache、有限统计/策略字段与 compact thread ID。物理页来自本次 producer，选择条件同时要求：在实际 AVAILABLE 描述符范围内、原 kind0 → 本次真实 kind11、两项实际引用计数均为零。`resource-selection.json` 保存候选和依据。

原字 AP 仅投影 160 B SPTM 只读源：

| 指针 | 长度 | 当前 canonical physical 文件偏移 |
|---|---:|---:|
| `fffffff0270A50E8`（导出的 libsptm Args） | `90` | `A50E8` |
| `fffffff027140AE0`（所选页的实际 dense row） | `10` | `180AE0` |

投影来源为本次 `export/original-target.physical.bin`。AP 原访问证明这两个区域没有写入。独立 C 从最初完整 PA backing 重新实际调用重分类与导出算法，再经同一 `PABackedMappedView` 直接读取上述源地址；C 不安装 raw target 的完成数据。AP ready/global 元数据区最初是 `CC` 存储，由实际 `87268B0..8726984` 初始化。页 PPN 由实际 `8106838` 写入。

AP 有序函数 ABI：

| 阶段 | 原入口 / 边界 | 新退休词 |
|---|---|---:|
| libsptm 初始化 | `87268B0` → caller return | 54 |
| 实际非数组页初始化片段 | `810680C` → `810683C` | 10 |
| 对象 exclusive 锁 | `80E9F58` → caller return | 43 |
| 插入 | `8107F68` → caller return | 172 |
| 完整释放 | `810A520` → caller return | 565 |
| 对象解锁 | `802E72C` → caller return | 60 |
| grab 至新增代码缺口 | `810C2F0` → `8726E18` | 179 |
| 沿真实 Frame 补齐 last-mapping 后继 | `8726E18` → caller return | 239 |

两处 `DMB ISHLD` 接收器只准入 `810C638/810C83C` 的原词 `D50339BF`。契约为显式一个 PE、同步 Normal-memory 访问、无异步/Device 请求；这是软件架构请求域。普通 MRS 仅取该 AP INPUT 已声明的 TPIDR_EL1。

## 结果与一次实际修复

- SPTM：**24,453** 新原词，原解释执行与 Unicorn 完整 CPU/SIMD/PA/独立栈/有序访存一致；独立 C 的完整 PA RAM 与全部非私有有序 store 一致。
- 导出：**51** 新原词，独立 C 完整 PA 与有序访问一致。
- AP：**1,322** 新原词；独立组合 C 的完整适用 RAM、**1,863 有序访问字节**、**14 架构请求（其中2次DMB）**一致。实际 inflight 与 last-mapping 查询在 refill、pop 两条路径都完成，返回原 PAGE；对象 resident/free_count 最终均0。
- 合计 **25,826** 新原词；旧已通过原字 scope 重放0；成功 callee 服务0。

新路径发现 `page_grab.c` 的一个原 PC 绑定缺陷：slow-unlock 返回后读 `thread+1A8` 实际位于 `810C71C`，快速路径才是 `810C6BC`。经 root 授权修为条件 PC。首次缺初始化 SP+40 spill 的 C、随后首次 PC 差异 C 均保存在 `ap/C-first-missing-init-SP-spill*`、`ap/C-target.json.gz` / `C-difference.json`；修正结果另存 `ap/C-corrected-grab-unlock-PC.json.gz`。原字均从缓存复用。

## API、缓存与恢复

- `owned_page_retype_reference`：复用现有 `available_retype_readable.c` 全算法及严格 read/write/maintain 接口。
- `owned_page_export_reference`：复用 `sptm_shared_export` 实际导出算法。
- `owned_page_ap_reference`：直接连接已有 object_lock、insert、full-free、object_unlock、grab C；libsptm 初始化复用 `shared_metadata_readable.c`，适配精确原访存 PC。结果内各子组件保留自身计数；顶层 reads/writes 是初始化前端计数。

链接单元列表在 `_check.py:ap_check`；包含 owned_page_lifecycle、object_lock、object_unlock、page_insert、page_free、free_prepare_queues、free_prepare_object、page_remove、page_lookup、page_grab、page_release、delayed_queue、delayed_work 及 object_unlock 组合接口所需 abort_finish/abort_range/error_completion。

缓存与入口：

```text
Q/vm-owned-page-lifecycle/result.json
Q/vm-owned-page-lifecycle/checks.json
Q/vm-owned-page-lifecycle/export/checks.json
Q/vm-owned-page-lifecycle/ap/checks.json
Q/vm-owned-page-lifecycle/checkpoint.json.gz       # AP最终Frame/RAM/声明架构和同域来源
Q/vm-owned-page-lifecycle/owned-source.json        # 完整SPTM PA域/stack/banks/finite请求
```

`owned-source.json` 的 backing 指向 `export/original-target.physical.bin`，AP checkpoint 的 `SPTM_checkpoint` 指回此文件。后继从 AP `frame/registers/sp/blocks/architecture` 续接；物理元数据源保持同一域。`source-visited.json`、`export/source-visited.json` 和 AP `source*.json` 保存新执行原词闭包。`--phase producer/export/ap` 分开生产与检查，已有目标/C结果走缓存。

当前得到的是有来源物理所有权与明确 AP receiver 的完整函数链。原生启动仍停 `890B0` 的 `SPTM-ro` loader 来源，实际 TTBR 安装及 AP 原生 BootArgs/物理页 allocator 库存继续由各自 producer 任务补齐。长任务均已结束，无活动 handle。
