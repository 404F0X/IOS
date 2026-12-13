# Own source tables → real regions / qsort / phase

本实验消费 `sptm-source-layout-tables` 自产的两 descriptor、metadata 与 root，
从其实际 `89094` 开始执行 `BL88618`。旧 303469 原词只做完整 fetch、ordered
data read / write、VA→PA 和最终 RAM 证明，不重跑 guest。

原目标先保存 region tail、实际 qsort 返回及最终 phase strict，再运行独立 C。
C 从自己的 raw loader/source/入口/MMU/full438/descriptor/workspace/layout/
reserve/commit 重算，然后在同一 Bus 上调用既有
`vm_sptm_boot_layout_sort_state_at_reference`（profile8），使用真实 qsort 闭包，
包含本侧原 PACIA 签名的 comparator、AUTIBSP 与 BLRAA。没有完成 region 输入。

phase 使用既有 `sptm_boot_switch`，只为实际 `8909C LDSETL` 声明显式单 PE /
同步 Normal RAM release-atomic 软件域。leaf barrier 仍是 tables 的独立软件域；
原 MMU/TTBR、软件 CPU 的真实 PAuth 和 `actual_same_main=false` 边界保留。

raw query node 沿用前链，未改 fixture。其生产代码是
`sptm_boot_workspace_relocated_check.declare_inputs`：序列化节点只有 `name`
与 `BootKC-rs`，并声明 `586F8/589A0` node/wrapper carrier；
`sptm_layout_source_workspace_check.fixture` 把它们追加为函数 ABI raw storage。
`sptm_source_layout_check.publish` 在完整 source finalADT 发布后才声明这些 raw
storage，因此真实查询读取该小节点。source 完整 memory_map / finalADT 是另一
条已发布产品；把该发布树接到实际 DT 初始化及 carrier producer 是后续前驱。

运行（WSL venv Python）：

```sh
/home/researcher/apple-research/.venv/bin/python research/vm_bootstrap/sptm_source_layout_regions_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python research/vm_bootstrap/sptm_source_layout_regions_check.py
```

默认输出 Q 的 G-backed `sptm-source-layout-regions`，reference=`C-v1`。
`reference(..., continuation=None)` 在 phase 快照之后同步交出同一 h 的
`switch_result/state`，其中 pending helper frame 仍按真实 CPU 边界保留。

结果 `Q/sptm-source-layout-regions/C-v1/checks.json` 为
`PASS_SOURCE_LAYOUT_REGIONS_PHASE`：397 新原词，累计 303866 词；648784 有序
访问、923244B 全 RAM、5230 PAuth、7932 DC ZVA、known GPR/SP/NZCV、实际 Q0
producer 与其余 SIMD、标准 keys 均匹配。旧 303469 fetch / 648615 data access
完整 readproof 通过，旧 guest 重执行为 0。

实际产生并排序的两条 24B region 如下；最后 4B padding 均保持原值 0：

| Physical | Assigned VA | Pages |
| --- | --- | ---: |
| 3008688000 | FFFFFE0019FA4000 | 23 |
| 30058F4000 | FFFFFE001A000000 | 15 |

真实 qsort 一次调用、一次 comparator、零 swap，返回 `89098`；phase 随后提交
`0x173`，converted=0。实际 required SPTM-ro 查询发出
`FFFFFE00186F6904`（72904）的诊断调用，return PC=`FFFFFE00186F6908`，
argument0=`FFFFFE001868AB34`，defined mask=1。最终真实 strict 为
`[4, FFFFFE0018718A44, FFFFFE0018718A44, 0]`（94A44），
SP=`FFFFFE0018642F00`，known mask=`7ff80101`，SP known。

缺失前驱是本 recipient 的真实 DT node/carrier producer：当前 raw 查询节点
只含 BootKC-rs，证据 `sptm_boot_workspace_relocated_check.py:45`；carrier 在
同文件 48 行声明，再由 `sptm_layout_source_workspace_check.py:27` 追加。
完整 source finalADT 没有接进这两个 carrier。该节点、fixture 和查询返回都未
修改；layout epilogue 尚未返回。后继 shared export 可使用现有同步 h 接口，
实际 main 的连续接线仍需上述 carrier 前驱。
