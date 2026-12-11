# Fixed typed zone 创建的真实前缀与依赖

实验假设：OSMetaClass ExpansionData 的 parser 已生产 index1；目标 caller 的
配置选择代码应从自身29项 `kt_zone_cfg` 读出32字节。真实 typed-zone 创建 helper
在创建 zone 之前先申请32字节的名称存储，因此会进入该 Bus 尚未建立的 thread /
permanent-zone 生命周期，而不是直接发布 view.zone。

## 来源与调用顺序

公开 `xnu-10063.141.1/osfmk/kern/kalloc.c`：

- `1778..1822`：fixed init 的 parse → qsort → iterators → create_zones。
- `1693..1774`：按大小类/signature/type 频率分配预算，调用 create_zone_for_size。
- `1496..1542`：先 `zalloc_permanent(MAX_ZONE_NAME,0)`，格式化名称，再调用
  `zone_create[_ext]`；返回的真实 zone 才能放入数组及后续 assign。
- `545..615`：zone/stats/shared/signature 赋值，沿用前一批确认的真实写者。

目标入口及调用点：

| 阶段 | K+地址 |
|---|---|
| fixed init | 872f07c |
| qsort 调用 / 函数 | 872f114 / 84e57b0 |
| fixed comparator | 872db48 |
| iterator / create_zones | 872dc50 / 872e034 |
| budget distribute / redistribute | 872e31c / 872e9b4 |
| create_zone_for_size | 872deb4 |
| 名称永久分配调用 / 函数 | 872df10 / 8085140 |
| 格式化 / 真正创建 | 872df24 / 872df3c→808a2f8 |
| kt_next / 返回数组 / shared 写入 | 872df44 / 872df48 / 872e010 |

## 本批实际连接

从 `Q/sep-typed-views-meta/fifth-checkpoint.json.gz` 精确恢复同 Bus。保留五个
parser 的结果、pending MetaClass Frame、原 IB/DA profile、整个旧 RAM 和旧栈；
新函数 ABI 使用独立 `760000..768000` 存储，SP=767f00。

1. 从已生产的 ExpansionData `kt_size` 得到 index1，以原 caller block
   `872e140..148` 执行真正的配置选择，X2 实际成为32。3条新原指令/C PASS，
   单独保存 `target-size-selector.json.gz`。
2. 同 Bus 进入真实 `kalloc_type_create_zone_for_size(output,1,32)` helper。
   **count1 是明确的有限 helper 入口 ABI，不是已执行完整 sort/预算策略的结果**。
   `size32` 采用上一步实际选择结果。目标调用 `zalloc_permanent`，参数真实为
   permanent-zone `K+ab61000`、名称长度32、alignment0；这不是新 typed zone。
   36条新原指令执行至 `8085170: MRS X25,TPIDR_EL1`，缺该 Bus 自己的当前 thread。

`checks.json`：2路径/39条新原指令 PASS，绑定112词。完整 Frame/RAM/顺序字节
访问与 Unicorn 相同，独立 C 对照 persistent RAM/访问序列及实际 allocator 参数。
此前全部 RAM（包含 pending MetaClass 整个栈区）逐字节保持；原DLUT、五个 parser
与MetaClass42条均未重跑。每个新阶段的 PASS 单独保存，后续直接恢复。

当前 Frame：`Q/sep-typed-zones/zone-name-allocation-needs-thread.json.gz`，
PC=`K+8085170`，error3，需求 `tpidr_el1`。名称申请尚未返回；没有执行
`zone_create_ext`、数组发布、`assign_zone_fixed` 或制造 zone/stats 成功。

完整 population 的真实 sort/iterator/预算结果仍需接入；即便进入名称分配，仍需
此 Bus 的真实 thread/preemption、permanent-zone ticket/页库存及其 VM 来源。
已有其他 Bus 的 zone 库存没有移植到这里。

```sh
python -B research/typed_heap/sep_zones.py --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
```
