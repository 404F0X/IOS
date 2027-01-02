# 完整 BootKC fixed 声明集合与真实 parser 前缀

实验假设：按公开 `kalloc_type_view_parse(KTV_FIXED)` 的 fileset/section 规则，可从
目标21G93整个BootKC产生完整声明集合；同一集合交给真实 `view_copy` 后，应在
首个需要尚缺的data-heap zone生命周期处停止，之前的processed/index/scratch写入
应与独立C一致。完整集合分析与已经执行的运行态前缀分别报告。

## 完整声明集合已运行

目标是现有21G93 kernelcache，没有获取新固件。Python复用项目 `locate.macho`
遍历完整 MH_FILESET；独立C直接遍历原文件的 LC_FILESET_ENTRY / LC_SEGMENT_64，
选择公开XNU `__DATA_CONST,__kalloc_type`，两个实现的顺序、地址、成员索引、
flags、size和size-class完全一致。

| 完整范围 | 实际数量 |
|---|---:|
| fileset成员 | 292 |
| 固定类型section | 283 |
| 固定类型声明（含data/VM） | 6820 |
| 普通fixed候选 | 6027 |
| data-only | 734 |
| VM | 59 |
| size classes | 29 |
| 按公开规则归并的unique signatures | 1728 |
| 其余distinct type数（total−unique） | 2311 |

所有name/signature的原始地址由实际format8解析，字符串原字节保存在集合文件。
独立C与Python执行公开 `kalloc_type_cmp_fixed` / `create_iterators_fixed` 的排序、
前缀signature折叠和name分组规则，全6027个普通候选的排序顺序及29类统计相同。
这里运行的是**公开源码规则的完整声明分析**；没有把host libc qsort说成目标A64
qsort执行，也没有修改运行态processed、zone、stats字段。

`Q/bootkc-typed-views/declarations.json.gz` 包含全部283个section、6820份64-byte
原始声明、解析后的name/signature地址及原始字符串字节、6027项排序地址序列和分组。
原64-byte声明中的zone/stats零字段仅作为镜像证据保存，不作为有效运行态输入。
简表为 `inventory.json`。这份完整集合可直接供后续目标全分支qsort/iterator使用。

## 真实目标 parser 的新完整输入

从原 `dlut-real-stores.json.gz` 恢复其生产的DLUT，没有重跑DLUT及旧5view案例。
接入完整6820个声明的编译期flags/size，提供新完整集合专用的scratch存储ABI：
base4b0000、capacity6821；这不是一次已完成的VM scratch allocation。

按真正BootKC member顺序，第一个section是com.apple.kernel：
`K+7ad6760..7ae96a0`，1213个fixed声明。将此完整section范围交给真实
`kalloc_type_view_copy(KTV_FIXED, ..., slide=false)`，没有挑选新的少数view替代集合。

193条新增原指令、38个新增绑定词通过完整Frame/RAM/顺序访问的Unicorn对照，
独立C对照persistent RAM/访问序列也通过。目标实际：

- 为首6个声明写出KT_PROCESSED。
- 为前5个普通fixed声明产生size-index与scratch指针，实际count=5。
- 第6个声明 `K+7ad68a0` 是data-only，真实调用 `872e674`。
- 在 `872e698: LDRH W9,[X9,#e76]` 读取
  `KHEAP_DATA_BUFFERS.kh_zstart @K+7ad5e76` 时停止，缺2字节运行态heap zone索引。

当前完整Frame/RAM在 `Q/bootkc-typed-views/checkpoint.json.gz`；结果为
`prefix-checks.json`。全部6820个view的zone/stats仍缺，没有注入空zone表示成功。
真实collector尚未完成首section，更没有走完其余282个section。下一依赖是该Bus
的data heap/zone创建生命周期；完整声明分析已经完成，完整目标运行态摄入仍待继续。

```sh
python -B research/typed_heap/bootkc_views.py --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
```
