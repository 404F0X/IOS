# SEP/ANE 共用 fixed typed view 的真实生产者

目标是 21G93 KC；此前确认的 21G101 执行字一致性直接沿用。公开依据为
`xnu-10063.141.1/osfmk/kern/kalloc.c` 和 `kalloc.h`，没有使用其他系统的运行态 RAM。

实验假设：`kalloc_type_view_copy(KTV_FIXED)` 在 zone assignment 之前生产
`KT_PROCESSED` 与 `kt_size` 上 8 位；从目标配置表执行 DLUT 生产后，四个已知
声明应由同一套机器码产生不同 size-class index。缺声明或缺实际索引字节时应
停在真实 LDR，而 zone/stats 字段仍没有有效值。

## 已实现并执行

1. `K+872f090..872f0e0`：`kalloc_type_view_init_fixed` 的 `early_random` 返回 ABI
   后继。seed 是明确有限输入 `0x12345678`，目标实际 STR 写 seed，然后生产全部
   2048 个 DLUT 字节。此处配置表是 `K+7014838` 的 **29 项**，不是普通 kalloc
   heap 的 22 项；表最后一项 32768。
2. `K+872ee28..872f05c`：完整绑定 `kalloc_type_view_copy`；可读 C 支持实际执行的
   fixed、`slide=false` 非 data/非 VM 分支，并在其他 C 分支明确返回 unsupported。
   四个单 view 调用使用同一个新 Bus、同一个目标实际生产的 DLUT 和累计 scratch
   count。`872ef04/08` OR/store `KT_PROCESSED=0x8000`，`872ef14..28` 从 DLUT
   读取并写 `kt_size | index<<24`，`872ef38/44` 生产 scratch 指针与 count。

| view (K+) | 名称 | 声明 flags/size | 目标生产 flags | 目标生产 size/index |
|---|---|---|---|---|
| 7ae47a0 | OSMetaClass::ExpansionData | 64 / 18 | 8064 | 01000018 |
| 7ae6120 | IOEventSource::ExpansionData | e4 / 08 | 80e4 | 00000008 |
| 7d00758 | SEP endpoint nub | 61 / 98 | 8061 | 07000098 |
| 7b1bc68 | ASCWrapV6SEP instance | 61 / 1a8 | 8061 | 0e0001a8 |

表中数值均十六进制。flags 的声明低位由目标二进制与 `kalloc.h:267..282` 对应，
只作为**新建 pre-ingestion 组件 ABI**的编译期声明输入；zone/stats/processed
运行态没有从冷镜像填入，也没有补到现存 SEP/ANE allocator 的暂停现场。

新增 root panic-buffer 关联：`K+7d013d8` 的目标声明字段原始字节为
`61000000 28000000`，即 flags=61、size=28。该 view 对应真实
`AppleSEPPanicBuffer::create` 的 0x28-byte（40 字节）分配；相同规则会选择 DLUT[3]→index2。
这里只完成静态关联，没有把第五个 view 计入已执行的四个调用。

## 已定位并绑定的 zone/stats 后继

完整函数 `K+80269cc..8026bf4` 对应公开
`kalloc_type_assign_zone_fixed` (`kalloc.c:545..615`)：

- `8026a78`：`view->kt_zv.zv_zone = z`。
- `8026ae4` 调永久 percpu stats 分配器，`8026ae8` 写私有 `zv_stats`。
- `8026b08/0c`：读 zone+8，写共享 `zv_stats`。
- `8026b28`：写 `kt_zshared`、`kt_zsig`。
- `8026a58..64`：链接 view 与 zone 的 view list。

该函数的参数 z/sig_zone/shared_zone 由 parse→sort→iterator→zone creation
生产。当前只绑定目标字，没有执行它或提供人工 zone 参数；zone-security 表、
kt_options、percpu 统计库存与 permanent allocator 仍是后继的真实依赖。

## 结果与恢复

`Q/sep-typed-views/checks.json`：8 个新路径 PASS，337789 条新增原指令（绝大部分
是 DLUT 循环），逐路径完整 GPR/SIMD/SP/PC/NZCV、RAM、含栈的顺序字节访问与
Unicorn 对照，并与独立可读 C 的 persistent RAM/访问序列相同。

- 缺声明 flags：`872eef8` 的真实 4-byte LDR 停止。
- 缺 DLUT[2]：`872ef20` 的真实 byte LDR 停止，保留之前已写的 processed flag。
- 历史名 `missing-produced-dlut` 实际移除了无关的 DLUT[1]，因此正确完成；已在
  结果中注释，不当作缺有效输入的案例。

各新路径的 `.json.gz` 同时保留完整 Frame/RAM/顺序访问与 PASS；后续运行直接
恢复已通过阶段，不重新执行旧输入。通用 runner 本地软件指令预算由 100k 增至
1M，足够覆盖 337334 条的 DLUT 循环；目标字没有更改。

运行：

```sh
python -B research/typed_heap/sep_views_check.py --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
```

完整 startup、scratch 的真实分配、section 全遍历/排序与 zone 创建仍待接入。
现有四个 view 的 zone/stats 都保持缺失，旧 SEP/ANE 原暂停 Frame 保留。
