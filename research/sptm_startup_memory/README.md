# SPTM 启动页分配与实际调用者

`87334` 的完整目标函数现在可在现有 Frame、CompletionMemory、串行 domain 和
fetch token 上执行。`89ed8` 的真实前序循环执行21次分配，生产10个 `592d8`
指针，然后到达 `72440` 的设备树查询入口。

目标为21G101的 `firmware/sptm.t8132.release.im4p.payload`，短地址基址为
`fffffff027000000`。`words.py` 固定473个新增目标字；`unmap_words.py`
固定另外179个目标字，既有页表遍历和权限维护实现直接复用。

## 数据结构和算法

每页大小为 `0x4000`。三个pool各用两个u32记录起始页索引和已用页数：

| pool | 起始索引 | 已用页数 | 额外界限 |
|---|---|---|---|
| 0 | `59208` | `5920c` | 最后一页VA必须小于 `58000` |
| 1 | `59210` | `59214` | 最后一页VA必须小于 `*59218` |
| 2 | `59200` | `59204` | 该分支没有两个低pool的VA界限检查 |

目标先检查 `a53f8.bit11`，然后以u32加法更新游标。返回值是
`*5bb40 + first_page_index * 0x4000`，是物理地址。
循环将每个16B metadata条目的 `+2` 写为kind，再通过真实 `6dcbc→6b9e0`
清零整页。bit8未置位时使用 `59220` 的线性VA别名；置位后查 `a5a60`
的24B区域行（PA、VA、u32页数），未命中进入真实 `8d558` 边界。

MMU启用后，kind1/25/51/54调用 `8789c` 撤销映射，其余kind按真实类型表
`5bb50 + kind*38 + 7` 调用既有 `877a8` 修改PTE权限。
`allocator.c` 是独立可读的数据语义：地址均为guest地址，fallback翻译、
权限维护和unmap通过带目标入口的service接口调用；PAC和寄存器现场由执行器承担。
`allocator.h` 定义8B pool、24B地区行和16B metadata布局，以静态断言绑定已知字段偏移，
其余字段保留匿名字节。
pool0/1及非法输入分支已有代码，本轮数据对照覆盖pool2。

`8789c` 与 `87a74` 的完整词和命中地区表路径也已接入：

- 实际三层页表遍历定位leaf，写零撤销映射。
- `87a74` 将PTE所在VA转换回PA，`8c08c` 查该页metadata。
- `87918 LDADDH` 对metadata引用数作16位回绕减一，返回旧值；同domain锁保护RMW，
  部分写失败保留CompletionMemory的unresolved状态。
- 实际DSB、`86ee0 VAALE1IS`、DSB、ISB完成维护。VAALE1IS忽略ASID，
  保留VA、stage1 leaf、VMID、security和共享域筛选，等待两类XS旧访问。
  新unmap窗口清除旧DSB凭据，完成后发布fetch epoch。

VAALE1IS的编码名称对应固定
[QEMU v9.2.0注册表](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/helper.c#L5714-L5718)。
该QEMU通用flush实现有额外失效范围，本项目有限provider沿用已有TLBI上下文和显式清单。
原文件缓存在 `runs/sptm-startup-memory/sources/`。

## 同状态实际运行

正式MMU主例提供bit8/9均置位的 `300` 阶段输入、pool2空游标、PA起点 `200000`、
VA别名 `fffffff027100000`、完整三层页表及有限TLB/旧访问清单。
这些是实验初态；它们的上游boot生产者尚待连接。bit11和分配结果均由消费者链保留或生产。

真实 `89ed8` 每轮先分配kind1，再分配kind35；重复10轮后再分配一个kind1页：

- `59204` 从0变21，21个页由目标逐页清零并标记metadata。
- 11个kind1页的PTE被清零，L3表页引用数21→10。
- 10个kind35页由 `877a8` 修改权限。
- `89f54` 的10次实际STR发布 `592d8[i] = VA_arena + (2*i+1)*4000`。
- 21次TLBI/DSB/ISB完成，栈和callee寄存器由实际函数恢复。
- 最终PC=`72440`，LR=`8a020`；bit11保持未发布。

新增MMU例通过：
`runs/sptm-startup-memory/20261210T072910.583966Z/checks.json`。
与原字Unicorn执行比较全部GPR、512B SIMD、SP/PC/NZCV、完整RAM和按字节归一的
完整访存序列；独立可读C比较游标、全部metadata、已分配页和三个页表页。
PAC复用已采信的软件实验key上下文；Unicorn中的PAC通过同一已验证primitive提供。

```sh
/home/researcher/apple-research/.venv/bin/python -B research/sptm_startup_memory/check.py \
  --artifact-root "$APPLE_RESEARCH_ROOT" --case mmu-startup-allocation-loop
```

`actual-startup`之后的原始RAM和Frame保存在该目录的
`mmu-startup-allocation-loop.{json,ram.bin}`。`runtime.resume()`从调用者当前PC继续，
不设置参数、表项、分配结果或返回现场。

## 实际 j717ap DT 与范围表后继

`acquire_dt.py` 从已保存的21G101 ZIP目录定位
`Firmware/all_flash/DeviceTree.j717ap.im4p`，只读取该成员的30B local header及
56,146B压缩内容，并按原ZIP CRC检查、提取IM4P和LZFSE正文。
原始模板为299,284B、371个节点；`/defaults/pmap-io-ranges`含88条24B记录。
原始输入保存在 `runs/sptm-startup-dt/source/`，来源为既有清单中的
[Apple 21G101归档](https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-69581/A7B9190D-37BE-4446-AF79-0C5C576CFADD/iPad_Pro_M4_17.6.1_21G101_Restore.ipsw)。

模板有86个property length的bit31标记，目标runtime reader直接使用完整length。
`device_tree.project_template`明确将这86个位清除作为loader输入投影，保留其余全部字节和
数字属性；真实iBoot/mBoot转换仍待还原。`dt_check.py`不补CL4等动态属性。

同一RAM上的显式producer片段 `73684..73698` 从完整BootArgs输入实际执行memmove、
`72924`，发布DT wrapper和memory-map节点，flags由300变302；随后恢复原72440请求Frame。
目标查找`/defaults`并消费原88条范围，逐条校验16KiB对齐、加法溢出和与DRAM的边界，
调用87334实际再分配kind2页，pool2游标21→22，发布59130/59138并拷贝2112B记录。
完整`6d01c` qsort及两个辅助排序函数、`86660`比较器随后运行；真实PACIA签名比较器，
527次BLRAA认证后得到内部有序表。原外层函数的完整返回仍待连接。

新DT连贯例保存于 `runs/sptm-startup-dt/20261210T075516.435460Z/`：两个阶段分别执行
11,925和208,865条原指令，完整GPR/SIMD/SP/PC/NZCV、RAM、按字节有序访存对上Unicorn；
独立可读C的范围校验/复制/插入排序输出逐字节一致。
终点8a264需要早期594d0 record-table生产者，bit11仍未发布。
独立完整排序例见 `runs/sptm-startup-sort/20261210T075103.380085Z/checks.json`。

该continuation额外声明完整BootArgs、辅助栈、模板投影、供新页使用的初始leaf PTE和TLB清单。
旧21页dump未保存架构清单，因此新实验明确给出已完成旧维护和新有限leaf清单，
没有将它们称为设备恢复的TLB状态。`continued.json`已保存后续所需清单及当前RAM/Frame。

```sh
/home/researcher/apple-research/.venv/bin/python -B research/sptm_startup_memory/dt_check.py \
  --artifact-root "$APPLE_RESEARCH_ROOT" \
  --device-tree runs/sptm-startup-dt/source/DeviceTree.j717ap.template.dtb
```

早期record-table的实际发布片段 `88d10..88d94` 已由 `RecordTableMixin` 接入：
它调用 `87334(2,1,0)`，即pool0，目标转换PA→VA后写594d0、release发布bit6。
`record_check.py`直接载入上述DT现场，声明一个独立pool0保留页：PA280000、
VA=`B+50000`，该页在原固件和当前RAM中均全零；其region、初始映射/TLB和物理上限284000
是明确新增boot输入，真实pool0布局生产者仍缺。
目标分配清零此页、写metadata、生产594d0并使flags302→342；然后恢复原consumer，
重放当前range无写计算，实际写入首条记录字段，停在8a27c的BL8829c之前；record count尚为0。
这是晚补早期生产片段的stage，完整88770启动顺序尚待连接。
新增一例原字全状态/访存及可读C对照通过，证据为
`runs/sptm-record-table/20261210T075926.213445Z/checks.json`，后续现场为同目录continued.json。

`io_map.py`进一步接入完整8829c、87de4、8810c和8d558。
从保存的8a27c现场不加新输入，实际调用
`8829c→87de4(0,2,0,9,3,1)→87334(9,1,0)`；映射cursor仍为0、root slot为空，
目标请求下一页表页PA284000，但地区表没有覆盖，遂沿8d558/94a84到947d4诊断。
原字183条指令的全Frame/RAM/访问顺序及C持久状态对照通过，见
`runs/sptm-io-map/20261210T080623.984691Z/checks.json`。
record count仍0、pool0 used仍1、flags仍342；实际I/O映射尚未完成。

后续仍需完整88770生产的VA cursor、pool0页库存与bit11发布者。
成功映射支路的88208 DMB尚未触达，保留架构边界。
`87a74`地区表fallback、unmap下溢诊断、真实M4 boot/EL/key和完整页表初态继续保持边界。

## 88770 早期布局生产者

`boot_layout.py` 从源固件镜像运行实际73638链重定位、BootArgs/DT发布、
883d4描述符发布、738b8..738d8 BootKC workspace，再进入完整88770布局链。
pool start、a5408游标、region库存、元数据与根页表均由目标代码产生。

本例显式ABI：X0=B、X1=0x800000000、X2=0x800180000、X3=0x400000，
BootKC reservation为physBase+100000..140000；DT复用299284B模板及既有86处length投影。
这些值是实验入口参数，真实设备的RAM/firstAvail和loader装载布局仍待恢复。

目标88a68生产pool0起始页8和B+58000界限，最终使用4页；pool1起始页65，
pool2起始页96/使用13页。88a08生产a5408=B+3000000，
88d84生产594d0=B+20000；root PA为0x800024000，region库存2行，flags17b。
后续890b0实际调用72858，因模板缺SPTM-ro进入947d4；BootKC-ro/TXM-ro亦待loader生产。
TTBR切换保留架构边界。此前21页/88范围的晚期实验继续单列保存，尚未与本早期实验接成一次完整启动。

`runs/sptm-boot-layout/20261210T084833.120457Z/checks.json`：新增1例、376152条原字，
全部Frame/RAM/顺序访存字节对齐；独立C重建88770..890a4，栈写区之外全部持久RAM一致。
原始写者保存在同目录producer-writes.json。新增cinc/csinv/pacia1716/STLURB/DMB路径随本例对照。

可读C的所有读写回调现统一遇错退出，保留已完成写入且停止后续发布。
`runs/sptm-boot-layout-fault/20261210T085757.884156Z/checks.json`：新增1例含读、写、清零、排序批量读4个失败注入通过；原376152条正例未重跑。

## 上游BootArgs与loader-region消费

`boot_caller.py` 接实际73698和74efc两个入口。74f04..74f0c直接把BootArgs+20
(topOfKernelData)复制到a51a8，不做对齐或地址调整；并由真实883d4发布AVAILABLE描述符。
BootKC workspace来自两次BootKC-rs查询：span=第二次base−第一次base+length，
VA=第一次base−physBase+virtBase，59250=VA+4000、59218=VA+span，再检查对齐并清零。

`runs/sptm-boot-caller/20261210T090714.971846Z/checks.json`：2个新入口共27880条原字，
全Frame/RAM/顺序访存及C持久状态一致；73698自然查询random-seed/cl4-entropy后，
73888因缺BootKC-rs诊断；74efc生产a51a8=800180000/160页AVAILABLE后，74f48缺TXM-ro诊断。
BootArgs+20仍是loader ABI；本例没有增加数值loader属性，尚未执行到BL88770。

`loader_regions.c` 独立实现890a8..89384的数据消费：三个必需16B属性SPTM-ro、BootKC-ro、
TXM-ro及可选SPTMDebug，物理到虚拟转换、65010/18/20/28发布和版本字段；barrier/TTBR继续由架构接口处理。
`runs/sptm-loader-regions/20261210T090253.450896Z/checks.json` 新C案例直接重建已有原字写记录，
缺SPTM-ro时W0=ffffffff、728ec→94a44→947d4及全部持久RAM一致；376152条前缀未重跑。
成功消费分支需要运行时loader属性，当前模板缺这些值。

共享元数据的实际构造器导出与XNU消费ABI见[shared_export.md](shared_export.md)：
Args+110指向88770实际生产的同一张dense16B页表；[constructor_tail.md](constructor_tail.md)
实现显式计数器样本写Args+180和真实栈恢复/RETAB，完整constructor仍需CPU/loader前缀。

[cpu_constructor_input.md](cpu_constructor_input.md)已接实际arena分配结果→89e18写CPU+e38→
75e3c/75e50读入Args+0；同域值为B+144000。CPU initializer下一MPIDR_EL1，
构造器消费者下一运行时TXM-ro属性；完整函数返回与启动交接继续接入。
