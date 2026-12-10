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

下一步接 `72440` 的DT服务、后续映射及bit11实际发布者。
`87a74`未命中地区表后的 `86694`、unmap计数下溢诊断中的 `879e8 LDARH`
仍在实际PC停止；真实M4 boot/EL/key和完整页表初态尚待绑定。
