# T8132 原生 NID/TQ 状态与 DMA 续接

`Q/ane-target-task/checks.json`：**PASS**。本轮推进原DMA Frame，并实现H16原生
事件头→事件分派→NID查找→TQ槽状态写入。累计246条新增执行路径与Unicorn原字比较
全部GPR/SIMD/SP/PC/NZCV、完整自身RAM及顺序写字节；社区原函数及旧formatter案例均未重跑。

## 原DMA Frame的实际下一处读取

`target_task.py:continue_dma` 复用 `program_variant.prepare/original_check`、
既有Frame/Bus引擎和core-only builder，载入：

- `Q/ane-program-load/checkpoint.json` 的原PC `fffffe0008ea7b98`；
- 来源明确指向同一checkpoint的 `ane-program-variant/continued/checkpoint.json` overlay；
- 其中目标原指令已经写出的 `driver+e118=c0`，保留其配置分配Frame和未完成状态。

这是使用实际已生产字段的分阶段DMA消费调用；配置initializer尚未返回。
原Frame执行3条指令：读variant、比较c0、执行未跳转的BLT；随后实际执行LDR并停止在：

```text
fffffe0008ea7ba4  LDR X8,[X19,#0x360]
缺失地址 0x290360，宽度8
```

该字段用于和原X22（mapper参数）比较，再选择driver+368或+370 command pool。
此处没有提供mapper对象、pool、prepared DMA状态或IOVA。
`dma-checkpoint.json`以相对引用保存原source/config及新Frame，`dma-trace.json`保存本段访问。

## 社区qid/NID与目标字段的具体关系

| 社区原实现 | H16目标原生路径 |
|---|---|
| `ane_submit`固定 `qid=4` | `7183c..71ab0`遍历8个队列，每队列2个活态槽；匹配NID后返回实际qid/slot |
| 固定 `NID=40` | 原生事件字的NID在bits23:16，`71558`提取；数字40并不固定绑定原生qid4 |
| 32项u32 BAR及BTSP字段 | 现已恢复AP205字段为mode、程序IOVA/长度；BAR到ANEH内部字段的关系尚缺实际程序元数据 |

原生槽表的准确布局由上述完整函数原字恢复：

```text
active = uint8[object + 0x2014 + qid*4]，bits0/1各代表一个slot
NID    = uint32[object + 0x2458 + qid*0x910 + slot*0x488]
```

查找按qid0..7、slot0..1顺序匹配，返回8/slot2表示未匹配。
AP205转内部dispatch4的已有实现见[AFPP.md](../ane_sender/AFPP.md)；
社区queue4、内部dispatch4和本轮原生TQ编号属于各自字段。

## 新增原生执行路径

没有编写新的指令转换器。`build_task_map`用现成 `program_variant_build.build`
提升232条原字；来源是既有UUID绑定的H16固件，相关目标源文件字符串为
`./sne/aneEngine/exeLoop/CAneEngineExeLoopH16.cpp`（目标VA `c770d`）。

三个案例均使用独立、明确的有限方法ABI，与保留的AP/固件Bus分开：

1. 原 `787f4/787f8` 用显式NID40生成事件字 `1a400000`；原 `71540` 方法提取NID，
   经完整 `7183c` 得到qid3/slot1。随后在 `715c4` 实际读取该槽+2278时停止，
   缺 `74004230` 八字节。输入只含qid0..3的active字节、qid3/slot1的NID及独立栈。
   共70条原指令。
2. 独立有限ABI明确提供该槽observer=0、follow-on token=0及可写状态storage。
   原方法在 `715f4` 将第三参数写入slot+2290，即 `74004248`，随后原函数返回。
   写出 `123456789abcdef`。共82条原指令。
3. 从第2例保存的有限Bus恢复，复用第2例原指令产出的事件字，提供新的有限事件寄存器
   record：+4为事件字，+c/+10为64位参数的两半。原 `71c78..71cbc` 读取record、
   检查TYPE=1a并实际BL `71540`；再次经原槽表解析和 `715f4`，写出新的
   `23456789abcdef01`，停在分派器 `71cc0` 的下一次读取前。共91条原指令。

第3例复用前3项已通过结果，以 `--resume` 跳过它们；没有重跑旧输入。
各 `*-checkpoint.json` 保存自身Frame和RAM/差量，`*-trace.json` 保存完整新访问和原字对照。
有限寄存器record是软件方法输入；本轮硬件/MMIO操作为0。

## 下一依赖

AP真实路径首先需要生产driver+360的mapper关联，随后才到command pool、
IODMACommand及程序IOVM segment生产。原生任务路径还需要实际ANEH backing/task元数据
及运行期TQ槽发布者，才能把这些有限原生方法接到完整请求生命周期。
Linux BAR包没有作为M4包送入；本轮没有生成真实program IOVA。

## 执行命令

在已有WSL环境、仓库根目录：

```sh
Q=/mnt/c/Users/Color_Fox/apple-research-generated/20261210
P="$Q/source-recovery/recovered-artifacts"
/home/researcher/apple-research/.venv/bin/python -B \
  research/ane_ap_notify/target_task_check.py \
  --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" \
  --payload "$P/runs/2026-12-09-ane/payload.bin" \
  --artifact-root "$P" \
  --source-checkpoint "$Q/ane-program-load/checkpoint.json" \
  --config-checkpoint "$Q/ane-program-variant/continued/checkpoint.json" \
  --program-map "$Q/ane-program-load/map" \
  --output "$Q/ane-target-task"
```

本轮先执行新DMA/方法案例，追加原生分派器时对上述命令增加 `--resume`。
已有结果直接读取；仅输入或实现变化后重建。
