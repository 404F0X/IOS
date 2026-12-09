# Early trace to the first startup initializer

完整实现目标 `fffffe000841b92c..841b9e8` 的47条指令。
新增检查从 `8730bb0` 出发，完成真实表排序和早期trace记录后，
执行真实 `BLRAA` 抵达首个initializer **`fffffe0008730e98`**。
其X0=`fffffe000ab24e30`、LR=`fffffe0008730cf4`，
SP=`37fc0`，subsystem/rank=`1/0`。目标函数尚未实现，在入口停止。

## 实际控制条件和输入

公开概念对照是 XNU 10063.141.1
[bsd/kern/kdebug.c 的 kernel_debug_early](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/kdebug.c#L856)。
目标行为依据10063.142.1原始指令：

| 地址 | 数据或条件 |
| --- | --- |
| `7a78dac` u8 | early_done；等于1时进入正常trace开关判断 |
| `aba4430` u32 | 正常trace开关，`value & fffffff7` 非零则尾调用`84197d8` |
| `7a78db0` u32 | early_index；大于255直接返回 |
| `7a78db4` u8 | 按index是否溢出写入标志 |
| `TPIDR_EL1` | 当前thread；读取thread+1a0得到CPU对象 |
| `CPU+0` s16 / `7a78db8` u32 | 当前CPU号与master_cpu，比较不同则返回 |
| `CPU+50` u64 | 时间基值；围绕CNTVCTSS_EL0读取两次，变化则重读 |
| `CNTVCTSS_EL0` | 必须由架构接口提供的计数器输入 |
| `ac10000 + index*40` | 64字节早期记录：timestamp、arg1..5、debugid |

本次按原始镜像的done=0、index=0走早期记录路径；代码写入debugid、
读取实际thread/CPU和显式计数器、写入参数、递增index并真实返回。
正常trace尾调用`84197d8`保留为未实现边界，ABI为X0 debugid、
X1..X4原始参数，使用调用者原LR。所有返回、分支和副作用均保留。

## 新检查的状态来源

检查先用既有R182指令执行两个明确的生产片段，再从`8730bb0`运行：

1. `814f998..814f9a4`生成静态CPU地址并写CPU号。
   X8由初始镜像`master_cpu`的u32=0显式提供；拓扑生产者尚未执行，
   这个CPU号是逐字段标明的fixture。
2. `814f9fc..814fa50`生成模板/thread地址、执行实际memcpy、ctid发布、
   thread.CpuDatap赋值、TPIDR MSR和preemption清零。
   产生thread=`ac15d88`和CPU=`ab4c630`，地址由目标代码生成。

其余显式测试输入为合成栈`30000..38000`、软件PAC密钥、
CNTVCTSS_EL0初值`100000`（每次读取增加24），以及CPU+50的初始镜像
零填充。选取的生产片段不读取BootArgs。该前态是可重复的局部实验，
拓扑、完整CPU初始化和真实时钟仍由生产调用者提供。

实际推进顺序：

```text
8730bb0 -> qsort -> 8730c20 -> dispatcher -> logger
  -> 841b92c -> 8053484 -> 8730ce8
  -> BLRAA(IA, modifier=2abe) -> 8730e98 [停止]
```

早期buffer得到timestamp=`100000`、debugid=`07020010`、arg1包含
`tunables`；index变为1。startup_phase=0，cursor仍为`ac6f258`，
因为首个initializer还没有返回。

## 使用及证据

```python
from adapter import run
result = run(bus, arch, frame, return_pc,
             artifact_root="/path/to/artifacts",
             qsort_root="/path/to/IOS/runs/xnu-qsort",
             run_root="/path/to/IOS/runs/xnu-trace")
```

```sh
python -B research/xnu_trace/discover.py --artifact-root "$P" --run-root runs/xnu-trace
python -B research/xnu_trace/build.py --artifact-root "$P" --run-root runs/xnu-trace
timeout 90s python -B research/xnu_trace/check.py --artifact-root "$P" --run-root runs/xnu-trace --qsort-root runs/xnu-qsort
```

复用既有Frame/Bus/Arch及翻译器。新检查用独立StrictImage原始字节读取，
逐字对齐47条receipt指令；编译47条、unsupported=0。
CPU60秒、地址空间2GiB、单文件64MiB；编译子进程45秒。
既有排序功能检查和bootstrap四项检查直接复用。

结果均在`runs/xnu-trace/`：`checks.json`包含输入来源、原始配置、
源发布片段、架构事件和完整handoff；`discovery.asm`、
`source-receipt.json`、`build-result.json`保存新代码及构建证据。

下一边界是首个initializer `8730e98(X0=ab24e30)`。本轮到此结束。
