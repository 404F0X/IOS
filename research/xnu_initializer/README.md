# First startup tunable initializer

完整提升 `fffffe0008730e98..8730f10` 的30条指令，以及唯一直接
callee `870136c..8701790` 的265条指令，共295条，unsupported=0。
真实startup链现已进入首个initializer及其解析器，下一边界是
**`87013a4: LDRB W21,[X0]` 读取未提供的启动命令行地址`6c`**。

## 公开结构和目标行为

概念依据公开10063.141.1：

- [startup.c:287](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/startup.c#L287)：`kernel_startup_tunable_init`。
- [startup.h:773](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/startup.h#L773)：`startup_tunable_spec`。
- [bootargs.c:60](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/pexpert/gen/bootargs.c#L60)：`PE_parse_boot_argn_internal`。

目标10063.142.1按以下实际字段解释X0指向的spec：

| 偏移 | 字段 | 本次实际值 |
| --- | --- | --- |
| `+0` pointer | name | `ab24e18` → `smr_call_size_cap` |
| `+8` pointer | var_addr | `79d2f68` |
| `+10` i32 | var_len | 8 |
| `+14` u8 | var_is_bool | 0 |
| `+15` u8 | var_is_str | 0 |

initializer从`7ad5568`加载启动状态指针，加`6c`作为命令行地址；
X1=name、X2=var_addr、W3=var_len、W4=force_string。
字符串分支先恢复栈和LR，再尾调用parser；普通分支实际BL调用parser。
普通分支返回非零且var_is_bool非零时，按原始目标指令把输出首字节
归一化为0/1，然后RETAB。所有分支和错误返回路径均已提升。

直接parser完整保留空串、分隔符、匹配、字符串/数字/布尔开关、
输出长度及返回值控制。它调用的`7fc68c0/7fc6950`由既有map提供；
`87017b0/8701858`保留为其他解析分支的未实现目标，本轮没有继续追踪。

## 新增真实startup接入实验

单项检查复用已建立的R182 thread发布fixture，再从`8730bb0`执行。
排序、trace和旧功能检查的既有结果直接复用。
目标代码执行到：

```text
8730bb0 -> qsort -> trace -> dispatcher
 -> 8730e98(X0=ab24e30) -> 870136c -> 87013a4 [缺少命令行]
```

原始镜像`[7ad5568]=0`，因此parser的实际ABI为：

```text
X0=6c, X1=fffffe000ab24e18, X2=fffffe00079d2f68,
W3=8, W4=0; 正常返回地址应为8730ee4。
```

在第一次命令行字节读取处按Bus缺页停止，PC=`87013a4`、
SP=`37f20`。输出变量保持原值65536，startup_phase=0，
cursor=`ac6f258`，trace_index=1。initializer尚未返回。
输入仍为明确的软件PAC、合成栈、显式时钟和CPU号0的局部fixture；
thread/CPU地址及TPIDR来自现有目标发布指令。BootArgs关联指针和
命令行没有额外提供，缺口保留在实际读指令。

295条新指令均由独立StrictImage原始字节读取逐字对齐。
完整指令覆盖已编译；本次动态覆盖普通类型、长度8的缺失BootArgs路径。

## 使用和证据

```python
from adapter import run
result = run(bus, arch, frame, return_pc,
             artifact_root="/path/to/artifacts",
             qsort_root="/path/to/IOS/runs/xnu-qsort",
             trace_root="/path/to/IOS/runs/xnu-trace",
             run_root="/path/to/IOS/runs/xnu-initializer")
```

```sh
python -B research/xnu_initializer/discover.py --artifact-root "$P" --run-root runs/xnu-initializer
python -B research/xnu_initializer/build.py --artifact-root "$P" --run-root runs/xnu-initializer
timeout 90s python -B research/xnu_initializer/check.py --artifact-root "$P" --run-root runs/xnu-initializer
```

沿用WSL researcher及`/home/researcher/apple-research/.venv/bin/python`。
CPU60秒、内存2GiB、单文件64MiB、编译45秒。
生成结果位于`runs/xnu-initializer/`：`checks.json`含实际ABI、
字段、所有新增数据读取和完整handoff；`source-receipt.json`、
`discovery.asm`、`build-result.json`给出目标指令和编译结果。

下一项输入是`7ad5568`的实际生产状态及其命令行字节；本轮到此结束。
