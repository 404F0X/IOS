# Target qsort and bootstrap continuation

完整实现目标 `fffffe00084e57b0..84e6e7c` 的 **1459 条指令**，
以及实际 startup 比较器 `8730f10..8730f4c` 的 **15 条指令**。
本地函数共1474条，unsupported=0，无外部直接调用目标。
复用既有翻译器、Frame、Bus、Arch；比较器经目标 `BLRAA` 调用，
其 IA modifier 为 `e4fe`，参数仍在 X0/X1。

公开对照为 Apple XNU 10063.141.1 的
[bsd/kern/qsort.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/qsort.c)：
小数组 insertion sort、median-of-three/ninther pivot、相等键分区、
区段交换、递归与尾部循环。目标10063.142.1把 swap/median helper
内联到主函数，字节、整字和 SIMD 搬运分支均已提升。
控制流、访存、递归、比较器顺序全部来自目标指令。

## 接线

```python
from adapter import run
result = run(bus, arch, frame, return_pc,
             artifact_root="/path/to/apple-m4-ipados-17.6.1-20261202",
             run_root="/path/to/IOS/runs/xnu-qsort")
```

`run` 沿用 frame.pc；`entry=` 可显式指定入口。
`xnu_bootstrap/adapter.py` 增加可选 `extra_maps`，本目录的 adapter
将生成的 qsort map 接入已有 bootstrap。调用者继续提供内存和架构接口。
qsort与比较器共用一个map，保留真实 callback ABI 和 PAC 操作。

## 生成与两项检查

```sh
python -B research/xnu_qsort/discover.py --artifact-root "$P" --run-root runs/xnu-qsort
python -B research/xnu_qsort/build.py --artifact-root "$P" --run-root runs/xnu-qsort
timeout 90s python -B research/xnu_qsort/check.py --artifact-root "$P" --run-root runs/xnu-qsort
```

本次使用 WSL Codex-AppleResearch/researcher、既有 venv Python 与 cc。
CPU上限60秒、地址空间2GiB、单文件64MiB，编译子进程45秒。
新增map单次执行上限500万指令，其他运行时规则复用R77。
所有生成文件和结果写入 `runs/xnu-qsort/`，旧四项检查直接复用。

- **含同key排序**：18个24字节记录，61次真实比较器调用，正常返回
  `60000`，SP恢复`38000`；键顺序正确，完整记录多重集保留。
- **真实startup入口**：从`8730bb0`执行，原始2782项表未经预排序。
  7039次比较器调用后，全部记录按subsystem/rank排列，完整记录
  多重集保留；qsort经真实RETAB回到`8730c20`，随后进入阶段3
  dispatcher、logger及既有字符串复制。

两项动态检查使用24字节记录；其他记录宽度分支尚未动态验证。

实际顺序为：

```text
8730bb0 -> 84e57b0 <-> 8730f10
         -> 8730c20 -> 8730c94 -> 805340c
         -> 8126370 -> 8053470 -> 841b92c [停止]
```

最终PC=`fffffe000841b92c`，SP=`37f70`，LR=`fffffe0008053484`，
startup_phase=0，cursor仍为`ac6f258`。第一项subsystem现在是1；
此前使用未排序表的实验第一项是3。

证据文件：`runs/xnu-qsort/checks.json`、`build-result.json`、
`source-receipt.json`、`discovery.asm`；两个 `*-callbacks.jsonl`
记录实际比较器输入读取顺序。Bus诊断使用有界队列，原读写事务行为
保持不变；检查结果另保存有序访存摘要。

## 停止点

下一处未实现服务是实际追踪调用`841b92c`，保留现有Frame和已排序内存。
阶段1的首个initializer尚未调用，阶段7 allocator尚未抵达。
合成测试只提供栈、返回点与明确的软件PAC密钥；生产入口的真实架构
和先前启动状态仍由调用者提供。
