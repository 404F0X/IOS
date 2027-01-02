# CPU pointer startup callback

`872ce18..872ce38`的8条目标指令按真实ABI读取X0指向的u64，
再读取TPIDR_EL1、thread+0x1a0的CpuDatap及CPU对象首部的有符号16位CPU号，
写回`old_pointer - (cpu_number << 14)`，通过实际LR返回。
adapter复用同一Frame/Bus/Arch；CPU和thread来自已有目标发布片段。

在仓库根目录、已有前置map输出可用时，最小复现为：

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
"$PY" -B research/xnu_percpu/build.py --artifact-root "$P" --run-root runs/xnu-percpu
timeout 90s "$PY" -B research/xnu_percpu/check.py --artifact-root "$P" --run-root runs/xnu-percpu
```

运行环境为WSL `Codex-AppleResearch`普通用户`researcher`。
前置输出默认取`runs/xnu-qsort`、`xnu-trace`、`xnu-initializer`、
`xnu-bootargs`、`xnu-dt-tunable`、`xnu-startup-next`，可用对应的
`--qsort-root`等参数指定；这些已有输出直接复用。
资源上限为CPU不超过60秒、2GiB内存、单文件64MiB；编译限时45秒。

该模块已有单例自然完成13次回调，累计174项initializer，停在
`8052c14`，X0=0、LR=`8730cf4`、cursor=`ac702a8`。
实际线程为`ac15d88`、CPU对象为`ab4c630`、CPU号0，13次写回均真实执行。
输入继续采用明确的空命令行、无DT、软件PAC和显式时钟fixture。
证据为`runs/xnu-percpu/checks.json`中的逐次读/MRS/读/读/写事务、
`source-receipt.json`的8个原始字及`next-boundary.asm`。
后续stack_init与panic_init由各自模块继续接线，此模块旧case结果保留。
