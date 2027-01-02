# 首个真实启动日志与 early trace

从 `typed-startup-cursor/checkpoint.json.gz` 的真实首记录继续：完整2782条表已经排序，`kernel_startup_log(TUNABLES)` 在 `8053434` 首次读取 `logged`。该祖先明确声明 `COLD_STARTUP_BEFORE_FIRST_KERNEL_STARTUP_LOG`；这里使用目标镜像与公开C一致的 `logged=0`、`kd_early_done=0`、`kd_early_index=0` 静态声明，不替换已有运行态字段。旧ZALLOC诊断分支没有接入这些初值。

目标为T8132，输入采用已绑定的21G93 kernelcache，相关可执行字节与21G101相同。以下PC省略 `fffffe0000000000`。

## 实现与执行结果

`startup_log_runtime.py` 绑定8个目标函数：启动日志、checked strncpy、strnlen、strlcpy、strlen、memcpy、memset和kernel_debug_early。checked strncpy真实调用 `7fc6820` 的strnlen，先复制有效字符，再由memset补齐缓冲区；不能按strlcpy的返回值或终止规则实现。memset的LC_FUNCTION_STARTS后界包含对齐UDF，receipt保留该后界，执行映射止于实际函数体。

`startup_log_runtime.c` 给出独立可读的名称打包、early trace记录及counter后日志返回逻辑。`startup_log_runtime_check.py` 对完整Frame（含SIMD）、RAM及顺序访问逐字节对照Unicorn，再核对可读C的名称参数与持久状态。

`Q/typed-startup-log-runtime/checks.json`：PASS，续跑合计180条原指令。

| 阶段 | 原指令数 | 实际结果 |
|---|---:|---|
| 已保存名称前缀 | 29 | 旧映射停在strnlen入口7fc6820；原现场保留，仅补其独立对照 |
| checked名称处理 | 98 | 真实strnlen/memcpy/memset完成，进入841b92c |
| early trace前缀 | 28 | 写debugid `07020010`，停841b9ac的 `MRS X12,CNTVCTSS_EL0` |
| 明确软件计时续跑 | 25 | 真实写64B记录的相应字段、index=1、logged=1，返回8730ce8 |

名称为目标names表中的 `tunables`，32B参数缓冲区由目标指令实际生产；SIMD长度计算所读的对齐相邻字节也取自同一目标只读镜像。CPU/thread寄存器与timebase offset沿用本Bus此前真实生产的状态。

## 严格边界与后继接口

- `early-trace-needs-counter.json.gz` 是实机计数值未知的严格停点：index仍0、timestamp未写、debugid已写。
- `explicit-software-timer-log-return.json.gz` 使用单次显式软件counter输入 `0x100000`，Frame停8730ce8，供同Bus真实callback接续。计数来源保存在check的counter_reads中，硬件时间仍未知。
- 此阶段callback尚未调用，cursor仍指向首记录；只有后继真实执行8730cf8才能推进它。
- checkpoint保留完整RAM、原暂停allocator Frame、PAC软件profile、寄存器与startup_cursor metadata；历史314329条排序/首分派trace通过 `parent_checkpoint` 引用保留，新trace只存本次delta。
- 冷first-log声明只允许指定生命周期，已有任一字段字节时拒绝覆盖。done/overflow/非master路径虽有可读分支，本轮执行覆盖的是冷首条日志；后期kdebug尾调用仍为独立依赖。

公开依据：`xnu-10063.141.1/osfmk/kern/startup.c:348` 与 `bsd/kern/kdebug.c:856`，实际控制流、字段和原字以target receipt为准。

实现或输入变化后才运行：

```sh
python -B research/typed_heap/startup_log_runtime.py --q "$Q"
python -B research/typed_heap/startup_log_runtime_check.py --q "$Q" --software-counter 0x100000
```

已有PASS阶段直接恢复；旧target前缀独立保存，新增callee从其停点继续，不重跑排序和首分派。
