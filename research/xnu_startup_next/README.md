# Next startup callback at 8730a90

完整提升`fffffe0008730a90..8730ac8`的14条目标指令，unsupported=0，
没有直接callee。回调完成后同一Frame/Bus自然继续dispatcher，
累计完成161项initializer，停在新的未实现函数 **`872ce18`**。

## 概念和实际状态改变

本回调对应公开10063.141.1的 **`smr_cpu_checkin_init_min_interval_us`**。
[kern/smr.c:2002–2008](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/smr.c#L2002-L2008)
以`STARTUP(TUNABLES, STARTUP_RANK_FIRST, smr_cpu_checkin_init_min_interval_us)`注册它，
调用setter设定默认的SMR CPU check-in最小间隔。
[同文件:385–388](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/smr.c#L385-L388)
给出默认值5000微秒和两个字段的类型；
[setter:1986–1999](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/smr.c#L1986-L1999)
先发布微秒值，再换算并发布绝对时间值，与目标两次store的顺序一致。

| 目标字段 | 公共源码名 | 含义 |
| --- | --- | --- |
| `fffffe000abc80d0` u32 | `cpu_checkin_min_interval_us` | SMR CPU check-in最小间隔，微秒 |
| `fffffe000abc80d8` u64 | `cpu_checkin_min_interval` | 同一间隔，Mach绝对时间单位 |

setter的`clock_interval_to_absolutetime_interval(5000, NSEC_PER_USEC, ...)`
在[arm/rtclock.c:506–515](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm/rtclock.c#L506-L515)
按每秒tick数换算；5000微秒等于1/200秒，因此结果是`rtclock_sec_divisor / 200`。
`rtclock_sec_divisor`是[RTClockData.rtc_sec_divisor的公共宏名](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm/rtclock.h#L45-L75)，
对应目标`ab28000`的u32读取。完整算式、字段类型、发布顺序和STARTUP注册共同对应以下14条目标指令：

```c
store_u32(fffffe000abc80d0, 5000);
uint64_t value = load_u32(fffffe000ab28000);
store_u64(fffffe000abc80d8, (value * 0x51eb851f) >> 38);
return_to_actual_LR();
```

右侧计算是u32输入的无符号整数除200。两个目标store按上述顺序执行，
函数通过实际RET返回；参数X0未使用。本次初始镜像输入`[ab28000]=0`，
得到u32输出5000、u64输出0。输入的启动期生产过程尚未执行，
检查保持当前fixture中的原值。

## 单项扩展case

复用既有BootArgs、thread、DT发布的准备过程，从`8730bb0`开始，
保持明确的无DT、空命令行、CPU号0、软件PAC和显式计数器输入。
同一Frame/Bus自然执行至下一实际缺口：

- 完成147项普通tunable、13项DT tunable和本回调，共161项。
- cursor推进至`ac70170`，phase=0。
- 下一个真实调用：PC=`872ce18`、X0=`ab2e358`、LR=`8730cf4`、
  SP=`37fc0`。该函数为`872ce18..872ce38`的8条指令。

下一函数读取X0所指的u64、当前TPIDR_EL1及thread.CpuDatap中的CPU号，
进行`pointer - (cpu_number << 14)`后写回；本轮只保存定位反汇编。

## 使用与证据

```sh
python -B research/xnu_startup_next/build.py --artifact-root "$P" --run-root runs/xnu-startup-next
timeout 90s python -B research/xnu_startup_next/check.py --artifact-root "$P" --run-root runs/xnu-startup-next
```

调用接口与DT模块一致，另传`dt_root`和本模块`run_root`。
新增14字与独立StrictImage原始读取逐字对齐；旧检查和旧对齐结果复用。
本次case约5.28秒，CPU/内存限额沿用60秒/2GiB，外部90秒，
单文件64MiB、编译45秒。

输出全部在`runs/xnu-startup-next/`：`checks.json`包含实际单次读取、
两次写入、callback计数、Frame状态和完整handoff；
`source-receipt.json`、`discovery.asm`、`build-result.json`保存新实现，
`next-boundary.asm`保存下一函数定位。
