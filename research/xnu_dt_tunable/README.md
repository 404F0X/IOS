# DT tunable startup initializer

完整提升`fffffe0008730d20..8730e98`的94条目标指令，unsupported=0。
DT lookup/property直接复用同一10063.142.1目标的既有
`P/reconstruction/firmware-runtime/pe-platform-r81/map.so`，保持同一
800字节Frame、Bus、Arch和PAC状态。新增case自然完成57项initializer，
随后在未实现函数 **`8730a90`** 停止。

## 概念与字段

10063.141.1公开对照：
[kernel_startup_tunable_dt_init](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/startup.c#L301)、
[startup_tunable_dt_spec](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/startup.h#L780)、
[device_tree.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/pexpert/gen/device_tree.c)。
公开DT源码已缓存于R81的`correlation-device_tree.c`，来源记录位于
该目录`correlation-sources.json`；目标行为以实际142.1指令为准。

| spec偏移 | 含义 | 首个实际spec `ab263f8` |
| --- | --- | --- |
| `+0` pointer | dt_base | `/defaults` |
| `+8` pointer | dt_name | `kern.memstat_more_free_mb` |
| `+10` u8 | dt_chosen_override | false |
| `+18` pointer | boot_arg_name | `memorystatus_more_free_offset_mb` |
| `+20` pointer | var_addr | `7a7fad4` |
| `+28` u32 | var_len | 4 |
| `+2c` u8 | var_is_bool | false |

initializer先从根查找dt_base，可按条件查找`chosen`及其子路径覆盖base；
找到属性后核对实际长度，长度不符保留真实panic调用`872d078`。
匹配则执行目标memcpy。随后总会执行boot-arg覆盖；布尔值按实际返回
分支归一化。所有成功、缺项、chosen覆盖、长度错误路径均已提升。

## DT调用ABI与最近生产者

| 目标 | 输入 | 输出 |
| --- | --- | --- |
| `8700a50` LookupEntry | X0起始节点，NULL选择全局根；X1 NUL路径；X2节点指针输出槽 | W0=1并写节点，或W0=ffffffff |
| `8700d6c` GetProperty | X0节点；X1属性名；X2数据指针输出槽；X3 u32长度输出槽；X4树基址；X5树字节长度 | W0=1并写指针/长度，或缺项错误 |

Lookup读取DTInitialized=`7ad53f0`、根=`7ad53d8`、end=`7ad53e8`。
initializer传给GetProperty的范围来自同一base/end，全长为end-base。
R81原有skip-properties、skip-tree和字符串比较均保持真实目标代码。

最近发布来自既有`PE_init_platform`：BootArgs+60的deviceTreeP和
BootArgs+68的deviceTreeLength先进入PE_state，再由`8702f38/40/4c/5c`
依次写根、size、end和initialized。源指令保留溢出检查和布尔计算。

## 本次单项接入case

继续既有publisher的同一Frame，从`8702eb4`执行字段复制、真实
strlcpy和DT全局发布，暂停于`8702f60`。本次BootArgs仍明确提供
deviceTreeP=0、deviceTreeLength=0，因此四个DT全局的零值都由目标
指令产生。此处是完整平台函数内部检查点，平台初始化尚未返回。

同一Bus上的startup Frame从`8730bb0`自然推进，结果为：

- 54项普通tunable和3项DT tunable完成，共57项。
- 3次实际LookupEntry读取已发布的initialized=0，沿真实错误分支
  返回initializer；空命令行随后沿真实parser路径返回，3次DT
  initializer均经目标`RETAB`完成。
- 第58次调用抵达`8730a90`：X0=0、LR=`8730cf4`、SP=`37fc0`，
  cursor=`ac6f7b0`，phase=0。该函数范围`8730a90..8730ac8`，14条指令。

本次使用明确的无DT输入；动态覆盖缺DT分支。非空DT的lookup/property
复用R81既有实现及结果。归档j717ap仍含bit31模板字段，R63既有证据
记录其根查找诊断边界；归档到运行树的模板替换仍缺生产者。

## 运行与证据

```sh
python -B research/xnu_dt_tunable/build.py --artifact-root "$P" --run-root runs/xnu-dt-tunable
timeout 90s python -B research/xnu_dt_tunable/check.py --artifact-root "$P" --run-root runs/xnu-dt-tunable
```

```python
from adapter import run
result = run(bus, arch, frame, return_pc,
             artifact_root="/path/to/artifacts",
             qsort_root="/path/to/IOS/runs/xnu-qsort",
             trace_root="/path/to/IOS/runs/xnu-trace",
             initializer_root="/path/to/IOS/runs/xnu-initializer",
             bootargs_root="/path/to/IOS/runs/xnu-bootargs",
             run_root="/path/to/IOS/runs/xnu-dt-tunable")
```

显式栈、软件PAC、CPU号fixture和计数器输入沿用前态。新94字与独立
StrictImage原始字节逐字对齐；既有检查直接复用。CPU/内存上限沿用
60秒/2GiB，外部90秒，单文件64MiB、编译45秒。

输出在`runs/xnu-dt-tunable/`：`checks.json`包含DT字段、目标发布
写入、真实helper返回及startup推进；`source-receipt.json`、
`discovery.asm`和`build-result.json`保存新代码证据；
`next-boundary.asm`定位下一个14指令函数，本轮未继续实现。
