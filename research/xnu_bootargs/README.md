# Publish BootArgs through PE_init_platform

`7ad5568`已定位为 **`PE_state.bootArgs`**：目标PE_state基址
`fffffe0007ad54c8`，bootArgs偏移`a0`。最近目标写者是
`8702eb0: STR X19,[X8,#a0]`；X19由入口X1原样取得。
完整提升其所属函数`8702e2c..8703230`，共257条，unsupported=0。

## 来源及发布顺序

公开10063.141.1的
[pexpert/arm/pe_init.c:406](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/pexpert/arm/pe_init.c#L406)
给出`PE_init_platform(boolean_t vm_initialized, void *args)`：
首次初始化时设置PE_state.initialized、bootArgs、DeviceTree及视频字段。

目标10063.142.1的实际顺序：

```text
8702e48: X19 = X1                         // caller's BootArgs pointer
8702e60: read [7ad54c8]                    // PE_state.initialized
8702e64: if zero -> 8702e94               // cold publication branch
8702e9c: [7ad54b8] = 2                    // protection type
8702eac: [7ad54c8] = 1                    // initialized
8702eb0: [7ad5568] = X19                  // bootArgs publication
8702eb4: next instruction reads args+60   // DeviceTree pointer
```

最近既有上游是R182的`814f818/81c/820`：X0=FALSE、X1=X19，
然后BL `8702e2c`。其X19对应前面复制出的启动参数对象。
新的接口允许调用者显式提供BootArgs地址和内存，保持相同ABI。
initialized非零的实际分支仍完整保留。

## 新增的一项接入实验

调用者提供`50000..50480`的明确1152字节fixture，内容全零，
CommandLine位于`+6c`且首字节为NUL。它是空命令行实验输入，
其他字段也是明确fixture零值，未使用归档DeviceTree或真实设备快照。

1. 以独立publisher Frame从`8702e2c`进入，X0=0、X1=`50000`。
   实际执行至发布后的`8702eb4`检查点。唯一bootArgs全局写事件
   来自PC=`8702eb0`，写入值=`50000`。
2. 保留暂停的publisher Frame，使用另一Frame和同一Bus，复用既有
   thread发布前态，再从`8730bb0`执行startup。
3. 首个initializer的parser实际在`87013a4`读取`5006c`的NUL字节，
   返回0（没有匹配的boot-arg），initializer经真实RETAB完成，
   抵达dispatcher的`8730cf4`。

最终SP=`37fc0`，`smr_call_size_cap`保持65536，phase=0，
cursor=`ac6f258`。检查点位于dispatcher递增cursor之前。
`checks.json`记录了parser返回`8730ee4`和initializer返回`8730cf4`
的真实架构返回事件。

## 接口与运行

```python
from adapter import run, PUBLISHER, PUBLISHED_CHECKPOINT
# Caller owns frame.x[0] (vm_initialized), frame.x[1] and its BootArgs bytes.
result = run(bus, arch, frame, PUBLISHED_CHECKPOINT, entry=PUBLISHER,
             artifact_root="/path/to/artifacts",
             qsort_root="/path/to/IOS/runs/xnu-qsort",
             trace_root="/path/to/IOS/runs/xnu-trace",
             initializer_root="/path/to/IOS/runs/xnu-initializer",
             run_root="/path/to/IOS/runs/xnu-bootargs")
```

通用runner的`returned=True`在上述调用中表示抵达指定检查点；
publisher仍暂停在`8702eb4`、SP=`3ff80`，整个PE_init_platform尚未返回。
后续需要继续该过程时使用保留的同一Frame和Bus。

```sh
python -B research/xnu_bootargs/discover.py --artifact-root "$P" --run-root runs/xnu-bootargs
python -B research/xnu_bootargs/build.py --artifact-root "$P" --run-root runs/xnu-bootargs
timeout 90s python -B research/xnu_bootargs/check.py --artifact-root "$P" --run-root runs/xnu-bootargs
```

沿用WSL普通researcher和既有venv。新检查逐字对齐257条目标指令，
CPU60秒、内存2GiB、单文件64MiB、编译45秒。旧检查直接复用。
所有生成输出位于`runs/xnu-bootargs/`，主要证据是`checks.json`、
`source-receipt.json`、`discovery.asm`和`build-result.json`。

## 停止边界

当前有界实验停在首个initializer真实返回后的`8730cf4`。
PE_init_platform的DeviceTree/视频复制和其余平台服务尚未执行；
完整257条本地函数已编译，外部调用保留真实未实现目标。
非空命令行的其他parser分支继续保留既有helper边界。

## 继续dispatcher的单项实验

```sh
timeout 90s python -B research/xnu_bootargs/continue_check.py --artifact-root "$P" --run-root runs/xnu-bootargs-continue
```

该模式只复用默认检查的前态准备代码，从`8730bb0`沿同一Frame/Bus
自然执行，经过首个initializer返回后继续dispatcher。它使用已有
`runs/xnu-bootargs/`中的map；新输出全部写入独立目录，默认结果保留。

实际完成 **3个**普通tunable initializer，参数依次为`ab24e30`、
`ab26610`、`ab265e0`。cursor由`ac6f258`按目标指令递增到`ac6f2a0`。
第四次真实BLRAA调用抵达新的未实现函数 **`8730d20`**，
X0=`ab263f8`、LR=`8730cf4`、SP=`37fc0`，phase=0、trace_index=1。
四项均为subsystem/rank=`1/0`。

下一函数范围为`8730d20..8730e98`，94条指令；入口实际调用
`8700a50`执行DT查找，结构对应公开`kernel_startup_tunable_dt_init`。
本轮只保存定位反汇编，未实现该函数。

证据在`runs/xnu-bootargs-continue/checks.json`、
`initializer-calls.jsonl`和`next-boundary.asm`。本次运行约5.12秒；
资源限额沿用，既有检查和257字对齐结果直接复用。
