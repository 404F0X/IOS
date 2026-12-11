# 启动参数发布、TUNABLE 与真实 typed zone 预算

本实现从五view iterator已经完成的现场另开明确的pre-policy组件顺序，
首次接入目标镜像的静态声明，实际调用PE发布者和两个TUNABLE回调，
再进入真实预算函数。此前缺guard／policy的现场保持原样。

Q/typed-policy-startup/checks.json：五阶段共4294条新增原指令通过
Unicorn全Frame／RAM／顺序字节访问对照；回调结果与预算数组还与公开XNU C对照。
zone、stats和任何新内存分配均未完成。

| 阶段 | 新原指令 | 实际结果 |
|---|---:|---|
| PE_init_platform前缀 | 23 | 8702eb0发布BootArgs指针，停后继DeviceTree读取前 |
| kt_fixed_zones回调 | 43 | 读取明确空命令行，保留声明默认值260，真实返回 |
| kt回调 | 43 | 同一BootArgs，保留声明默认值0，真实返回 |
| create_zones预算与重分配 | 4116 | 两次distribute及29项qsort/redistribute完成 |
| 预算后真实zone helper | 69 | count由预算产生；size16、name32，停TPIDR_EL1 |

## 输入和执行关系

父现场是sep-typed-zones-sort/actual-iterator-frequency.json.gz，
不是在缺policy的读取处填值。五个view、排序、skip list和频率都来自父Bus。
新顺序接入前，kt_fixed_zones、kt_options和PE.initialized尚未出现于该Bus，
其初值逐字节取自目标镜像；spec中的指针按真实format8解码。

调用者明确提供BootArgs对象的CommandLine字段一个NUL字节，地址为4d006c。
这与实机stackshot已观察到的空字符串相同，完整物理BootArgs仍未知。
PE_state.bootArgs没有直接填成输入值，由原指令真正发布。
publisher在8702eb4仍持有自己的暂停Frame，后继字段没有作为全零结构提供。
回调使用独立栈，pending MetaClass／zone-name allocator的栈和Frame继续保存。

软件stack guard和PAC key沿现有明确LAB ABI使用；它们不是设备硬件寄存器。
设备当前committed policy保持未知，本结果覆盖该明确空命令行组件生命周期。

真实预算对size-class index 0,1,2,7,14各产生1个signature zone，
其余signature项及全部type-zone项为0。首个非空类是目标配置中的16B。
最终真实永久分配器参数为zone=K+ab61000、name bytes=32、alignment=0；
严格停8085170 MRS TPIDR_EL1，没有提供线程或分配成功结果。
原先独立helper的count1现在由这条真实预算链产生。

## 公开源码复用

生成的public-reference.c直接包含原始pexpert/gen/bootargs.c，
并原样选取startup.c的kernel_startup_tunable_init。
预算参考直接选取kalloc.c的distribute、comparator、redistribute函数。
源基线是xnu-10063.141.1；执行路径以目标10063.142.1机器字为准。

host C移植仅对三处除法／取模表达式明确采用AArch64 UDIV/MSUB语义：
除数为0时商为0、余数为原分子。该有限集合的全零type频率会走到这些操作；
在x86 host上直接执行相同C表达式会遇到C语言未定义的零除行为。
原式、替换式和函数来源均保存在source.json:reference。
未使用的DT外部函数在参考宿主中调用即abort，不提供成功值。

完整qsort 84e57b0..84e6e7c已构建在本组件map中，供后续完整集合复用。
本次实际输入集合仍为五view，完整BootKC运行态摄入另见bootkc_views.md。

~~~sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/typed_heap/policy_startup.py \
  --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
~~~

每个已通过阶段单独保存，可直接恢复后继；修正最后阶段的宿主参数断言时，
发布者、两回调和4116指令预算阶段均从PASS现场恢复，没有重跑。
