# SPTM frame metadata release

目标 `sptm.t8132.release.im4p.payload` 的完整函数范围为
`B+8c4f0..8c570`，`B=0xfffffff027000000`，共32个原始指令字。
原镜像没有 `LC_FUNCTION_STARTS`；入口和下一函数均为 `PACIBSP`，本函数
闭合控制流包含一个 `RETAB` 和一个去往 `B+94a84` 的诊断调用。
`frame_release_reference` 是恢复时命名，原私有符号名未知。

`X0` 指向调用者的 frame metadata，`+2` 为8位 kind，`+0` 为16位控制字。
完整原字执行产生以下转换：

| 路径 | 实际转换 |
| --- | --- |
| kind 25、26、54 | 原样返回，控制字可以尚未提供 |
| `0xc41000070 >> (kind & 63)` 的低位为1 | `8c558 STLRH WZR,[X0]` 以 release 顺序写0 |
| 其余 kind | `8c538 LDADDLH` 以 release 顺序原子加 `0xfffe`，即模65536减2 |
| 减2前的控制字为0或奇数 | 保留已经发生的原子写，然后抵达 `94a84` 诊断边界 |

正常共享引用的 `6→4`、`2→0` 和独占分支 `1→0` 均已执行。
诊断输入 `0→fffe`、`3→1` 的副作用同样被保存。
公开 XNU 的 [sptm.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/sptm/sptm.h#L83)
提供 frame 类型接口；此私有 helper 的具体行为来自目标固件原字。

## 调用与保存

`release.bind(payload)` 从 Mach-O 读取实际32词。
`release_frame(memory, frame, words, key_profile=..., return_pc=...)` 从入口
执行；`Memory` 使用调用者传入的同一个字节字典，并严格区分缺失字节与0。
`frame` 保留全部31个GPR、32个Q寄存器、SP、PC、NZCV、FPCR、FPSR。
栈和 metadata 的可写范围、对齐的调用栈、APIB 的完整软件上下文及
`same-domain synchronous release` 原子顺序契约由调用者明确提供。

`checkpoint(...)` 保存当前 RAM、Frame、PAC 上下文、原字 trace 和有序读写。
`restore(path)` 与 `resume_release(...)` 从暂停指令继续，实际签名的 LR
和当前 SP 一并保留。新增续接案例从缺控制字的 `8c538` 暂停 Frame 开始，
调用者只提供此前缺失的 `0600` 两字节，执行剩余8词后真实 `RETAB` 返回。

原字解释器复用 `research/sptm/startup.py`，仅新增这两个确切 release 指令；
同步顺序复用 `ordered_memory.py`。PAC 复用
[QEMU 来源的既有实现](../sptm/owner-pac-source.md)。测试使用明确的公开合成
APIB key 和函数内存地址；设备原生 CPU/world、BootArgs 仍由其原生命周期处理。

## 新增执行结果

`Q/sptm-request-continuation/checks.json`：**14个新输入，238条已退休原字，PASS**。
原始 Unicorn 执行先保存，再与既有解释器比较完整 Frame、全部稀疏 RAM、
有序数据读写及停点；独立 `release.c` 核对 metadata 转换、分支和缺输入结果。
同时保存了 kind、控制字、release 契约与 PAC 缺失的严格暂停现场。
已通过的旧案例执行次数为0。第14例只继续此前保存的缺控制字 Frame，
未重放其18条已通过前缀或前13例。

```sh
python -B -m research.sptm_request_continuation.check \
  --payload "$SPTM_PAYLOAD" --output "$RESULT_ROOT/sptm-request-continuation"
```

已有有效结果时命令读取缓存；每个 target 结果均在模型/C核对前落盘。
当前剩余边界是非返回诊断函数 `94a84` 的内部实现，以及该 helper 与具体
native request caller 的生命周期连接。
