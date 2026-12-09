# TXM panic 的 SPTM 接收端与保存的运行环境

本增量复用 [txm_relocation](../txm_relocation/README.md) 已保存的真实 TXM panic
寄存器和 RAM，接通目标 SPTM 的 FE 接收分支及 panic 记录写入。新增 **104 个目标词**、
**4 个行为案例**；原始机器字在 Unicorn 中执行，与翻译实现的全部 GPR/SIMD、PC/SP/NZCV、
内存、访问顺序及系统寄存器存储投影一致。

SPTM 基址 `S=fffffff027000000`，TXM 基址 `T=fffffff017000000`。
两个输入镜像分别绑定 UUID `d7b130b0-aa5f-3650-9f39-44c9a423826e`、
`fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34`。

## 实际生产者和接收分支

1. 执行实际 `S+60ab8..60b60`：读取 CPU pointer、设置 monitor stack，保存五个环境
   字段并写入 TXM 入口的寄存器配置，停在 ERET 前。保存的五个字段随后在同一 Bus 消费。
2. 使用已保存 `T+5805c` 的 Frame/RAM；X16=`fe00000000`、X0 指向实际格式化的 panic
   字符串。以**显式分阶段输入**提供 `S+64400` 的接收现场和 monitor SP、ESR 存储值。
   ERET、SVC/GXF 硬件投递以及异常 PSTATE 转换仍待实现。
3. 实际向量 `64400 B 61904` 清 PAN、暂存 X8/X9，检查 SP 等于 CPU+428；
   `61920/6193c` 从编码寄存器读 EC/ISS。显式 ESR=`56000000` 时为 EC15、ISS0。
4. `619a4` 从 X16 提取 bits39:32，`FE` 进入 `619c4`。该分支读回五个保存字段，
   选择 SP bank0，置 X1=0、X2=1，分支至实际 `60fa4`。
5. `60fa4..60fe8` 写共享 panic 记录：record+10=1、+38=原 TXM 消息指针、+40=1；
   使用给定 translation stack，实际 BL 到 `87a74`。当前在该函数的 PACIBSP 前停止。

## 还原出的保存结构

实际 writer 和 reader 给出 CPU+960 处的 0x28 字节布局，见 [state.h](state.h)。
寄存器编码名称由社区原始源码
[固定 m1n1 cpu_regs.h](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/cpu_regs.h#L716)
对上；这是编码交叉引用，运行值由目标写者和显式初态产生。

| CPU 偏移 | 字段 | 目标保存 → FE 恢复 |
|---|---|---|
| 960 | SPRR_PERM_EL0，S3_6_C15_C1_5 | 60af8/60afc → 619d0/619d4 |
| 968 | MDSCR_EL1 | 60b14/60b18 → 619d8/619dc |
| 970 | AGTCNTRDIR_EL1，S3_1_C15_C1_5 | 60b24/60b28 → 619e0/619e4 |
| 978 | APCTL_EL1，S3_4_C15_C0_4 | 60b34/60b38 → 619e8/619ec |
| 980 | SCTLR_EL1 | 60b44/60b48 → 619f0/619f4 |

同一头文件将 CPU pointer 的编码 S3_6_C15_C11_1 命名为 TPIDR_GL2；
S3_6_C15_C10_3/5/6 分别为 SPSR_GL1、ESR_GL1、ELR_GL1。
目标 `60aec/60af0` 将 SPSR_GL1 写为13c0，其 mode 字段为0。
旧 PAC provider 的 EL1 是明确实验输入，真实 TXM 运行上下文需由该启动链继续绑定。

本例 `RegisterProjection` 明确模拟**寄存器值的读写**和给定 SP bank 的选择。
SPRR、APCTL、SCTLR 的权限、MMU、调试及 PAC 硬件副作用仍为外部架构要求。
固定 m1n1 的
[world/exception 实现](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1919)
用于区分异常 bank；本文采用显式接收现场，保留实际 GXF 投递缺口。

## 输入、案例和下一边界

CPU=`180000`、monitor stack=`244000`、panic record=`260000`、translation stack=`284000`；
各存储初字节为 A5，五个源寄存器值完整列于 `checks.json/producer/original_env`。
CPU+428、全局586e8/65028/a4eb8、两个 SP bank、ESR 是显式实验输入。
消息内容、消息地址及 X16 来自上一批保存的 TXM 原代码输出；本次未重新执行 TXM constructor。

- 正常例：由实际入口保存、实际 FE 分支恢复五字段，原消息指针进入 panic 记录并抵达87a74。
- 缺 ESR：停61920，保留此前 scratch 写入。
- 删除第三个保存字段首字节：停619e0，前两项恢复保留，后续项保持修改后的环境值。
- 缺 SP bank0：停619f8，五项恢复保留，切栈尚未提交。

后三例从实际 producer 结果分叉，producer 和旧通过检查均不重跑。
下一函数87a74执行虚拟到物理地址转换，需接通其 PAC、acquire、地址映射与实际运行表，
随后才能把 record+38 升级为目标转换后的值。

`receiver_adapter.run(bus, arch, frame, boundary, artifact_root=..., map_directory=...)`
复用调用者的 Frame/Bus，从已有 PC 恢复；入口状态由调用者明确提供。
生成结果保存完整 Frame、RAM、访问和寄存器投影，位于 `runs/txm-sptm-panic/`。

```sh
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
"$PY" -B research/txm_sptm_panic/build.py --artifact-root "$P" --output runs/txm-sptm-panic/map
timeout 90s "$PY" -B research/txm_sptm_panic/check.py --artifact-root "$P" \
  --txm-checkpoint runs/txm-relocation-panic/checks.json --map runs/txm-sptm-panic/map \
  --output runs/txm-sptm-panic
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -x c research/txm_sptm_panic/state.h
```
