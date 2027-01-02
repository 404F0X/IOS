# Panic 诊断记录与 owner 分派

接续 `runs/txm-panic-page-walk/checkpoint.json`，目标仍为 T8132 / iPadOS 17.6.1，
SPTM UUID `d7b130b0-aa5f-3650-9f39-44c9a423826e`，基址 `fffffff027000000`。
新增目标 `61008..610c0`，包括事件分派与返回后的 WFE 循环；执行停在实际 `8e918` dispatcher。

`dispatch.c` 是完整诊断准备路径 `61008..610b4` 的可读实现；`dispatch.h` 明确40B记录：
FP、去除签名的 LR、SP_EL0、LR-4、message，消息偏移 `+20`。
目标代码置四个 DAIF mask，选择 SP bank1/实际 monitor stack，按全局 owner 的 bit15
选择 per-CPU `CPU+930` 或全局 `a4ec8` 记录。随后实际 CASH 使用当前 CPU id 竞争
`9c014`：第一次或同CPU递归 panic 分派事件9并执行 DMB ISH，其他 owner 分派事件11。

`dispatch_runtime.resume` 使用调用者的当前 Frame/Bus，不重建工作寄存器或写入服务结果。
SP_EL0 直接来自同一选定世界的显式 SP bank；MOV SP 和 STP writeback 同步活动 bank。
XPACI 按明确提供的 VA48、TBI-off 指令地址 profile 执行，公式对应
[QEMU v9.2 pauth_strip / pauth_original_ptr](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/pauth_helper.c)。
实际 M4 的完整运行世界和地址转换控制寄存器仍待绑定。

CASH 是同一串行 domain 锁内的16位 relaxed compare/exchange。Unicorn MAX 的原机器字
在比较失败时还执行一次同值写回；新 Bus 的 `cas_failure_writeback` 将该具体 backend
行为显式绑定为 `observed-value`，也支持明确选择 `none`。缺配置的失败 CAS 原PC停止。
写回经过普通写权限/故障接口，没有通用同值写过滤；实际 M4 的失败 CAS 总线写回行为
仍为待绑定输入。DMB 只在明确完整的同步串行普通RAM inventory 下执行，不完成异步设备操作。

四项新增病例见 `runs/txm-panic-dispatch/checks.json`：首次 panic、同 owner、其他 owner、
缺 DMB inventory。比较完整GPR/SIMD/PC/SP、RAM、每拍访问和顺序域事件；C实现比较所有
记录/栈写入、读取、架构调用和最终分派字段。CASH 在 Unicorn 中直接执行；同owner
使用明确的带签名 LR 输入覆盖 XPACI 非恒等路径。旧检查直接复用。

本模块独立四例保留旧 staged CPU 的 A5 初态；完整生产者接入见
[真实 CPU 与 panic 集成](../sptm_cpu_entry/README.md)。该集成由实际 CPU 初始化/event0
产生状态0→2，panic随后消费2、发布15并认证到612c8；硬件ERET/GXF投递仍保留显式stage。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/txm_panic_dispatch/build.py --artifact-root "$P" --output runs/txm-panic-dispatch/map
$PY -B research/txm_panic_dispatch/check_dispatch.py --artifact-root "$P" --map runs/txm-panic-dispatch/map --checkpoint runs/txm-panic-page-walk/checkpoint.json --output runs/txm-panic-dispatch
```
