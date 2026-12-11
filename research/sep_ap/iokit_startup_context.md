# 目标 IOLibInit 的原生启动位置

目标原字确认：`kernel_bootstrap_thread` 先以 **upto=15（SYSCTL）** 调 dispatcher，
再调用 `PE_init_iokit → InitIOKit → IOLibInit`，等 PE 返回后才以
**upto=16（EARLY_BOOT）** 再调 dispatcher。

输入是 `P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`。
本次只绑定 kernel 自身可执行节的直接 B/BL、LC_FUNCTION_STARTS 和少量日志字符串；
客体指令执行数0，旧锁组现场未载入。

下表地址均为 `K=fffffe0000000000` 加低位。

| 原生上下文 | 准确 PC／范围 | 目标原字关系 |
|---|---|---|
| kernel_bootstrap_thread | `8053f4c..805459c` | LC_FUNCTION_STARTS 独立函数边界 |
| SYSCTL 参数 | `8054290` | `e0018052: MOV W0,#15` |
| SYSCTL dispatcher 调用 | `8054294` | `80721b94: BL 8730c94` |
| dispatcher 完成阶段写者 | `8730d08` | `93060eb9: STR W19,[X20,#e04]`，X19保存入参upto |
| PE_init_iokit 直接调用 | `8054314` | `afb91a94: BL 87029d0` |
| EARLY_BOOT 参数／调用 | `8054318/805431c` | `00028052: MOV W0,#16; 5e721b94: BL 8730c94` |
| PE_init_iokit | `87029d0..8702e2c` | LC_FUNCTION_STARTS 独立函数边界 |
| 传 deviceTreeHead | `8702db0/8702db4` | ADRP／LDR X0取 `K+7ad5560` |
| InitIOKit 直接调用 | `8702db8` | `b8b1fb97: BL 85ef498` |
| InitIOKit | `85ef498..85ef710` | LC_FUNCTION_STARTS 独立函数边界 |
| IOLibInit 直接调用 | `85ef4d0` | `b9f2ff97: BL 85ebfb4` |

kernel可执行节内，后三层直接调用各只有上述一处。目标启动日志字符串
`K+70506a6="PE_init_iokit"` 由 `80542e8..8054310` 的日志块引用，紧接
`8054314` 的真实调用；前一日志为 `K+7050695="bootprofile_init"`。

脚本还构造本函数的正常返回 CFG：SYSCTL调用支配 PE调用，PE调用支配
EARLY_BOOT调用，静态检查PASS。中间 `8054298..80542dc` 是五次
`early_random@81383c4` 及地址置换全局写入。

## dispatcher 与真实 cursor 依赖

dispatcher 函数范围是 `8730c94..8730d20`：

- `8730cb4` 从 `startup_entry_cur@K+ac15b18` 取真实 cursor。
- `8730cb8..8730cc4` 建立记录表末端 `K+ac7f728` 并比较当前 cursor。
- `8730ccc..8730cd4` 读当前记录 subsystem，与保存的 upto 比较。
- `8730cdc` 将 `record.subsystem-1` 写入 `startup_phase@K+7a92e04`。
- `8730ce8/8730cf0` 取真实 callback/参数并通过 IA diversity `0x2abe` 调用。
- `8730cf4/8730cf8` 把 cursor加 `0x18` 并发布回 `K+ac15b18`。
- `8730d00..8730d08` 完成upto日志后，将原始入参upto写入startup_phase。

因此原生SYSCTL调用正常返回时，目标 `8730d08` 已生产phase=15；IOKit初始化
处于这次完成写之后和EARLY_BOOT调用之前。

待补的是旧锁组所属启动生命周期里的原生 cursor／表记录／callback调用历史。
公开源码 `startup.c:213` 的静态 `startup_entry_cur=startup_entries` 不能替代已经
经历前序阶段后的运行态 cursor。后续应从同 Bus 的真实 cursor 与记录状态执行
dispatcher，再消费它实际生产的phase。

## 可接执行的最小上下文边界

`binding.json` 已保存以下窗口入口／结尾，便于下一轮只构建所需原字：

1. `[8054290,8054298)`：真实W0=15生产及dispatcher调用。
2. `[8730c94,8730d20)`：完整dispatcher及两个phase写者。
3. `[8054298,8054318)`：SYSCTL返回后，经random／日志到PE直接调用。
4. `[8702db0,8702dbc)`：读取真实deviceTreeHead并调用InitIOKit。
5. `[85ef498,85ef4d4)`：InitIOKit前缀至IOLibInit调用。
6. `[8054318,8054320)`：PE正常返回后的EARLY_BOOT参数和调用。

上述入口均需本调用上下文的栈、PAC及各自真实全局输入；本次只提供静态原字绑定。

## 公开来源对应及输出

复用已固定 XNU10063.141.1 源码：

- `osfmk/kern/startup.c:600,679,695..696,705`：kernel_bootstrap_thread、SYSCTL、PE、EARLY_BOOT。
- `pexpert/arm/pe_init.c:245,374`：PE_init_iokit入口及InitIOKit调用。
- `iokit/Kernel/IOStartIOKit.cpp:134,146`：InitIOKit入口及IOLibInit调用。
- `osfmk/kern/startup.c:396,408,419`：dispatcher、record阶段和upto最终写入。

结果位于 `Q/sep-iokit-startup-context/binding.json` 和 `target.asm`。
脚本是独立只读解析器，不导入旧执行器：

```powershell
C:/Python314/python.exe -B research/sep_ap/iokit_startup_context.py `
  --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload `
  --output C:/Users/Color_Fox/apple-research-generated/20261210/sep-iokit-startup-context
```
