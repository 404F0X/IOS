# 目标
还原 M4 iPad Pro／T8132／iPadOS 17.6.1（21G101）的系统状态与可执行行为；复用公开 XNU，逆向目标差异与闭源组件。外部材料根目录 P 为 ../../research_artifacts/apple-m4-ipados-17.6.1-20261202。

## 已确认事实
- 用户于2026-12-09授权并行继续，并创建 https://github.com/404F0X/IOS。
- 本文件是唯一当前状态；旧长状态归档至 P/notes/legacy-status-20261206.md。旧证据以P为基准，新代码以仓库为基准。
- 仓库首批代码9e155bc已推送origin/main；原始固件和生成输出作为本地输入。
- 四线第二批增量eaa2c57已推送work/m4-state-continuation，草稿PR为 https://github.com/404F0X/IOS/pull/1。
- 目标内核10063.142.1~1／T8132，公开基线10063.141.1。证据：P/firmware-and-sources.zh-CN.md:120。
- VM/VFS/UPL已有公开C对照模型及目标局部实现。证据：P/vm-vfs-upl/README.zh-CN.md。
- VM/VFS/UPL原有5个Python模块与两份contig源码已原样迁入仓库；迁移示例errno0、offset512/resid0、abort[1]。证据：research/vm_vfs_upl/README.md、runs/vm-migration/stdout.json。
- XNU新实现137条指令，4项有限检查通过；X23来自静态BootCpuData ab4c630；TPIDR发布先于阶段3/4；allocator表项属阶段7。证据：research/xnu_bootstrap/README.md、checks.json。
- qsort与实际比较器1474条指令已接通；真实2782项startup表排序完成，下一边界841b92c；新增2例通过。证据：research/xnu_qsort/README.md、runs/xnu-qsort/checks.json。
- early trace 47条指令已接通，实际写早期buffer，真实startup抵达首个initializer 8730e98(X0=ab24e30)；新增1例通过。证据：research/xnu_trace/README.md、runs/xnu-trace/checks.json。
- 普通tunable initializer/parser新增295条；PE_state.bootArgs发布者新增257条。显式空命令行经目标8702eb0发布，startup自然完成3项并推进cursor到ac6f2a0，下一函数8730d20。证据：research/xnu_bootargs/README.md、runs/xnu-bootargs-continue/checks.json。
- SPTM已有合成owner路径到ERET_PENDING。证据：P/reconstruction/monitors/sptm-owner-aux-r183/README.md。
- 86eb0是SYS指令；新显式SYS接口和94a84 wrapper的3项检查通过。证据：research/sptm/README.md、runs/sptm/original-20261209/checks-result.json。
- 真实kind19表项调用8b818 callback（28指令），写frame+4后返回owner，推进至869fc acquire边界；新增2例通过。证据：research/sptm/callbacks.py、runs/sptm-callback/20261209T194426.496565Z/checks.json。
- 869fc是a53f8上的RCpc acquire读，发布者8909c用LDSETL置bit8；非法flags的94a64已实现，新增1例到94948。证据：research/sptm/authority.py、runs/sptm-authority/20261209T195450.292528Z/checks.json。
- 显式串行domain同backing实现acquire，真实release RMW后owner写PTE并到86b38 barrier；2例通过，memoryview宽度缺陷修复另增1例通过。证据：research/sptm/ordered_memory.py、runs/sptm-order/20261209T200335.877385Z/checks.json、20261209T200643.750528Z/checks.json。
- TXM R173/R174连接TXM内部模块；跨monitor真实往返待实现。证据：P/reconstruction/runtime/txm-context-parser-r173/integration-r1/integration.py。
- TXM新增260ac调用者/库函数197条，同Frame/Bus执行实际内嵌299字节DER经parser/evaluator返回40；空DER清输出返回12c40，2例通过。证据：research/txm_context/README.md、runs/txm-context/checks.json。
- SEP正文仍加密，AP侧代码单列进度。证据：P/reconstruction/firmware-runtime/sep-container-evidence-r129.zh-CN.md。
- ANE目标固件名h16；载荷4,980,736B明文ARM64 Mach-O，UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167，RTKit 2419.140.12.release。证据：P/runs/2026-12-09-ane/inspection.json。
- ANE IPC六指令片段已实现；bufNbr允许0..8，6项边界/顺序检查通过。证据：research/ane/README.md、runs/ane-ipc/checks.json。
- ANE首索引为endPointId；状态/计数器/ring规则已实现，676指令handler窗口运行，4例与可读模型的访问顺序对齐，正常到935b4；输入仍为合成manager/command。证据：research/ane/send_buffer_state.py、runs/ane-send-buffer/checks.json。
- ANE状态写者1a554的46条指令已接入同Frame/Bus；新增1例写state2并更新计数后供handler读取。state2为显式参数，已观察到的直接caller 199b8传0。证据：research/ane_producer/README.md、runs/ane-producer/checks.json。
- ANE消息caller/dispatch新增276条，type4→vtable→switch case6→handler真实接通；endpoint来自message+24，command index来自+10；新增1例到935b4。证据：research/ane_dispatch/README.md、runs/ane-dispatch/checks.json。
- AVD已定位10份静态有界Cortex-M/Thumb固件，共403,844B；定位6项、selector新增5项检查通过。13种revision映射已实现，归档DT的0x198经运行MMIO细化后对应两份候选。证据：research/avd/README.zh-CN.md、SELECTOR.zh-CN.md。
- AVD accessor还原this→map→descriptor与锁行为，按真实ABI调用descriptor+98物理段服务；新增2例通过；descriptor实际vptr和运行MMIO待取。证据：research/avd/ACCESSOR.zh-CN.md、runs/avd-accessor/checks.json。
- m1n1新源码仍为外部参考。证据：P/notes/community-materials-20261209/README.zh-CN.md。
- WSL使用Codex-AppleResearch/researcher，保留Docker和已有环境。

## 当前假设与下一个实验
- AVD：剩余运行this/map/descriptor、实际descriptor vptr和MMIO输入；按vtable+98准确ABI接物理段服务。
- XNU：下一DT tunable initializer8730d20待实现；PE_init_platform仅运行发布前缀，运行DeviceTree和完整拓扑/时钟仍缺。
- SPTM：串行domain已有显式当前值/顺序；下一86b38 barrier与真实PAC、完整发布者启动上下文待接入。
- ANE：消息投递/transport、manager分配/vptr安装、真实状态切换待追；下一服务935b4。
- TXM：本地内嵌DER链已执行，完整constructor和SPTM跨域状态仍待实现；当前用raw镜像常量及显式PAC fixture。

## 待办
- 旧模型依赖继续作为本地输入，尚未整体迁入仓库；当前增量在work/m4-state-continuation分支。
- 检查仅覆盖新增行为，已有有效结果直接复用。
- 完整启动、真实架构操作、跨monitor调用、SEP明文与完整驱动仍待完成。
