# 目标
还原 M4 iPad Pro／T8132／iPadOS 17.6.1（21G101）的系统状态与可执行行为；复用公开 XNU，逆向目标差异与闭源组件。外部材料根目录 P 为 ../../research_artifacts/apple-m4-ipados-17.6.1-20261202。

## 已确认事实
- 用户于2026-12-09授权并行继续，并创建 https://github.com/404F0X/IOS。
- 本文件是唯一当前状态；旧长状态归档至 P/notes/legacy-status-20261206.md。旧证据以P为基准，新代码以仓库为基准。
- 仓库首批代码9e155bc已推送origin/main；原始固件和生成输出作为本地输入。
- 目标内核10063.142.1~1／T8132，公开基线10063.141.1。证据：P/firmware-and-sources.zh-CN.md:120。
- VM/VFS/UPL已有公开C对照模型及目标局部实现。证据：P/vm-vfs-upl/README.zh-CN.md。
- XNU新实现137条指令，4项有限检查通过；X23来自静态BootCpuData ab4c630；TPIDR发布先于阶段3/4；allocator表项属阶段7。证据：research/xnu_bootstrap/README.md、checks.json。
- SPTM已有合成owner路径到ERET_PENDING。证据：P/reconstruction/monitors/sptm-owner-aux-r183/README.md。
- 86eb0是SYS指令；新显式SYS接口和94a84 wrapper的3项检查通过。证据：research/sptm/README.md、runs/sptm/original-20261209/checks-result.json。
- TXM R173/R174连接TXM内部模块；跨monitor真实往返待实现。证据：P/reconstruction/runtime/txm-context-parser-r173/integration-r1/integration.py。
- SEP正文仍加密，AP侧代码单列进度。证据：P/reconstruction/firmware-runtime/sep-container-evidence-r129.zh-CN.md。
- ANE目标固件名h16；载荷4,980,736B明文ARM64 Mach-O，UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167，RTKit 2419.140.12.release。证据：P/runs/2026-12-09-ane/inspection.json。
- ANE IPC六指令片段已实现；bufNbr允许0..8，6项边界/顺序检查通过。证据：research/ane/README.md、runs/ane-ipc/checks.json。
- AVD已定位10份静态有界Cortex-M/Thumb固件，共403,844B；定位6项、selector新增5项检查通过。13种revision映射已实现，归档DT的0x198经运行MMIO细化后对应两份候选。证据：research/avd/README.zh-CN.md、SELECTOR.zh-CN.md。
- m1n1新源码仍为外部参考。证据：P/notes/community-materials-20261209/README.zh-CN.md。
- 本轮咨询Claude三次，采纳本地服务/IPC优先和下一步qsort；其静态推定真实寄存器和PC=0无效的意见未采纳。
- WSL使用Codex-AppleResearch/researcher，保留Docker和已有环境。

## 当前假设与下一个实验
- AVD：selector已完成；需要实际mapped-base+0x1100000的u32，特定分支另需accessor的X25返回，随后选定目标固件。
- XNU：当前停止点为qsort84e57b0和trace841b92c，后续用公开源码对照继续阶段调用链。
- SPTM：后续优先非空callback；SYS/PAC硬件语义保留明确接口。
- ANE：后续沿真实IPC命令扩展状态；首索引字段含义待命名。

## 待办
- 下一轮先补qsort84e57b0，以公开实现对照目标差异；旧模型依赖继续作为本地输入，尚未整体迁入仓库。
- 检查仅覆盖新增行为，已有有效结果直接复用。
- 完整启动、真实架构操作、跨monitor调用、SEP明文与完整驱动仍待完成。
