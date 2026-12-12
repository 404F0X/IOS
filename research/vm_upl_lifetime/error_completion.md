# cluster_iodone 的 UPL 错误发布与完成策略

`error_completion.c` 恢复目标内核 `cluster_iodone` 的内部片段
`FFFFFE000818F780..818F8B4`。函数身份来自唯一字符串
`ubc_upl_map_range returned error` 的原始 ADRP/ADD 引用与
LC_FUNCTION_STARTS 边界 `818F320..818F9B4`，不是把邻接函数猜作符号。
目标为 21G93 / `10063.142.1~1`，21G101 的相同代码绑定复用现有比较结果。

公开源码依据是 XNU `10063.141.1` 的
`bsd/vfs/vfs_cluster.c:722` 的 `cluster_ioerror`、`:764` 的
`cluster_iodone`，以及 `osfmk/vm/vm_pageout.c:11019` 的
`upl_set_iodone_error`。后者在目标 caller 内联：真实 `818F7A0`
读取 `upl+50`，`818F7A8` 向非空 context 的 `+10` 写入最新 32 位错误。
新输入的旧错误为 37；真实写入覆盖它。上下文为空则跳过写入。

本 API 接受明确的 caller 寄存器和同 Bus 的 SP/UPL/context/vnode/buf，
实际计算 16KiB 对齐范围、commit/abort flags，以及真实 buffer 的
错误位、错误码和 residual。callee 通过既有 invoke 接口暴露真实目标、
有效参数和返回 PC；未实现的 VM/buffer 函数严格保留 pending。
成功 commit 后无 real-buffer 的分支重入 `818F53C`，保留这个 caller
边界。`completed` 只表示到达 `818F8B4` 的原 epilogue 前边界。

`Q/upl-error-completion/checks.json` 保存 11 个新内部入口 ABI、
231 条退休原指令与独立 C 的首跑一致结果。核对全部声明 RAM、
有序读写、真实 pending 参数、严格停点和已到达组件边界的返回值。
原始目标另存完整寄存器 Frame；C 按函数片段 ABI 比较，不声称逐条 CPU 等价。

| 新行为 | 原始结果 |
| --- | --- |
| cached write / ordinary read / pagein | abort flags `28` / `38` / `2C` |
| ENXIO 普通 write / swap vnode | abort flags `38` / `28`，实际读取 vnode 标志 |
| physical + cache | commit flags `11`，进入 `upl_commit_range@80FE5B0` |
| 成功 physical aged read | flags `D`，进入 `ubc_upl_commit_range@84B03DC` |
| 空 context / 缺 context 错误槽 | 跳过写入 / 精确停 `818F7A8`，保留前序读取 |
| real-buffer error | 真实写 flags/error/resid，再到 `buf_biodone@81837A4` |

这是显式内部入口软件 ABI，未接入原 native I/O ancestor。
成功 VM/allocator 服务为 0；旧 VM/ANE 检查重跑为 0。
下一依赖是同 Bus 的真实 commit/abort 与 page/zone 库存，不能以成功回调替代。

仅输入或实现变化时，在现有 WSL 环境运行：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/vm_upl_lifetime/error_completion_check.py
```
