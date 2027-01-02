# UPL abort 入口、页错误状态与 delayed-work 发布

`abort_range.c` 接入目标 `upl_abort_range@FFFFFE00080FFD54` 的入口依赖，
并恢复 `81000F0` 开始的单页处理与 delayed-work 入队。公开源码是 XNU
`10063.141.1/osfmk/vm/vm_pageout.c:8330`，标志和工作结构见
`osfmk/mach/memory_object_types.h:567` 与 `osfmk/vm/vm_page.h:1865`。
目标代码来自 21G93 的 `10063.142.1~1`，沿用已确认的 21G101 代码绑定。

`upl_error_abort_reference` 从最初 Bus 实际执行上批错误完成 caller，再
直接调用本 Bus 的真实 abort 入口；context 错误、empty 输出和后继依赖
均在同一内存中保留。wired 且没有 DUMP_PAGES 时实际尾转
`upl_commit_range`，flags 为 `UPL_COMMIT_FREE_ABSENT=200`。
其他路径真实读取 delayed-work limit，再以 view `7AD7D60`、flags5 调
`80275FC`。未知 limit/typed 库存不会被成功分配返回替代。

`upl_abort_range_reference` 另接受明确的页处理内部入口 ABI：
X19=target offset，X20=当前 work，X21=shadow object，X23=needed，
X25=UPL，X26=work count，X27=page，SP+50/+58/+5C=work起点/limit/error。
它执行以下真实写入：

- absent 页按 restart、unavailable、error 的原优先级更新状态；
- clustered 且 unneeded 的页转为释放，overwriting 页请求 unwire；
- 普通页处理 laundry、access blocked、reference 和可分页队列；
- 写入 work mask/page 指针，必要时设置 busy，增加 work count；
- 到达工作上限时保留真实 `vm_page_do_delayed_work@811097C` 参数；
- clear-busy／waiter 分支真实清位，再进入 `thread_wakeup@8047C54`。

单页组件的正常边界是原下一页循环头 `810003C`；这里不会声称整个 abort
已经返回。DUMP 的 pmap、真实页查找、对象锁、工作区分配及多页外循环仍需连接。
部分下游分支在 C 中保留严格边界；本批没有提供任何成功 callee 服务。

## 新执行结果

`Q/upl-abort-range/checks.json`：**24 个新 ABI，953 条新退休原指令，
1,048 条累计保全原词，与独立 C 一致**。四个 caller→abort 组合复用上批
95 条原词；输入差异均未被其成功读集消费，证明保存于各 prefix-proof。
旧通过前缀执行次数为 0。其余为两条入口 ABI 和 18 条页处理内部入口 ABI。

比较覆盖全部声明的非私有 RAM、逐次有序读写、真实 pending 参数/返回PC、
严格缺失地址/宽度，以及页边界的 offset/work/count。原目标保存完整 Frame、
栈和指令流；C 按函数片段 ABI 比较，不要求私有 prologue 栈保存一致。
caller 返回 PAC 按已有 opaque 软件 ABI 处理，未声明原生密钥或认证结果。

| 实际路径 | 结果 |
| --- | --- |
| 错误 caller→wired abort | 尾转 `80FE5B0`，真实 LR 保持原 caller 返回地址 |
| DUMP／普通 abort 缺 limit | 停 `80FFDEC`；context 与 empty 写入保留 |
| 明确 limit32 的独立 ABI | 实际到 `80275FC`，无 allocation return |
| null UPL／缺 empty | 返回4／精确 fault `80FFD7C` |
| absent 与普通页更新 | 实际改页位及队列后到下一页边界，或到 delayed-work callee |
| waiter／DUMP 缺页库存 | 清位后到 `8047C54`／精确停 `8100264` |

页、work、队列分类字节与 limit 是独立软件内部入口参数；它们尚未由原
native 页库存生产。明确 limit32 也单独标为软件 ABI。原 active VM、UPL
释放以及页库存缺口继续保留，没有跨 Bus 搬运对象或分配结果。

第一轮比较只在 missing-empty 上遇到 Unicorn 对同一故障 STR 发出两次 hook；
原 target 和第一次 C 输出均保留。receipt 仅归并相同 PC、地址、宽度的重复
write/unmapped hook，期间无指令退休。随后比较继续消费已存结果；没有重跑
这些 target 或 C。尾分支的 pending PC 以最后一条实际 B 指令绑定，原 helper
按 LR-4 记录的通用 pending 也保留在原文件。

原严格执行器新增可选 `initial_nzcv`／`initial_q`，以恢复已存 caller Frame
的状态；未指定时行为不变。新 suffix 从原 GPR/SP/NZCV/SIMD 继续。

只在实现或输入变化时运行：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/vm_upl_lifetime/abort_range_check.py
```
