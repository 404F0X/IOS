# Request continuation after93e0c

从 `Q/sptm-request-caller/shared-peripheral-checkpoint.json` 原样恢复同一RAM与
Frame；外围kind8记录的计数保持实际结果2。新增绑定 `93e0c..93e64` 的22词，
执行到首个新输入缺口后立即停止。

`93e0c DSB ISHST` 复用 `research/sptm/ordered_arch.py` 的
`CompletionMemory` 和 `OrderedArch.barrier`。屏障函数的原代码保持一致，仅将
确切PC常量绑定为目标93e0c；实际调用传递93e0c。完成域保留原OrderedMemory、
backing字典及串行domain，纳入保存历史中12次write和1次atomic的成功完成事件。
它验证相同Frame、相同domain、显式synchronous-return契约、pending stores为空、
unresolved为空，然后发布真正的completed-barrier事件。

新增明确函数ABI是：该有限软件组件的历史访问均已同步返回，异步操作列表为空。
这份域契约和全部13条历史完成凭据写入 `source.json`；native设备完成状态仍缺失。
原缺域现场保存在原caller checkpoint，本分支没有向它写回状态。

## 实际结果

`Q/sptm-request-finish/checks.json`：**1个新输入、2条退休原字，PASS**。

- 真实DSB完成事件序号160，覆盖此前序号159及之前的13次store/RMW完成。
- 原字DSB和NOP退休；下一条 **`93e14 LDR X8,[B+594e0]`** 缺8字节
  主物理区间metadata数组基址，完整Frame保存在这条指令。
- 全部RAM保持原值，metadata计数保持2。映射/TLBI尚未执行。
- 原始Unicorn核对完整Frame、RAM、有序数据访问；独立 `request_finish.c`
  核对完成域条件、历史操作序号、屏障发布顺序和首个缺失读取。
- 原caller的3例和配对函数的7例均未重跑。

运行：

```sh
python -B -m research.sptm_request_continuation.request_finish \
  --payload "$SPTM_PAYLOAD" \
  --parent-checkpoint "$RESULT_ROOT/sptm-request-caller/shared-peripheral-checkpoint.json" \
  --output "$RESULT_ROOT/sptm-request-finish"
```

`restore(...)` 接收原93e0c暂停现场和显式completion_scope/contract；
`restore_saved(checkpoint,words)` 恢复本次93e14现场及既有完成域库存、read fault、
PAC上下文和完整事件，无需重新接纳scope。`execute(route)` 从当前PC续跑。
`checkpoint.json` 和先保存的 `target.json` 均可供后续读取。

最短下一依赖是 **`B+594e0` 的8字节真实metadata数组基址**。
其后的 `93e1c` 还会读取当前映射context，`93e58→86c4c` 才进入实际TLBI函数；
上游93c60入口前驱以及该context的原生来源继续待接。
