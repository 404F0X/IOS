# 完整startup记录排序与真实cursor来源

实验假设：目标完整2782个startup record可在同生命周期的cold bootstrap函数ABI
下由真实qsort排序，随后自然进入dispatcher，读取实际静态cursor声明并走到首个
callback之前的真实日志依赖。排序结果不预填，runtime状态不从其他Bus移入。

## 已执行314329条新增原指令

- **314298条**：`8730bb0 kernel_startup_bootstrap`实际计算表地址、count2782、
  width24和签名comparator，完整执行目标`84e57b0 qsort`，经真实tail branch到
  `8730c94`，X0=STARTUP_SUB_LOCKS(3)。
- **31条**：dispatcher从自身全局加载cursor，实际读首record的subsystem=1、
  rank=0，并由`8730cdc`写出phase0，真实调用`805340c kernel_startup_log`。
- 最终在 **`8053434`** 停止，缺 **`logged @K+abc8120`，4字节**。
  首个startup callback尚未调用，cursor的运行期advance尚未执行。

输入来自`Q/typed-thread-inventory/thread-publication.json.gz`，preemption=0。
原allocator Frame仍保存在`paused_policy_frame`，其TPIDR读取尚未执行。
新bootstrap使用独立`840000..848000`栈；旧205/628/458条输入均未重跑。

完整表为 **`K+ac6f258..ac7f728`，2782×24=66768字节**。
所有record从实际21G93镜像产生，func/arg按真实format8重定位，2782个func字段
均使用接收Bus原有软件IA上下文及真实discriminator2abe签名；实际qsort负责移动
完整24字节记录。原始输入、全部重定位与实际排序结果分别保存在
`input-table.bin`、`table-format8.json.gz`、`sorted-table.bin`。

## cursor的确切生产边界

源码`startup.c:213`是静态声明：`startup_entry_cur = startup_entries`。
目标slot **`K+ac15b18`** 的实际unauthenticated format8目标就是表头。
`kernel_startup_bootstrap`本体只执行qsort后尾调用dispatcher，没有初始cursor STR。

本实现让实际`8730cb4 LDR`通过该真实镜像声明首次获得cursor；同时记录其format8
来源。没有向cur填入任意选中的record。排序后实际首次cursor是`K+ac6f258`。
真正的运行期advance writer是 **`8730cf8 STR X22,[X21,#b18]`**，须等待callback
真实返回后才会执行；当前仍保留在首callback之前。

## 检查与恢复接口

两段新增输入均通过Unicorn完整Frame/RAM/有序访问字节检查。独立C执行公开
`startup_entry_cmp`的全2782记录排序，所有排序key与目标相同，并核对全部24字节
record的multiset保持一致。相同key的先后次序由公开comparator留作未指定；原字
oracle对实际顺序逐字节一致。独立C还核对自然dispatch前缀的persistent RAM及
有序访问字节。结果见`checks.json`、`inventory.json`。

最终 **`Q/typed-startup-cursor/checkpoint.json.gz`** 与`policy_startup.restore`
兼容，保留frame/memory/proofs/trace、software_LAB_keys、registers、publications、
paused_policy_frame和startup_cursor元信息。cur已通过真实全局load进入RAM；
接续日志时可直接用`startup_log_runtime.State`恢复，加入其常量provider。

当前logged、early-trace done/index/overflow保持缺失，交由root的首次日志生命周期
API继续。下一步是日志自然返回、实际认证调用首个callback，再由8730cf8推进cursor。

## 旧现场检索

已知`runs/xnu-sk-bootstrap`和`runs/xnu-tunable-tail`在R/P已知运行目录中没有
可恢复的序列化Bus。恢复的旧`check.py`写checks摘要，并依赖重新运行准备链；
它没有保存完整RAM/架构。路径检索结果在`prior-checkpoint-search.json`。
因此本轮使用明确的新完整表cold bootstrap输入，未为恢复旧205现场重跑准备链。

实现为`startup_cursor.py/.c`。qsort仅复用root已绑定的完整代码；未复用五view RAM。
