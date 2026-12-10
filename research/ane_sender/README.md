# ANE sender 的真实现场恢复与 barrier 返回

后继命令循环见[COMMAND.md](COMMAND.md)，controller伴随对象和完整server constructor
见[SERVER.md](SERVER.md)。默认容量新案例已完成88030并由3d3cc发布+178，原请求跨registry衔接待接。

新增7条目标指令，复用9090条。新增接入1例及新增原字对照1例均PASS。
输入为已采信的 `runs/ane-manager/checkpoint.json` 和
`runs/ane-exception/checkpoint.json`，不重跑先前 SET2、manager 或 exception 案例。

## 贯通路径

旧 exception 的 TPIDRRO_EL0=360000 指向实际 vector 保存的 sender 现场，
该 checkpoint 的 D9E28 当前线程为310000；manager 完成应答后的 RAM 保留这些现场字节。
恢复输入是这两个已保存身份之间的关联；实际 `9b29c STR X0,[X19,#48]`
将它发布到旧 fixture 为AA的 thread+48。
这里使用9b29c块ABI，原sender constructor及其allocator仍为来源边界。

原 worker 从250f4继续实际等待，进入9b764 SVC；真实selector947ec读取sender的
thread+48，948ac发布TPIDRRO，再由原vector执行寄存器恢复至92d60。
检查全部31个GPR、512B SIMD、SP_EL0、ELR、SPSR及原栈1056B和旧vector保存结果相等。
有界EL1t ERET恢复PC9b768/SP304ce0；原scheduler、wait、queue函数沿保留的调用栈返回，
最终24570 barrier真实返回40784，X0=0。

同一Frame/Bus继续40784，实际装配完整1a72c参数、取得mutex并构造dispatch2，
停在23dec队列入口：X0=manager200000、X1=node304e08、W2=ffffffff、LR1a7f8。
`barrier-return-checkpoint.json`单独保存40784现场；最终`checkpoint.json`保存23dec现场。
没有注入sender返回值，也没有从host修改sender的PC/GPR/stack来跳过等待或barrier。

## 派生manager mutex

旧连续SET2 fixture未提供manager+47e0 mutex，原sender继续后会读取AA。
新增目标14508..14524由真实34a70→3464c从有限上游mutex资源队列取得对象741000，
1451c实际发布到manager+47e0；后续9baa8/CAS实际将owner写成sender310000。
新增输入为一项未占用mutex资源、资源池/队列字段及独立constructor块栈。
没有注入资源API返回值；原机器字与所有访问记录在map receipt和trace中。

独立Unicorn原字对照覆盖新增7词和9b29c，按BL前、BL目标和返回后的块ABI切分；
比较全部GPR、SP/PC及相关对象内存。完整callee由接入案例真实执行。

## 结果与剩余边界

- `runs/ane-sender/checks.json`：新增连续接入PASS，barrier_returned=true、set2_dispatch=2。
- `runs/ane-sender/word-checks.json`：新增原字差分PASS，共4个片段。
- `runs/ane-sender/trace.json`：真实SVC/ERET、访存与停止位置。
- `runs/ane-sender/map/source-receipt.json`：新增7词及原有依赖。

sender thread/context关联是明确恢复输入，尚未执行其完整constructor/allocator。
mutex资源池也是有限上游输入，实际设备身份、AP运输与整体启动上下文仍待连接。
本节sender阶段到23dec排队dispatch2；后续实际worker消费和完整返回见[COMMAND.md](COMMAND.md)，
独立启动默认资源下的完整AneServer构造见[SERVER.md](SERVER.md)。
同一默认生命周期的完整manager、独立barrier与SET2前置条件见[REQUEST.md](REQUEST.md)。

## 重现

在既有WSL环境、仓库根目录运行：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-manager/map --output runs/ane-sender/map
$PY -B research/ane_sender/continue_sender.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-manager/checkpoint.json --exception-checkpoint runs/ane-exception/checkpoint.json --artifact-root "$P" --map-directory runs/ane-sender/map --output runs/ane-sender
$PY -B research/ane_sender/check_words.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --map-directory runs/ane-sender/map --output runs/ane-sender
```
