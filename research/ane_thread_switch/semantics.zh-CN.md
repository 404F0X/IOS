# ANE 实际线程选择、空 ready 分支和最近 worker 生产者

从已保存 `runs/ane-exception/checkpoint.json` 的 PC947ec 恢复同一个
Frame/Bus/EL1 状态，新增 **481 条目标指令**，复用原4020条；两个新增行为案例通过。
本轮假设是：ready mask为0且当前sender状态为3时，真实selector选择空表分支，
恢复原sender寄存器，barrier保持排队等待；若出现worker切换、队列读取或reply写入则排除此假设。

`check.py` 主案例从完整提升的947ec..94920函数入口执行，先锁50ac34并运行真实
accounting入口/出口；在94848执行CBZ X10，转948c4，产生返回值0，清50ac28，
经真实解锁及RET返回92c80。随后执行92c80..92d60的实际恢复代码，恢复全部
GPR/SIMD、SP_EL0、ELR/SPSR/FP寄存器。当前PC **92d60 ERET**；ELR=9b768，
SP_EL0=304ce0、SP_EL1=eba70、SPSR=80000084。ERET尚待架构实现。

本轮保留的目标状态：current thread=310000，thread+2a=3；ready mask/count=0；
队列read/write index=0/1，reply仍以sender310000为owner，barrier dispatch-5保持等待。
没有把独立ready生产者案例接进主线。

## 真实目标生产与显式输入

accounting完整A4ba8..A4ea8、A4f24和相关保存/恢复/trace helpers已提升；实际目标
feature word B0380=3e。主案例新增输入为：accounting nesting/mode/stat对象初态为0，
trace enable两个字节为0，sender+a8→3a0000及其64字节对象初态，CNTPCT_EL0有限样本123450。
timer对象D9d08使用固件__DATA的boot字节，vptrCDAA0+18实际指向94644；
其算法为 `CNTPCT + (byte5c ? -qword38 : qword38)`。boot字段是明确初态假设，
没有来自当前硬件的clock/offset观测。真实accounting指令产生mode0→2→1、
active对象50ab18→3a0000和timestamp/counter写入。

附加案例执行完整 **9b66c..9b6b4** ready插入函数：显式thread=3b0000、priority=5，
原空list及mask/count由目标指令变为双向链接、mask20/count1。这里的thread对象由有限fixture提供；
它没有worker保存context，也没有被放进连续SET2链。

## 最近实际 worker 构造链

原始词和解码保存在 `runs/ane-thread-switch/producer-evidence.json`，静态生产者未计入481词。

- 23abc调用38268：X1=manager+18，X2来自manager+90，X3来自caller X20，X4=23c84，X5=manager，W6=1；X0来自caller X24指向的对象。
- 3837c将stack-word参数乘4，传给383a0；385f0..38640以X1=38738、X2=wrapper调用9b224；返回thread写wrapper+48，返回wrapper写manager+108。
- 9b224先请求9f6f4(align8,sizeb0)，接着清thread并分配348字节context。
  9b384写初始X0/X1，9b3bc写SPSR，9b3c0写初始SP/ELR9c254；9c25c的BLR X1进入38738。
- 38738产生worker事件对象，最后经wrapper+58进入manager callback23c84。
  9b530检查thread+2a，9b540调用已可执行的9b66c发布ready链接。

下一具体缺口是上述manager worker的实际constructor调用、heap/stack/context和wrapper对象。
主线只消费现有blocked-sender现场，尚未完成该worker构造、barrier消费与signal。

## 运行

使用现有WSL/Python/cc，P指外部artifact根目录；只运行本轮新增案例。

```sh
python -B research/ane_thread_switch/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-exception/map --output runs/ane-thread-switch/map
python -B research/ane_thread_switch/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-thread-switch
python -B research/ane_thread_switch/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-exception/checkpoint.json --artifact-root "$P" --map-directory runs/ane-thread-switch/map --output runs/ane-thread-switch
```

`checks.json`保存访问序列/显式输入/三个观察点，`checkpoint.json`保存完整RAM、
Frame、banked SP及架构状态；未知指令、未映射字段或未提供架构输入仍保留准确PC停止。
