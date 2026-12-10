# SET2 连续接收至真实排队、线程阻塞

本轮验证：24570 的 barrier 先排队内部 dispatch -5 并等待应答，controller 才能继续执行40784及1a72c转换。新增单例从3e280进入，只有一次执行器调用，在同一 Frame/Bus 上连续执行到实际 scheduler 入口9b6c0，PASS。

## 新增目标代码

新增提升668条目标指令，复用已通过的3170条映射。主要完整小函数/本地服务是24570..24648 barrier、23dec..23f74发送方法、9c040..9c150线程查询、9bf28..9bf84线程registry查找、94660/946c4中断临界区、968a4..96900锁包装、9108..916c阻塞发送、9a690..9a7a4队列生产、9a97c..9aaac事件signal、9ab1c..9abfc事件wait、9abfc..9ac74线程阻塞及9ba40..9baa8就绪链移除。全部范围及真实字节位于 `runs/ane-set2-queue/map/source-receipt.json`；没有另造执行器。

## 线程与队列的明确输入

新增案例的controller、SET2 packet、mapper aperture承接上一轮的有限输入，packet opcode2a作为原始运输交付输入。通知字节保持未绑定且没有被解引用。

`manager+108=1` 表示启用；manager+68提供四格指针队列，+78提供初始未signalled的reply event，+e8最初为0。manager+110序号最初为7。queue+0=capacity4、+8=element size8、+10=read index0、+14=write index0、+18=cell storage；+20/+28为初始0的内联事件，+30为0。

当前线程来源是目标读取的global D9E28，显式指向thread310000；thread+10的registry index为1。目标9bf28在真实临界区内读取global50ae18的容量2和50ae10的registry数组，实际返回registry[1]=thread310000。9c040 mode0经目标跳表把该指针写到调用者输出槽，23eec随后真实产生manager+e8，未直接给它填最终owner。

明确提供当前线程priority3及只有该线程的完整就绪链：thread.prev=0、thread.next=priority链头，链头first/tail均指向thread，ready mask=8、ready count=1。reply event初值为0，检查没有预置完成token。DAIF初始值80为显式架构输入；只为目标9466c的MRS DAIF和94670的MSR DAIFSet,#2提供精确状态操作，其他架构操作保持缺失边界。

## 实际目标状态变化

连续调用链是 `3e280→case2a→两次2c128映射→24570→23dec→9c040/9bf28→9108→9a690/9a6e0→9a97c→9ab1c→9abfc→9ba40→9b6b4→9b6c0`。

24570用真实指令生成header04000704及dispatch -5，manager序号7→8。排队节点304e08来自barrier的实际栈，消息头位于304e10；9108把reply event地址写入节点首项。9a6e0使用真实CAS预留cell、真实936d0复制8字节节点指针，再写有效标志，队列write index0→1。queue+20/+28的两个signal实际CAS成1。

9ab1c对初始0的reply event执行CAS(expected1,desired0)，真实观察到0，进入等待路径；目标写入当前线程指针310000。9abfc把栈上wait descriptor地址304d40写到thread+18，descriptor内容是reply event342000和0，并把thread+2a写为3。9ba40实际移除当前线程的就绪链节点，ready mask/count均变0；9b6b4实际释放临界区锁，registry锁与scheduler锁最终均为0。原始SET2 packet和controller保存栈保持在同一Bus上。

## 准确停止

停止PC=9b6c0，LR=9ac44，SP=304d40，X0/X1/X2/W3均为0，DAIF=80。这是线程已发布阻塞状态后的实际scheduler入口，等待队列中barrier被消费并得到reply。barrier还没有返回，因此1a72c转换及dispatch2排队尚未出现在这次连续运行中。上一轮独立写者案例不计为本轮连续路径。

下一步需要实际scheduler/worker的就绪初态、dequeue/delivery及reply signal行为，随后恢复这份保留的等待栈。当前有限就绪集合只有当前线程，阻塞后为空；没有以host回调补worker执行或barrier返回。

## 重现

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_set2_queue/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-set2/map --output runs/ane-set2-queue/map
$PY -B research/ane_set2_queue/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --map-directory runs/ane-set2-queue/map --output runs/ane-set2-queue
```

单例结果、全部输入字段、真实内存访问、4次CAS事件及6次明确DAIF操作见 `runs/ane-set2-queue/checks.json`。
