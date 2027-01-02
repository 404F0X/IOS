# UPL delayed work on the saved abort Bus

Hypothesis before execution: the saved real abort suffix has produced a16B
work record (page15700000, mask308) and calls vm_page_do_delayed_work811097C.
The next original dependency is the current AP thread before the queue trylock.
Resume the exact saved Frame/SIMD/stack/RAM, without a CPU or lock default.
Then test the same function's explicit8110A1C record-body ABI to restore
mask priority and persistent field writes up to a real pending helper or the
natural8110A10 next-record boundary. These interior cases omit lock acquisition
and do not claim it succeeded. No queue inventory, successful free/pmap/wakeup
result or foreign state may be introduced.

Expected: actual entry stops81109B0 MRS TPIDR_EL1. The existing work mask308
is activate|clear_busy|wakeup, so the interior first attempts the actual
activate helper810B548. Other explicitly changed masks must obey original
wire/unwire/free and queue-operation precedence, update reference/busy/waiter
bits in their exact original order, or retain the actual helper's arguments.
Any differing state/access/fault invalidates the C branch.

Public algorithm: XNU10063.141.1 vm_resident.c:6736..6892 and
vm_page.h:1858..1882. Exact21G93 LC_FUNCTION_STARTS bounds are
811097C..8110E08 (pure Text). Target page queue state is the maskF0000 at+24;
active=A0000, pageout=70000; reference=4000000 at+24, busy/waiter bits0/1 at+2C.
The first queue trylock uses current thread+4A0 as the token and actual CASA
at81109C0 against AB81E08. The saved caller has produced no such thread bank.

`upl_delayed_work_reference` accepts full811097C or record-body8110A1C.
The latter takes live X24=record+8, X22=local_free_q and SP+C=tag. Completed
single-record bodies report reached_record_boundary at8110A10, not whole
function return or lock release. Unknown VM/pmap/free/wakeup calls retain
real call PC/arguments/return PC, and may only be replaced with an actual
same-Bus implementation. Full-entry serialized-CAS behavior requires an
explicit profile1 and actual Bus lock-word backing; strict profile0 is default.

## New original/C results

`Q/upl-delayed-work/checks.json`: `PASS_UPL_DELAYED_WORK_RECORD_DISPATCH`,
19 new inputs,330保全原词/328退休原词。所有输入先保存原target，再执行独立C；
C输出先于断言保存。每例全部6676B声明非私有RAM、有序读写、pending真实参数、
严格PC/地址/宽度及架构/Device一致。原24ABI/953词执行次数为0。

- 精确恢复原811097C Frame后执行14词（退休13），停81109B0，原MRS字
  D538D093，TPIDR_EL1未知；原寄存器/SIMD/调用栈与新prologue栈保存在target。
- 保留原work record不变的post-lock内部ABI执行16词，读取mask308与原页状态，
  到810B548真实activate调用。此处没有宣称取得queue锁或activate已经返回。
- 新mask ABI覆盖throttle→phantom→wire/unwire→free→队列分派原优先级；
  分别严格到80F36AC、80BADA8、810F2B4、810F590、810A688、8108624、
  8109044、810FA80。unwire且free时queueit参数实际为0。
- 原页队列状态已是active/pageout时，activate/remove/move的相应分支真实跳过；
  七例完成单record到8110A10。设置reference优先于clear-reference，busy按原字清除。
- waiter分支真实先清busy、再清waiter，保留两次写入后到8047C54(page,0,0)，
  未给wakeup成功返回。cleaned分支在8110B84缺vm_pages基址79D88E0/8B，
  没有供给物理页号、pmap结果或页数组库存。

这里的record-body ABI直接继承保存的同Bus work/page/UPL及全部RAM；改变项
明确列为新内部函数输入（mask、少量page状态，以及原prologue应保存的tag槽）。
X19在这些边界前不被读取，原调用者opaque值保留，未把它当作有效thread。
这些输入的前置锁获取和工作区生产不会重新执行。它们的8110A10是单record
下一个原指令边界；完整函数的队列解锁/free-list/VM检查尾部仍需真实依赖。

文件保存在输出目录`inputs.json.gz`、每例`*-target.json.gz`及
`C/*-C.json.gz`；`source.json`绑定完整函数和原abort停点。命令：

```text
python -B research/vm_upl_lifetime/delayed_work_check.py --targets-only
python -B research/vm_upl_lifetime/delayed_work_check.py
```

下一步在原UPL Bus生产真实TPIDR_EL1/thread+4A0及page queue锁生命周期，
然后连接实际activate/page队列方法。原pmap/free/wakeup依赖继续严格保留。
