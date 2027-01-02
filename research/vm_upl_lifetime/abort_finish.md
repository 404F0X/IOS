# UPL 页处理到 empty / activity-end 收尾

`abort_finish.c` 恢复目标 `81003BC..810050C` 的占用检查、empty 发布与
对象活动引用收尾，并通过 `upl_abort_finish_reference` 直接调用已有
`81000F0` 页处理算法。公开依据是 XNU10063.141.1
`osfmk/vm/vm_pageout.c:8658`；原字来自 21G93 /10063.142.1~1，
继续使用已确认的 21G101 相同代码绑定。

原代码实际支持三种占用判断：device UPL 视为空；lite UPL 按调整后的
16KiB 范围扫描完整 bitmap 字；普通 UPL 解码对象 memq 的压缩指针后与
队列自身比较。高位索引形式实际读取 `79D68F8` 基址并乘以48。
bitmap 最后一个字中的范围外位也参与本段占用判断，按目标原代码保留。

空 UPL 按自身 notify 位或 vector 标志写 empty=1。map object 与 shadow
相同且不是 kernel object 时，原 `81004B0` 真正递减 activity；最后一个
activity 与 paging 都归零时处理 waiter，再实际调用 vm_object_collapse。
非空或其他对象路径进入原 VM 对象解锁接口。未知 collapse、解锁、wakeup
均保留真实参数，不能作为成功服务跳过。activity=0 的断言入口 `81006A8`
和下一页查找 `8100048` 是明确未实现边界；整个 abort 尚未返回。

## 新原字与 C

`Q/upl-abort-finish/checks.json` 的19个内部入口 ABI通过，实际新增531条
退休原词。覆盖 device、bitmap 首/后字与零长度、普通/索引压缩队列、
notify/vector/kernel 分支、activity 的普通/最后waiter/下溢，以及缺存储。
完整声明 RAM、所有有序读写、严格停点和真实 pending ABI均与独立 C一致。
原目标另存全部GPR/SP/NZCV/SIMD；C以函数内部入口 ABI比较。

其中两条单页组合最初精确停在 `810016C` 的缺 pageability 表处。原现场
保留；`pageability/` 另列两组显式 class2-pageable 软件 ABI，沿用上一批
`abort_range` 的同一参数契约，不把它当原生初始化输出。此前31条退休
前缀各复用一次，新增字节与成功读集无交集，原字重跑为0。

这两组新增79条原词/C通过：

- overwrite 页实际清 busy、经过单页循环结束，随后判断 packed self-queue
  为空、发布 empty=1、递减 activity，再到真实 collapse `80E8418`；
- 还有下一页时准确停在 `8100048`，不会伪造查页结果。

两批共21个 ABI、610条新退休原词。页、bitmap、对象、classification 与
锁状态仍是明确内部入口输入；原生页/zone/对象锁库存未由这些输入产生。
typed allocation、collapse、解锁、wakeup 成功服务均为0。

## 实际 final-work flush 连接

`abort_delayed.c` 的 `upl_abort_delayed_reference` 在同一初始 Bus 执行
页错误策略、work record 入队、最后一页 flush，再直接进入真实
`vm_page_do_delayed_work@811097C`。复用73条原caller词，新增13退休词
及一次未退休 MRS fetch，与首次完整组合C一致；没有添加任何输入。
结果见 `Q/upl-abort-finish/delayed/checks.json`。

真实停止为 `81109B0 MRS TPIDR_EL1 / D538D093`，未提供当前AP thread；
队列锁及后继activate/free状态继续依赖它。原mask308与page指针由当前
caller实际写入并被callee消费。C只按ABI省略callee私有栈保存；原目标
保留全部栈与Frame，比较完整非私有RAM和有序访问。

初始续接误用了 fetch-unmapped 的 before-Frame（它仍停在 caller BL）；
原输入/target和第一次正确C结果均保留。修正版本使用已保存的实际callee
Frame，文件名带 `callee-frame`；只运行这段新原字，C与旧caller未重跑。
数据fault的before-Frame仍用于pageability续接，严格区分两类停点。

只在实现或输入变化时运行新scope：

```sh
python -B research/vm_upl_lifetime/abort_finish_check.py
python -B research/vm_upl_lifetime/abort_finish_check.py --pageability-inputs --output ../../upl-abort-finish/pageability
python -B research/vm_upl_lifetime/abort_delayed_check.py
```
