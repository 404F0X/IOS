# UPL mutex、delayed-work context 清理与真实返回

`abort_return.c` 绑定21G93 /10063.142.1~1 的 `810050C..810065C`，
公开源码对应 XNU10063.141.1 `vm_pageout.c:8695..8726`，
`vm_page_delayed_work_finish_ctx` 对应5706..5713。目标原字及完整Frame
保存在 `Q/upl-abort-return/`，与已确认21G101相同代码绑定。

`upl_abort_return_reference` 支持真实 post-object-unlock 入口810050C、
early/error cleanup 810054C/81005D4/8100608，以及已解UPL锁入口810056C。
普通UPL使用SP+20保存的thread及thread+4A0 owner token，以原CASL释放
UPL+8 mutex；慢路径严格先读取SP+18 cleanup，再重新读取SP+20并调用
802CA00。error路径保留返回5、普通路径返回0，post-unlock ABI保留X19。

向量UPL读取empty、恢复循环变量；empty恰为1时实际调用80FFC30
`vector_upl_set_subupl(vector,upl,0)`，随后还需80F96A8 deallocate；
其他值直接返回80FFEAC外层处理循环。两callee都保持真实pending，默认
没有成功服务。cleanup非空时真实清cleanup+200 delayed_owner，再用
SP+50 work与7AD7D60 zone调用808D6A0 zfree；释放未完成时不宣称返回。
正常无context分支从原保存栈恢复并返回，PAC继续使用已有opaque ABI。

## 原字与独立C

15个明确内部ABI共197条退休原词与独立C通过：普通快速/慢速解锁、
context释放、vector非空/非布尔empty/空交付、缺empty/thread/lock、
早期vector成功/失败、range错误普通/vector/慢速和post-unlock错误返回。
比较全部声明RAM、完整有序读写、严格故障、真实pending参数及返回值/SP；
原target另存完整31GPR/SP/NZCV/SIMD。当前thread、锁owner、context与
保存栈均为内部ABI参数，未由这些测试生成原生库存。

原字CASL oracle明确选择Unicorn MAX，C明确选择serialized single-PE
profile1；没有物理CPU或并发保证的推断。MAX在失败CASL时也发出写回
原值的bus事务，本profile逐项保留该观察。默认profile0在原CAS PC严格
停，未供应原子接口时不会改变lock。

首轮默认Unicorn CPU在CASL报异常，input/source与诊断保留；MAX随后
执行新原字。初次C有两例遗漏失败CASL的原值写回，保存在checks-C.json；
修正仅重算两例C，其余13条C路径及全部原字结果直接复用。最新结果为
`checks.json` / `checks-C-cas-writeback.json`，没有重跑旧通过用例。

## 同Bus连接

`abort_cleanup.c` 的 `upl_abort_cleanup_reference` 从相同初始输入运行
occupancy/activity、真实VM object rwlock解锁（一或两次），再直接进入
上述UPL cleanup。续接变量来自算法输出及算法已经发出的empty-pointer
读取；不读取target完成状态，也不额外读取guest RAM来凑寄存器。

`Q/upl-abort-return/combined/checks.json` 两个已有软件锁ABI的完整组合C
首跑通过，复用57/117条此前原词，仅新增8条退休原词/两次fault fetch，
输入新增0。它们实际抵达81005B8，对缺少保存thread的CC地址读取失败；
原非栈RAM、有序访存与严格停点一致。原来未带thread的caller内部ABI
仍未生产SP+20/current thread，整体abort函数未从该组合返回。

只有实现或输入改变时运行：

```sh
python -B research/vm_upl_lifetime/abort_return_check.py
python -B research/vm_upl_lifetime/abort_cleanup_check.py
```

## page / collapse / unlock 完整新连接

`collapse_cleanup.c` 的 `upl_collapse_cleanup_reference` 在同一初始Bus
从页处理入口81000F0出发，调用已有页策略和occupancy/activity，再将真实
80E8418调用交给 `upl_object_collapse_reference`；成功返回才继续真实
object unlock和UPL cleanup。C只消费自身算法与Bus，不从保存target读取
完成字段。`Q/upl-abort-return/collapse-combined/checks.json` 两组首次
完整组合通过，全部非私有RAM、有序访存和strict一致。

原pageability ABI不变时，从已有101条原词的完整状态精确停80E8448，
缺ABE9DB0诊断计数器，没有新增输入，也没有重跑原字。
另列明确的counter storage零、NULL shadow、shared lock2软件ABI；
旧caller和NULL-shadow collapse共121词的每次成功读逐项保持一致，应用
其实际写入后，只新增43条原词。该路径从overwrite页清busy到empty=1、
activity递减、真实collapse返回81004F4，随后实际rwlock2→1，再进入
UPL mutex清理；最终81005B8仍缺SP+20保存thread所指的字段。软件替代
不被当作native object/lock/thread库存。原失败计数器现场完整保留。

新增scope或实现改变时运行：
`python -B research/vm_upl_lifetime/collapse_cleanup_check.py`。
