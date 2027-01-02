# A3BCC回调向量注册与真实realloc增长

实现绑定ANE固件UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`：
`A3BCC..A3C68`注册、`A3C68..A3CC8`容量增长，以及所调用的真实
`9F4E8..9F688` realloc算法。结果来自目标原字和现有边界标签heap/mutex C，
分配地址由本机heap计算，不从目标返回值或写记录取得。

## API与状态

```c
runtime_callback_vector_register(bus, callback, argument, caller_return, &result);
runtime_callback_vector_reserve(bus, vector, requested, caller_return, &result);
```

`mapper_bus`复用现有严格read/write/action接口。单独链接
`mmu_runtime_callback_vector.c`，内部包含原heap算法并将其公开entry改为本TU专名，
可与其他同样复用heap的组件一起链接。没有mapper实现依赖。

`DA1E0`是mutex；`DA1F8`是buffer指针，`DA208`是count，`DA210`是capacity。
reserve参数为`DA1F8`，所以其capacity位于参数`+18`。

- 空callback按原`A576C`返回`0x80000001`。
- 注册真实取得mutex，读取count/capacity，调用reserve(count+2)。
- capacity严格大于requested时直接返回；否则先写capacity=requested+10，
  调用realloc(buffer,new_capacity*16)，发布新buffer并以原memset清新增尾部。
- 旧capacity非零且增长后，把旧最后一个16B保留记录移至新最后一槽，清旧槽。
- 最后真实count+1，在`buffer+(count+1)*16`存callback/argument，释放mutex。

真实realloc包含边界标签分配、已有block足够时拆尾、合并后继空闲block原地增长、
另分配并按原memcpy搬迁、原block释放与合并。memcpy保留forward路径的分块、
对齐和重复尾写顺序；实际增长中原buffer与新buffer不重叠。

单PE串行mutex算法直接复用`mmu_runtime_heap.c`的take/drop_lock；竞争、损坏
标签与缺失字节按原PC严格停止。函数API承诺非栈RAM、有序写、X0/停止位置，
不模拟编译器私有栈。堆桥的非栈writer PC为0，检查器仅允许它对应原heap/mutex
实际store/CAS位置；向量、memcpy和memset的PC逐项匹配。

## 当前真实主线

`Q/ane-mmu-runtime-callback-vector/checks.json`：
`PASS_SAME_RESET_CALLBACK_VECTOR`。

消费父组件已保存的stage19、20；从实际A3BCC入口运行C，严格截到真实返回
`9846C`，不把后继邮箱对象写算进本函数。

- 真实参数：callback=`98530`，argument=`DA460`。
- request=`192`，真实heap计算buffer=`D8E50`，capacity=`12`，count=`1`。
- **全部6,348,464字节非栈RAM**及36条原store/55条规范C写一致。
- 新guest/Unicorn/分配返回服务/callee写回放均0。

`input-target.json.gz`保存输入、原字、原访问及函数返回边界；
`C-observed.json.gz`保存C完整RAM和有序写。一次断言类型修正只消费该保存C结果，
没有重跑C或guest。

## 新增长生命周期

`Q/ane-mmu-runtime-callback-vector/function-abi/checks.json`：
`PASS_CALLBACK_VECTOR_GROWTH_LIFECYCLE`。

新声明的独立函数ABI使用2KiB空闲heap extent、明确owner/guard/mutex字段，
不导入原生RAM。22次真实注册累计**2,801条新原指令**，每次target先保存再比较C：

1. 首分配生成capacity12。
2. 第11次注册使capacity12→22，另分配buffer、真实memcpy旧内容并free旧block；
   非零保留记录`[12345678,abcdef01]`从旧最后槽移到新最后槽。
3. 第21次注册使capacity22→32，真实合并后继空闲block、原地增长并拆尾；
   保留记录再次移到新最后槽。
4. 结束count22/capacity32，buffer=`6005D8`，保留记录完整。

逐次比较完整非栈RAM、规范有序写和返回值；旧主线guest重放0。一次实际缺失
`9A4BC`跳板的函数Frame原样保存，补原4字节后从该Frame接续，未重跑前缀。

运行主线C检查和新ABI分别为：

```text
.venv/bin/python -B research/ane_ap_notify/mmu_runtime_callback_vector_check.py
.venv/bin/python -B research/ane_ap_notify/mmu_runtime_callback_vector_check.py --abi
```

超过1024B清零时的DC ZVA需要显式`CALLBACK_VECTOR_DC_ZVA` action；缺少时停
`93588`。本次实际新增尾部为192/160B，不进入该路径。重叠memcpy的`93828`
路径保持严格边界；realloc产生不同allocation，已验证搬迁不需要该路径。
