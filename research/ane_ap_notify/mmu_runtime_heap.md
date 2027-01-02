# 同一reset现场的首个堆区间与配置分配

`mmu_runtime_heap.py` 从已通过检查的 `mmu_runtime_unmap` 暂停现场继续，
保持原调用栈、页表、架构bank和allocator锁。原入口是
`936a8 STR X1,[X3],#8`，不是新的独立malloc调用。

## 存储来源

原 `9f388/9f390` 的ADR给出 `[d8900,d9900)`；它与目标Mach-O的
`__DATA,_rtk_heap` 完全对应：地址 `d8900`、长度4096、fileoff `dc900`，
所在segment可读写。本机原页表也允许整个区间写入。

`--raw-rtk-heap` 为该精确范围提供明确的CC软件backing。本次新增4096B，
没有预先可保留的heap字节；宿主提供的零字节数为0。原待执行Frame、寄存器和
架构状态在admission前后相同，原生缺backing现场保存在父目录。
这属于已声明loader存储的软件分支，尚无真实设备loader分配观测。

## 实际执行与状态

保存结果在 `Q/ane-mmu-runtime-heap/`。四段原指令数为66、39、287、10，
共402条；新增绑定只补实际遇到的代码及已知allocator范围，没有重放父前缀。
原函数依次完成32B尾哨兵清零、区间注册、边界标签和空闲链操作、首用返回、
配置对象malloc及锁释放，实际返回 `7b84`，尚未执行配置构造函数。

| 状态 | 由原函数产生的值 |
|---|---|
| heap对象 / 全局指针 | `50ad40` / `[50ae20]=50ad40` |
| 首extent / 数量 / 总长 | `d8900,1000` / 1 / `1000` |
| 空闲链头 | `[50add0]=d8900` |
| 空闲块header / footer | `[d8900]=d31` / `[d9628]=d30` |
| malloc请求 / 内部块长 | `2a8` / `2b0` |
| 已分配块header / 用户地址 | `[d9630]=2b2` / **`d9638`** |
| 尾哨兵 / mutex | `[d98e0]=0` / `[50ac70]=0` |
| 构造入口 | PC=`7b84`, X0=`d9638`, error=0 |

指针来自本机真实allocator；没有分配返回服务、外部receiver或旧对象RAM。
AT、TLBI、MMU和CPU软件profile直接沿用父现场，没有新增架构输入。

## 独立实现与检查

`mmu_runtime_heap.c/.h` 实现当前真实路径的边界标签allocator：相邻空闲块合并、
按大小插入、链表与footer一致性检查、从块高端分割、原互斥锁重入和释放。
接口读取初始31GPR/栈与RAM，通过read/write/backed回调生产状态，
`allocation_size` 表示原请求大小。未支持的竞争锁和其他初始化路径严格停止。

`mmu_runtime_heap_check.py` 消费已保存target：Unicorn比较四段完整GPR/SIMD/
SP/PC/NZCV、全部自身RAM、写序列及架构/domain；独立C比较完整非stack RAM
和全部23次有序非stack写。结果为
`PASS_SAME_RESET_HEAP_REGISTRATION_AND_CONFIGURATION_ALLOCATION`。

第三段Unicorn的失败CAS分类hook额外探测一次页表，host walk计数为1388、
Native为1387。原机器架构状态、fetch和提交写序列相同；从已保存PC trace精确
核算额外probe=1，不将该宿主探测冒充guest访存。其余三段walk计数一致。
前两段已通过oracle未重跑；修正第三段诊断比较后继续检查剩余段。

首次生成新增目标：

```sh
python -B research/ane_ap_notify/mmu_runtime_heap.py --raw-rtk-heap
```

仅在保存现场实际缺代码、补充对应原字后使用 `--resume`。
已有结果直接读取；检查器缓存各段Unicorn结果。下一个同Bus消费者从
`restore_checkpoint(payload,artifact_root,Q/ane-mmu-runtime-heap)` 的 `7b84` 继续。
