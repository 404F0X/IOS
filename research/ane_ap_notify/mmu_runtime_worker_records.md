# 9EC3C 状态通知与 record 发送

`runtime_worker_records_reference` 从当前 Bus 的 callback 参数执行 9EC3C。它按原过滤条件识别进入状态 21hex 的通知，遍历 DA248 派生的 10 个 50hex-byte record，按 9EDB0 的真实类型分支读取模板、计算应发送内容，然后进入 A1ECC。

A1ECC 真实获取 50AD00 的递归锁、更新递归深度并获取 DA160 mutex。本次 DA108 通道为空，因此原 A2034 路径返回 `80000007`，随后释放 mutex 和递归锁。该返回由通道读取分支产生。LSE CAS 的读取和条件写入均经过当前 mapper_bus，并保留原 PC。

9ECBC 后的日志直接执行 A229C/A22C0 的空通道分支，包括 canary、DA160 mutex 和返回时的校验。系统 feature bits 产生两次额外发送与四次额外日志。最后 A0224 通过当前 50AE20 指向的真实堆分配 40 字节、写入 callback 数据，并在 DA0E8 锁保护下追加到 DA068 registry。allocator 复用 `mmu_runtime_heap.c` 的边界标记及空闲块选择/拆分算法；堆字节和分配地址均由当前 Bus 产生。

本次验证范围为原函数 ABI，普通 callee 栈暂存保存在 C 局部对象中。比较时只排除当前线程对象 `+38/+40` 声明的 2048 字节栈；其余全部 6,416,048 字节 RAM、全部有序非栈读取/写入、返回值/地址、架构状态和 Device 端口均比较。

原词 target 已先保存：`../../ane-mmu-runtime-worker/actual-worker-code-9ec3c.json.gz` 在 A229C 缺代码处暂停；`actual-worker-code-a229c.json.gz` 从同 Frame 无新增输入续接到真实 A4084 返回。本次 C 一次消费两段连续 scope 的初始 Bus，未执行旧 worker 段。

`../../ane-mmu-runtime-worker-records/checks.json`：PASS；3155 条实际原指令对应的完整函数行为；10 个 record、12 次真实空通道发送失败、6 次日志、1 次堆分配，实际新节点 D8908；430 次标量读、107 次写全部匹配，返回 W0=0 / PC=A4084。C 验证 guest、Unicorn、旧 ABI、新增 RAM/寄存器输入均为 0。

尚未恢复的分支为 DA108 非空时的传输内容生成及日志查找；这些路径保留准确原 PC 严格停止。当前任务使用的全部真实分支已贯通。
