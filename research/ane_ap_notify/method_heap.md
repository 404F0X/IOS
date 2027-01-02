# 同一固件服务 Bus 的真实双堆与分配器

从 `Q/ane-semaphore-pool/checkpoint.json` 恢复。原 class/region caller 已经
解锁并返回 `8570c`；此前有限服务分配的对象保留各自来源。本组件安装此前
尚缺的两个 heap，不重建 mutex/semaphore 池，不导入其他 Bus 的 RAM。

完整执行目标 `93db8` boot-region helper。明确的软件调用输入为
`78000000+180000` 可写 CC region；原代码选择前 512KiB 注册 runtime heap，
其余 1MiB 注册 method heap。真实发布：

- `50ae20 -> 50ad40`：runtime heap，另有目标静态 4KiB region。
- `93e78` 写 `50a408 -> 50a460`：method heap。
- 完整 helper 返回 0；其末段真实执行一次 4B 预留分配。
- 随后两次真正的 `940b4` 请求 88B/32B，经实际 mutex、搜索与分割返回
  `7817ff68/7817ff40`，块大小 96B/40B。没有 allocation-return 服务。

新增 **1546 条原指令 PASS**，寄存器、完整 RAM、有序写与原字 Unicorn
一致。独立 `method_heap.c` 用 region 边界和高地址分割算法比较预留块及
两个实际返回值、块头、剩余 free header。父级 semaphore/线程/resource
构造没有重跑，父级所有有效 RAM 字节保持原值。

保留原生 `9f328 -> d9cb0` guard 缺失 Frame，然后显式使用 LAB guard。
runtime first-use mutex/NULL heap，以及实际 `9bae8` 读取后补充的 method
mutex 静态 owner0，均为新 cold component ABI。原生熵与真实 boot region
ownership 仍缺失。编译器共享 epilogue 按目标直接分支可达块绑定。

`restore_checkpoint(payload, artifact_root, directory)` 返回
`(saved,bus,arch,frame,engine)`，Frame 仍是原 `8570c` caller，后续消费者
可直接使用已经生产的真实分配器。结果与恢复证据在
`Q/ane-method-heap/{checks,restore-check}.json`。

恢复包保存 map 的 C/头文件及原字，不保存宿主 `.so`。换环境时可在各
所需 `map/` 下执行 `gcc -shared -fPIC -O0 map.c -o map.so` 再调用恢复接口；
重新编译不会执行 guest。
