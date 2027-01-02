# IOLockGroup 真实发布链

实验假设：`IORecursiveLockAlloc` 所缺的 `IOLockGroup@K+aba20b8` 由 `IOLibInit` 调用实际分配及 `lck_grp_init_flags` 后发布。目标应先读取初始化 guard，再进入 typed view `KT_LCK_GRP` 的真实 zone/stats；没有这些运行态字段时保留停止现场。另以独立、明确的 `lck_grp_init_flags` 方法 ABI 检查组存储清零及 refcount 生产，不把该方法 ABI 当成锁组分配返回。

公开来源：XNU10063.141.1 `iokit/Kernel/IOLib.cpp:178..186`、`osfmk/kern/lock_group.c:168..203`。目标 `IOLibInit@K+85ebfb4`：`85ebfe4` 以 view `7ad6f20` 调 `80275fc`，再在 `85ebffc` 调 `lck_grp_init_flags@802b5d0`，`85ec004` 才写 `aba20b8`。类名参数 `K+70a3687` 是实际镜像中的 `IOKit`。

检查只执行本文件新上下文，原 make_mapping 四条 PASS 保持。全局启动 guard 的 0 来自独立冷生命周期入口 ABI，typed view 字段仍缺失，不从镜像冷值预填。另一明确 raw-storage ABI 只提供可写组存储、name 及 flags，遇尚未实现的 `strlen` 服务时停止。

结果：新增70词绑定。真实 IOLibInit 冷入口17条原指令后停 K+802760c 的16B LDP，缺 KT_LCK_GRP view 的 zone/stats。独立组初始化方法 ABI 再执行29条原指令，实际清零0x58B组存储并写 refcount=1，进入 strlcpy 后停 K+8125ff0 调真实 strlen K+7fc68c0；name复制尚未执行。两个上下文的完整 Frame/RAM/顺序访问及独立可读C的持久 RAM/顺序访问均通过。gIOLockGroup 尚未发布，原映射与锁分配现场保持原样。

首轮C检查发现原LDP缺输入的fault extent是16B，C先按8B读的请求不符；改成同一16B读取范围后通过。独立C在此只保留读请求，pair数据后继未支持，不用其低64位推断stats或成功分配。
