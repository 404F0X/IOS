# 锁组方法原现场续接

假设：从已保存、明确 raw-group 方法 ABI 的实际 strlen 入口 Frame 继续，目标 SIMD strlen、strlcpy、memcpy 能真实生产 `IOKit` 名字；之后 `lck_grp_init_flags` 必须读取原生 startup phase 和全局锁/ID表。只有镜像中不变的名称及strlen掩码可按原始字节读取，运行态全局不从镜像补值。该独立方法Bus不会注入原 IOLibInit 的分配器。

预期：名字/refcount 实际产生，并在第一个尚未生产的启动阶段或全局队列输入处停。检查完整原字Frame/RAM/顺序访问，以及独立可读C的持久RAM/访问序列，只执行这份已有现场之后的新指令。

结果：仅从旧 strlen 入口现场续执行78条原字，真实写入组内 `IOKit\0`，refcount保留原来实际生产的1。完整Frame、RAM、顺序访问及独立可读C持久RAM/访问顺序通过。最终在 K+802b620 读取 `startup_phase@K+7a92e04`（4B）停止，没有补该运行态值。旧29条初始化前缀、17条IOLibInit和四条mapping输入未重跑。

公开 `lock_group.c:227..239` 规定 phase 超过 STARTUP_SUB_LOCKS 才锁表，随后无论是否锁定都通过 `compact_id_get_locked` 发布组ID；目标分别对应 `phase>=4`、全局表 K+ab2c338、锁字 K+ab2c400、分配入口 K+7ffd9f0。目标组attr_id与ID表发布尚未执行。绑定的226词包含后续这些分支供继续使用，覆盖声明只计实际78条。

原始IOLibInit仍缺KT_LCK_GRP zone/stats；这里是独立raw-group方法Bus，本轮没有将它当成分配返回或写入 IOLockGroup。`lock_group_finish.restore` 可以原样恢复新的停止Frame，原现场仍保留。
