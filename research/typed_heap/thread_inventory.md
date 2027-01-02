# 同策略现场的 CPU／线程与永久分配续接

`thread_inventory.py` 恢复 `typed-policy-startup/real-zone-helper-needs-thread.json.gz`，
保留其预算、五个已处理 view、原分配器 Frame、RAM 和软件 PAC keys。在同一个 Bus
执行目标 CPU／thread 生产代码，再续原分配器；其他 ANE／VFS 运行现场的 RAM 不参与。

| 新执行阶段 | 原指令数 | 实际结果 |
|---|---:|---|
| `814f730..814f818` | 58 | 写 BootCpuData 字段 |
| `814f998..814f9a4` | 3 | 发布冷入口 CPU number |
| `814f9fc..814fa50`，含真实 memcpy／machine_set_current_thread | 391 | 复制 template、发布 boot thread，执行三条 MSR |
| 原 allocator 从 `8085170` 续接 | 6 | 读实际 TPIDR_EL1，抢占计数 0→1，停 `8085184 LDADDA` |

合计 **458 条**，四段均完成 Unicorn 原字的全部 GPR／SIMD／SP／PC／NZCV、
完整本 Bus RAM、有序读写字节及架构 bank 对照。CPU／thread 全对象同时匹配既有
`research/ane_sender/typed_cold.c` 与 `initializer_registry_thread.c` 的可读语义。
已通过阶段保存后直接恢复；修正宿主工具时不重复执行这些输入。

当前缺失为 `K+ab61080` 的 4 字节永久 zone ticket。该字节范围在执行前仍未声明，
LDADDA 的真实读取被严格拒绝；ticket、页头、metadata、zone/stats 均未补值。
分配器的完整当前 Frame 和抢占计数 1 保留在 `allocator-after-thread.json.gz`。

入口 ABI 复用既已确定的三段冷初始化窗口；这是明确的组件组合，完整 arm_init、
物理内存布局及硬件 PAC keys 仍待各自生产者。静态 CPU／thread 初值、template、
literal 和 GOT 仅从目标镜像取，GOT 应用实际 format8 非认证重定位。

现有 WSL 中运行：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/typed_heap/thread_inventory.py \
  --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
```

结果位于 Q 的 `typed-thread-inventory/`，包含源码绑定、生成 map、四个 PASS 现场及
`checks.json`。下一步由真实 zone_init／zone_create 路径生产永久区身份和锁字段。
