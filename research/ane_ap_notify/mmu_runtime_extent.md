# 同reset第二个heap extent登记尾

`mmu_runtime_extent.c/.h` 复用已实现的边界标签、相邻块合并与按大小插链算法，
从配置后继真实保存的 `936a8` Frame预测 `99f98` 返回 `9f2e8` 前的提交写。
实际输入是第二extent `[2000510000,2000590000)`、大小 `80000`；
其PA范围为 `[510000,590000)`，数据存储由配置实验明确提供为CC软件backing。
此前的小extent `d8900/1000` 和原空闲链直接沿用当前Bus。

范围由原DATA未patch的top `700000`、linker end、原页对齐、VM映射和heap caller产生。
本机表项与MAIR确认Normal memory；这些是软件冷镜像分支输入，没有实机容量观测。
该C函数从初始GPR及当前extent表读取输入，未读取target的最终内存来生成答案。

检查器 `mmu_runtime_extent_check.py` 直接消费配置模块已保存的
`actual-config-wrapper-before-thread-factory-backing-2000510000.json.gz`。
它在caller `9f2e8` 原字的取指读处截断accesses，排除外层释放锁和后续method heap。
独立C预测全部14次非stack写及对应完整非stack RAM，结果为
`Q/ane-mmu-runtime-extent/checks.json` 的
`PASS_SAME_RESET_SECOND_EXTENT_REGISTRATION`。

已覆盖四次8B哨兵清零、header/相邻标志、footer、现有双向链链接及累计长度；
原free head仍是 `d8900`，新extent由真实链表写接入，末哨兵地址 `200058ffe0`。
该检查新增guest执行0、父前缀重放0、RAM输入0；512KiB backing属于配置实验输入。
首次验证命令：

```sh
python -B research/ane_ap_notify/mmu_runtime_extent_check.py
```

C函数边界止于登记尾；完整配置与其余VM/heap/CPU路径的检查保存在配置模块。
