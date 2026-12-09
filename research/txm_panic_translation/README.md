# TXM panic 指针转换与 SPTM 页表遍历

目标为 iPadOS 17.6.1 / T8132，SPTM UUID
`d7b130b0-aa5f-3650-9f39-44c9a423826e`，基址 `fffffff027000000`。

`translation.c` 给出完整 `87a74..87b68` 的可执行可读实现：实际 acquire 读取
flags，选择直映射、24 字节区域表或页表遍历，再处理 PTE 和 16 KiB 页内偏移。
同文件提供 `8c08c` 的 dense metadata 分支和 `86694` 的实际 panic 调用路径。
稀疏 metadata、稀疏物理映射和可选输出分支保留显式服务停止值 74/75/76。
页表层级或类型错误保留 77/78/79 诊断边界。

`build.py --page-walk` 实现三段完整目标机器码及 panic 记录后继，共 330 条指令；
默认构建只有转换函数及后继的 68 条。`runtime.py` 绑定同一 backing 的串行
acquire 域，以及已有 QARMA APIB/SP 实现；实验明确提供 VA48/TBI-off/EL1/key
配置。原始指令中的 PAC 和 acquire 均由对应 provider 执行。

`resume.run` 消费调用者当前 Frame/Bus，不安装入口或替换工作寄存器。检查程序
复用上一轮 `runs/txm-sptm-panic/checkpoint.json`：从 `87a74` 执行后返回
`60fec`，`60ff0` 把转换结果写回同一 panic record 的 `+38`，然后恢复原 SP。

本轮五个新例的结果：

- 直映射、区域表第二项命中、缺少 APIB 配置和页表服务边界四例，见
  `runs/txm-panic-translation/checks.json`。
- 真实 dense metadata / L1→L2→L3 遍历一例，见
  `runs/txm-panic-page-walk/checks.json`。目标代码先后认证五次 resolver 返回，
  读取实际三层表项，把 VA `3fe40` 转换为实验 PA `8a0003e40` 并写回记录。

新增行为比较原始机器字 Unicorn 执行、翻译执行的全部寄存器/内存/访问序和
顺序域事件；可读 C 同时比较数据读取地址、PC、值及顺序。既有检查直接复用。
结果属于明确提供的区域表、metadata、PTE 和有效 PAC 上下文；实际硬件跨 monitor
异常投递沿用上一模块的待实现边界。下一真实指令为 `61008 DAIFSet #f`。

在仓库根目录使用现有 WSL Python/cc：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/txm_panic_translation/build.py --artifact-root "$P" --output runs/txm-panic-translation/map
$PY -B research/txm_panic_translation/check_translation.py --artifact-root "$P" --map runs/txm-panic-translation/map --checkpoint runs/txm-sptm-panic/checkpoint.json --output runs/txm-panic-translation
$PY -B research/txm_panic_translation/build.py --page-walk --artifact-root "$P" --output runs/txm-panic-page-walk/map
$PY -B research/txm_panic_translation/check_page_walk.py --artifact-root "$P" --map runs/txm-panic-page-walk/map --checkpoint runs/txm-sptm-panic/checkpoint.json --output runs/txm-panic-page-walk
```
