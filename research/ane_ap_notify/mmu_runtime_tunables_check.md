# ANE 97218 调谐路径的独立原字对照

目标为 M4 iPadOS 17.6.1 固件 `h16_ane_fw_leto_j7x.im4p.payload` 中
`97218..9739C`，连同原始默认值复制、memcpy 和 IRQ 辅助函数执行。
六个新函数 ABI 共执行 **772 条原指令**；未重新执行主 guest 或旧 ABI。
全部 target 先持久化，再加载现有 `runtime_cache_controller_tuning` C。

| 新 ABI | 原指令数 | 结果 |
|---|---:|---|
| 32 位 RMW、count 截断、负偏移经 UXTW | 127 | PASS，偏移 -8 形成 `base+FFFFFFF8` |
| 64 位 RMW、低 27 位全 1 的 sentinel | 123 | PASS，sentinel 先于 count 检查 |
| 混合宽度、最高合格版本、同版本保留首项、跳过未来版本 | 229 | PASS，选择 32 位版本 7、64 位版本 9 |
| 有符号负 table.count | 88 | PASS，无 Device 访问，执行屏障并恢复 DAIF |
| 缺少 32 位 Device 读 | 100 | PASS，严格停 `97300`，width=4 |
| 64 位读后缺少 Device 写入口 | 105 | PASS，严格停 `97364`，width=8，保留已消费读 |

输入为显式软件 receiver/table/entries/default-selector；IRQ accounting 标志
显式置零。它们与目标实际运行 RAM 独立。Device 读值来自有限有序端口，
写入只消费独立 sink 并记事务；Device 未纳入 RAM，读值不从历史写推断。
Unicorn 的 Device 页只供执行原 LDR/STR，无声明 RAM 语义。

逐例比较全部声明的软件 RAM、带 PC/宽度/值的完整有序读写、Device 端口位置
与事务、DAIFSet/Clr/DSB/ISB 动作、最终 DAIF 和缺输入的原始停点。
Unicorn 私有 ABI 栈用于执行原序言/尾声，返回时另查 X19..X29 与 SP。
C 的 tuning API 表达过程完成状态，不暴露原函数的临时 X0。

证据位于项目上两级 `ane-mmu-runtime-tunables/`：`experiment.json` 是先写的
输入/预期，`source.json` 保存目标原字，六组 `*-target.json.gz` 保存原字执行，
`*-C.json.gz` 保存 C 观察，`checks.json` 保存结果。已存 target 会复用，
仅执行尚不存在的函数 ABI。构建使用 `-Wall -Wextra -Werror`。

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/ane_ap_notify/mmu_runtime_tunables_check.py \
  --payload ../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload \
  --output ../../ane-mmu-runtime-tunables
```

现有 C 的本次覆盖路径未发现缺陷。真实硬件 selector、表项与 Device 读值需由
实际目标运行取得；本组数据是隔离的函数 ABI 输入。
