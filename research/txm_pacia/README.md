# TXM PACIA、UDID 与 constructor 连通

目标仍为 UUID `fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34` 的 TXM，短地址使用基址
`fffffff017000000`。本次新增 `21380..215bc` **143 条目标指令**：完整 UDID
读取函数和 snprintf wrapper；formatter、constructor、DER parser/evaluator 复用已有实现。

`provider.py` 实现 constructor 九处 `pacia x16,x17` 的显式软件接口，校验对应地址
与原始字 `dac10230`。算法、128 位 key、PAuth 版本、VA/TBI、EL1、EnIA 和
EL2/EL3 trap 控制都必须显式提供；当前支持 canonical VA48、TBI off、enabled/untrapped
EL1、QARMA5/QARMA3、base/v2。无配置时保留 `NEED_EXPLICIT_PACIA_CONTEXT`。

**M4 实机的算法、密钥与运行时控制寄存器尚未绑定。** `LAB_CONFIG` 是公开的合成
实验配置。已有 PACIBSP/AUTIBSP/RETAB identity fixture 独立保留，返回结果属于该实验配置。

## 已运行结果

- `runs/txm-pacia-oracle/checks.json`：16 次原始 PAC、32 次 AddPAC 与独立编译的
  QEMU 原始 C 比较全部相同；未知配置被拒绝。向量覆盖两种算法、两种版本、上下半区
  canonical 指针和非零/边界 key。比较范围为显式软件算法及 PAC 位插入。
- `runs/txm-pacia-constructor/checks.json`：从实际 `1b214` constructor 入口运行到返回，
  栈恢复；九个 PACIA 结果由后继真实 STR/STP 写入 callback 字段。
- 实际 `21380` 从 `/product/udid-version=2`、`/chosen/chip-id` 和 `unique-chip-id`
  读取显式 DT 值，经目标 `%08X-%016llX` 生成 32B UDID 字段。chip-id 为实验输入
  `8132`，ECID 为合成 `0123456789abcdef`。
- 目标 policy 的 `+31` 字节开启实际 `260ac` 调用，内嵌 299B DER 经原有 parser/evaluator
  初始化 `10620` 状态，owner 字段为 `10470`；同时执行三条真实日志。

## 重现

仓库根目录、现有 WSL 的 Python/cc；之前各 map 为本地输入：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY research/txm_pacia/oracle_check.py --artifact-root "$P" --output runs/txm-pacia-oracle
$PY research/txm_pacia/build.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P" --output runs/txm-pacia-constructor/map
$PY research/txm_pacia/constructor_check.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P" --context-map runs/txm-context/map --constructor-map runs/txm-constructor/map --log-map runs/txm-log/map --restore-map runs/txm-restore/map --directory runs/txm-pacia-constructor
```

## 算法来源与许可

`qarma.py` 于 2026-12-09 从
[QEMU v9.2.0 pauth_helper.c](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/pauth_helper.c)
的 QARMA primitive 与 canonical AddPAC 子集改写为 Python，原作者版权
`Copyright (c) 2019 Linaro, Ltd.`，使用 **LGPL-2.1-or-later**；完整许可证见
[COPYING.LESSER](COPYING.LESSER)。本实现无任何明示或暗示担保。

oracle 从原有本地缓存 `P/reconstruction/firmware-runtime/apfs-vnode-pagein-r77/qemu-v9.2.0-pauth_helper.c`
抽取未修改的 primitive/AddPAC 函数体，独立编译 C，仅通过外部 stub 固定 VA48/TBIoff
及架构 feature。QEMU 的 implementation-defined xxhash fallback 没有参与实验。
实际 Apple 实现需另行绑定；跨 monitor 调用、真实 boot admission 和真实 PAC 认证仍待实现。
