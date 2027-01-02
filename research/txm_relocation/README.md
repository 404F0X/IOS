# TXM 真实链式重定位、错误回调与 panic 请求

后续已接实际 SPTM FE 接收分支与环境恢复，见 [txm_sptm_panic](../txm_sptm_panic/README.md)；异常投递保留为显式分阶段边界。

目标为 T8132／21G101 中 UUID `fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34` 的
`txm.iphoneos.release.im4p.payload`。本文地址采用
`B = 0xfffffff017000000`；Mach-O image base 为 `B+0x4000`。

本增量执行实际重定位函数 `54000..540e8`，随后在同一 Frame/Bus 上单独调用
已有 constructor；二者之间的完整启动流程仍待接入。错误 DER 触发的日志回调现在
使用实际重定位函数写入的签名指针，并继续经实际 fatal formatter 到 `5805c: SVC #0`。

## 原始编码与运行状态

`10488` 的原始八字节为 `0x80106bff0001c728`，属于
`DYLD_CHAINED_PTR_ARM64E_KERNEL`（format 7）的磁盘重定位编码。
字段定义来自固定版本的
[Apple dyld fixup-chains.h](https://github.com/apple-oss-distributions/dyld/blob/e9da5ae571b4191dcdbcfd827363f19847c84561/include/mach-o/fixup-chains.h)。
已保存的 R16 原始记录位于
`P/reconstruction/monitors/txm-crypto-r16/relocations.json`；本次直接复用其格式证据。

| 字段／地址 | 目标代码消费或生产的值 |
|---|---|
| `__chain_starts` | `B+fac0`，format 7，两个起点 `c000`、`58010` |
| `10488` 编码 target | `1c728`，加 image base 后为 `B+20728` |
| 该记录认证参数 | key 0（IA），diversity `6bff`，addrDiv 0，next 2，stride 4 |
| `540b8` | `PACIA1716`：X17 为目标指针，X16 为实际解码出的 modifier |
| `540bc` | 将签名后的 X17 写回原重定位槽 |
| `50e84` | `BLRAA X8,X17`：读取同 Bus 上的 callback，使用 modifier `6bff` 认证 |

整个函数实际遍历 **1179 项**，其中 **573 项**请求签名；每项目标、modifier、
原槽写入与既有原始记录逐项比较。非认证项也检查最终地址。链遍历使用原编码中
保存的 next 字段，addrDiv 与 diversity 的组合由目标指令计算。

`architecture.py` 为上述两个确切 PAC site 提供明确的有效 IA 上下文：
QARMA3/5、基础或 v2 规则、48 位 canonical VA、TBI 关闭、EL1、使能和 trap 控制，
BTI/GCS/PAuth_LR 关闭。软件原语复用此前与原 QEMU C 对照的
[txm_pacia](../txm_pacia/README.md)。缺上下文在原指令停止；错误 key 在组合分支前停止。
实际 M4 算法、有效 key、运行 EL 和寄存器仍需绑定；栈 PAC 继续使用先前明确的实验 fixture。

## 从错误日志到 SVC

同一重定位后的内存供实际 constructor 读取。实验将内嵌 DER 改成无效首字节，
`50e84` 认证后进入真实 `20728` wrapper，再调用已有日志实现 `1cd24`，实际写出：

```text
TXM [Log]: [validate_V0]: entitlements blob does not have CCDER_CONSTRUCTED_SET coding
```

DER caller 返回 `0x50140`，constructor 向 `20bdc` 传入 `X0=0xf1`、`X1=0x50140`。
新增 fatal 路径调用实际格式化函数，设置全局 `5c360=1`，产生：

```text
TXM [Panic]: [code: 0x000000F1 | 328000]
```

`425a4` veneer 设置 `X16=0xfe00000000`，随后抵达 `5805c: SVC #0`，
X0 指向上述实际缓冲区。当前保存完整 Frame/RAM 和 `svc-pending` 事件；
跨 monitor 的异常路由与接收现场是下一边界。

## 新增实验与复现

四个新增 case 均通过：

1. 完整重定位及错误日志 callback：1179 项、573 次签名，真实写回后同状态读取认证。
2. 从实际 BLRAA 前 checkpoint 分叉，仅修改有效 key：原 PC 停止，内存保持。
3. 缺签名上下文：停 `540b8`，首个编码槽保留，尚无指针写入。
4. 从同一已保存 checkpoint 继续 callback、fatal formatter 与 panic veneer，停 SVC。

默认构建提升 70 个目标词；`--panic` 合计 197 个。依赖的 constructor／日志／DER
映射沿用此前生成结果，其命令见对应模块。生成的完整访问、写入、签名事件及可恢复
checkpoint 保存在 `runs/txm-relocation/` 与 `runs/txm-relocation-panic/`。

```sh
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
common=(--payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P")
deps=(--udid-map runs/txm-pacia-constructor/map --restore-map runs/txm-restore/map
      --log-map runs/txm-log/map --constructor-map runs/txm-constructor/map
      --context-map runs/txm-context/map)
"$PY" -B research/txm_relocation/build.py "${common[@]}" --output runs/txm-relocation/map
"$PY" -B research/txm_relocation/check.py "${common[@]}" "${deps[@]}" --output runs/txm-relocation
"$PY" -B research/txm_relocation/build.py "${common[@]}" --panic --output runs/txm-relocation-panic/map
"$PY" -B research/txm_relocation/panic_check.py "${common[@]}" "${deps[@]}" \
  --checkpoint runs/txm-relocation/checkpoint.json --map runs/txm-relocation-panic/map \
  --output runs/txm-relocation-panic
```
