# 可读 constructor 与 UDID 实现

`constructor.c/.h` 还原目标 TXM UUID `fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34`
的 `1b214..1b4d0` constructor 和 `21380..2157c` UDID 函数。短地址基址
`fffffff017000000`。原始目标代码的执行实现和 `state.h` 的 guest 布局继续保留。

## 代码行为与服务边界

可读 C 自己实现设备策略选择、64B 表复制、restore/平台策略判定、九处 callback
的签名及真实存储顺序、UDID 分支和字段验证、DER 调用后的状态检查和各开关写入。
opaque padding 不作初始化猜测。部分写失败保留已经落入 Bus 的字节；签名运算和
后继写入失败分别停止在 PACIA 或 STR/STP 的实际 PC。

DT 查询、设备分类及旗标 helper、日志、restore parser、snprintf wrapper、DER caller
通过 `services.call` **执行既有目标指令**，返回值从该次执行的 X0 取得；这些 services
没有 constructor/UDID 的判断逻辑，也没有预置返回值。UDID formatter 为实际 `2157c`
wrapper→`2487c`，使用原目标 `%08X-%016llX`，没有调用宿主 libc 的 snprintf。

guest 地址为整数，读写显式小端。`entry_sp` 是调用者提供的完整可写 guest 栈，UDID
临时槽按实际 `SP-70` 布局传给目标 DT helper。C 实现投影共享状态、调用和停止行为；
完整 CPU 寄存器、保存栈和 PACIBSP/RETAB 由原始指令执行器处理。

签名仍使用先前公开合成实验 key/配置。真实 M4 PAC 算法、key 和控制寄存器没有因此绑定。
DT、bootargs、日志存储也是明确的有限输入。

## 新增差分

`runs/txm-constructor-readable/checks.json`：**9 例 PASS**。

| 输入/故障 | 比较的行为 |
|---|---|
| iPad、UDID version2 | 完整返回、九个签名字段、UDID、DER 状态 |
| Mac model | 独立设备策略及 mac_policy_flag |
| `-restore`、平台旗标0 | 实际 restore 分支及平台策略字节 |
| UDID version1 | 目标诊断日志、UDID 留零、constructor 继续 |
| 缺少 product 节点 | 真实 fatal 依赖停止 |
| PAC 配置缺失 | 首个 PACIA 原 PC 停止和此前副作用 |
| 第二个 policy 写 beat 部分失败 | 第一 beat 和故障 beat 的已写字节保留 |
| 首个签名指针部分写失败 | PAC 已计算，停在后继 STR |
| 内嵌 DER 首字节变零 | 两侧均停 parser 错误日志的 `50e84 BLRAA X8,X17`：缺认证上下文，constructor 调用保留未完成 |

每例比较全局状态、完整日志缓冲和计数器；逐项比较写 PC/地址/宽度/字节/顺序、PACIA
事件、外部调用目标/参数/栈位置/顺序，以及返回或实际依赖/故障停止位置。两侧 external
callee 共享同一目标实现，各自使用独立但初始相同的 Bus。

`trace_build.py` 仅在 constructor/UDID 的 BL 前增加观察事件，保存目标 source receipt。
helper-map 排除原 constructor，确保 callee 返回后重新进入观察 map；初次运行暴露的
漏采调用由此修复。观察构建复用已有 318 条 constructor/UDID 和 906 条 helper，不计作
新增目标覆盖。旧测试没有重跑。

## 重现

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY research/txm_constructor/trace_build.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P" --output runs/txm-constructor-readable/trace-map
$PY research/txm_constructor/semantic_check.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P" --trace-map runs/txm-constructor-readable/trace-map --helper-map runs/txm-constructor-readable/helper-map --restore-map runs/txm-restore/map --log-map runs/txm-log/map --context-map runs/txm-context/map --output runs/txm-constructor-readable
```

严格 C11 `-Wall -Wextra -Werror` 编译结果保存于同目录 `build.json`。
