# 实际请求入口注册

`registration.resume(route, token)` 在现有 Frame、Bus 和显式架构上下文上执行
目标 `750dc..75118`，实际调用三次完整 `8ed24`，停在原调用者 `7511c`。
处理器地址和权限来自原指令，而不是 Python 写入的结果：

| 实际发布地址 | handler | domain mask |
| --- | --- | --- |
| B+594f0 | B+8efc8 | 2 |
| B+59508 | B+8efc8 | 4 |
| B+59520 | B+8efc8 | 8 |

`B=fffffff027000000`。`750e4 PACIZA X16` 使用明确 LAB APIA；
`8eda4 XPACI X1` 在实际存储前去掉签名。XPACI 不做认证。
`8ed54` 实际 acquire 读取 flags，bit17 已置位时走 `8edb8`；
目标槽非零时走 `8ee20`，不覆盖已注册项。

本次复用已通过的 `runs/sptm-boot-layout/20261210T084833.120457Z/continued.json`
及其 RAM，入口数据包括 CPU+410=0、三个零槽和实际 flags=17b。
这组 CPU byte/零槽仍是保存的实验初态；完整 CPU/loader 初始化尚待接入。
函数也实现 row1/2 选择外部表的原分支；本次执行 row0 内部表。
LAB 有效 APIA/APIB、guarded EL1 和 VA48/TBI-off 是明确架构输入。

`runs/sptm-registration/20261210T092743.757277Z/checks.json`：
实际 caller/完整 callee 与 Unicorn 原字比较全部 Frame、RAM 和顺序访问；
独立 `registration.c` 比较完整表及其每次数据访问。
第二例在同一张已发布表上重入原 index1 caller，通过真实 BL 产生 LR，
实际停 `8ee20` 重复注册分支，表保持原值。两个新例通过；旧检查直接复用。
99 个原字逐一绑定目标固件。`continued.json` / `continued.ram.bin`
保存实际发布结果，供后续启动/请求入口使用。

```sh
"$PY" -B -m research.sptm_request_lifecycle.registration_check --artifact-root "$P"
```
