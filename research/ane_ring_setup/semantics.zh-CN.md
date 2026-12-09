# 完整 ring setup caller

实际 caller 是 `0x17a9c..0x17f08`，共283条指令；入口 `X0=manager`、`X3=setup command`。同时完整提升其直接调用的 reader reset `0x26874..0x26984`（68条），共新增351条。既有完整 constructor/allocator 和消息链直接复用，另将已通过的 `1a554` 状态写者接入同一 map，共复用2500条。

## 实际参数生产和发布

caller 首先检查 endpoint<4、endpoint state=0、configured字节=0，以及 inbound/outbound ring槽都为空。它通过真实 `940b4` 分别分配两个0xa8字节对象，再在目标指令中形成 constructor 参数。

| setup command 字段 | 目标用途 |
|---|---|
| +10 uint32 | endpoint |
| +14 非对齐uint64 / +1c uint32 | inbound shared / 总长度 |
| +20 uint64 / +28 uint32 | outbound shared / 总长度 |
| +2c 非对齐uint64 / +34 uint32 | outbound通知地址 / 值 |
| +38 uint32 | inbound registration id |
| +3c 非对齐uint64 / +44 uint32 | inbound通知地址 / 值 |

inbound reader参数为1；长度、header-init由 `uint8[manager+47e8]` 分支选择。outbound reader参数为0，registration-id由目标立即数置ffffffff；header-init也从 manager+47e8 读取。`17dd8/17de4/17dfc/17e00` 实际读取 outbound shared、长度、通知值、通知地址；`17e04/17e08/17e0c` 生产对应栈参数。

`17d24` 将实际构造的 inbound 指针发布到 `manager+endpoint*8+280`，再执行完整 reader reset：实际清零本地计数和共享 read/write offset，并经已有缓存 wrapper 返回。`17e2c` 将实际构造的 outbound 指针发布到 `manager+endpoint*8+2a0`。`17ec8` 把 `uint8[manager+endpoint+27c]` 写为1，`17ecc` 恢复 caller 栈后尾调用 `1a554(manager,endpoint,1)`，由已有真实状态写者产生 state1。

## 新接入案例

只新增一个案例，从 `PC=17a9c` 完整运行 setup caller，再在同一 Frame/Bus 运行既有消息链至通知写入边界。setup command位于218000，endpoint2，inbound shared252000、outbound shared250000，两者总长度10c0。manager起始state0、configured0、两个ring槽为空，manager+47e8=1；通知地址40000000和值8是明确的command输入，尚未绑定到设备身份。

有限堆提供两个0x20、两个0x38、两个0xb0空闲块，以及明确的链、块尾和哨兵；原有真实allocator完成六次分配，12次CAS获取/释放锁。实际得到 inbound对象272008、outbound对象272208，其descriptor和parent-link也由真实分配产生。两个对象地址和constructor参数均由目标执行计算；案例输入不包含malloc返回值、目标ring槽值或最终state1。

新增案例 PASS：目标发布两个manager指针，configured=1、state=1，parent-link计数变2、空闲链耗尽、mutex归零。随后 SendBufMsg 使用这些实际发布的指针和state，复制212字节消息，写入index5和序号42，outbound write offset从0推进到100。

下一边界仍为 `PC=267cc` 的 `str w9,[x8]`：X8=40000000、W9=8，来源为 setup command+2c/+34→真实constructor→对象+98/+a0；SP=304a70，LR=26768。Bus在未映射通知地址处停止。setup command的外部生产者、manager/heap/cache初态和通知设备身份是剩余输入边界。

`runs/ane-ring-setup/discovery.json` 保存完整函数目标字节、反汇编和断言。`checks.json` 保存参数读取、发布写入、12次CAS事件，以及setup和消息两阶段完整内存访问。

## 重现

在仓库根目录的现有WSL环境执行：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_ring_setup/discover.py --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-ring-setup
$PY -B research/ane_ring_setup/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-ring-producer/map --producer-directory runs/ane-producer/map --output runs/ane-ring-setup/map
$PY -B research/ane_ring_setup/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --map-directory runs/ane-ring-setup/map --output runs/ane-ring-setup
```
