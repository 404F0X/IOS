# 同 Bus owner 的有限软件时钟后继

输入为 `Q/ane-owner-native-chain/checkpoint.json`，原 owner 停在
`94644: MRS X8,CNTPCT_EL0`，保留于本目录产物的
`native-counter-boundary.json.gz`。恢复数据/Frame，不重放父 332775 条。
目标 UUID 为 `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。

## 本轮假设与 ABI（执行前 experiment.json）

这是独立有限软件时钟功能分支：频率 **1000000Hz**、初值 **0**、每次
`94644` 读取增加 **1 tick**、最多 **1000000 次**。来源是显式 LAB 输入，
采用 `ane_thread_switch.machine.SwitchState` 的精确 CNTPCT 指令规则；
不加载该模型的架构快照或 fixture RAM。频率写入 `D9D28` 前已保存实际
缺失读取 Frame。`D9D40/+60/+64` 按明确 cold timer-object ABI 接目标
文件中的 offset/conversion-mode/sign 初值；真实设备 timer 初始化尚缺。

后继每个未知架构操作先保存严格 Frame，再单列有限 cold **EL1h** 输入：
`CurrentEL=1`、`SPSel=1`，当前独立调用栈作为软件 SP_EL1；FIQ/IRQ mask
遵循已有 WorkerState 和当前 Bus 的 DAIF。`input.json` 记录精确 PC、
原字及值。这里没有实现 SVC/ERET 或设备调度。

只在实际缺失处接入目标静态文件或 cold S_ZEROFILL；已经存在的字节不
覆盖。`9B5F4..9B61C` 的 64 个 ready-list head 单独开放 0x400 字节
CC 写入 backing，由真实循环写 `0,self`。registry 起始容量 **2**，
真实 `9B468/46C` 登记 TASKTERMINATOR 为 ID1。没有 allocation/base-return
服务。

## 原字执行与检查

完整 `37680` owner 构造后继继续真实 aligned stack 分配、127 个 wrapper
semaphore、free queue、`9C5B0 ->9DCEC ->9B224` TASKTERMINATOR、cold
ready-head 和库 callback 初始化。`37C7C` 是 `5087A0` 的真实发布者，
`1DD2C` 把返回 owner 存入 `cfg+80`。

每段产物 `*-target.json.gz`/`*.json.gz` 都含初始与最终 Frame、全 RAM、
有序读写以及严格缺失点；`*-pcs.gz` 为独立 Unicorn 原字轨迹。
Unicorn 对照全部 GPR/SIMD/SP/PC/NZCV、全 RAM、有序写字节和软件时钟
读数状态。STP 的第一 beat 已提交、第二 beat 缺 backing 时，独立 UC
实际执行该 STP 并捕获相同的第二 beat fault，保留第一次写的历史。

独立 C 仅读取新产物，检查 free queue 的 127 个索引及全部 flag、64 个
ready head、新线程 ID/priority 和实际 timer conversion。完整 cfg 的
`7D200000+10000` live stack 保留；原 factory 的 `7D500000+10000` 在
owner 插入期间保留，之后由其原 `2300C` Frame 自然继续。

## 接口与命令

`restore_checkpoint(payload, artifact_root, directory)` 返回
`saved,bus,arch,frame,engine`，恢复这个同 Bus 分支的原字 map、RAM、
有限 clock/CPU 输入及准确读计数。`saved['original_factory_frame']`
仍为原 `2300C`，最终当前 Frame 见 `checks.json.pending`。

```text
python -B research/ane_ap_notify/owner_clock_chain.py
python -B research/ane_ap_notify/owner_clock_chain_check.py
```

后继调用可用 `--resume` 从本轮 checkpoint 接新绑定，不读取每个旧阶段
重新执行；`owner_clock_chain_check.py` 为 host-only 恢复检查。

## 实际结果

**221070 条新增原字 / Unicorn PASS**，独立 C 的 owner free queue、
64 个 ready head、真实 clock conversion、registry 扩容完整 80B 对照
通过。host-only restore 恢复 **2043586B**、guest 指令 **0**。
本轮实际读取 CNTPCT **1 次**，返回软件 tick0；后续读数由保存的读计数
递增，不宣称测得设备频率或 tick。

- owner **78142130** 经真实 `37C7C` 发布至 `5087A0`，经 `1DD2C`
  写入 `cfg7817FD18+80`，constructor 实际返回 `1DD30`。
- `TASKTERMINATOR` **D9398**，ID1、priority62，127 个 free wrapper
  semaphore 和 127 个 free queue 索引均由目标代码生产。
- 原 factory 从 `2300C` 继续，实际消费 owner；又遇到真实缺失的 credit
  与 dispatch pool。分别执行实际 cfg 块 `1DCBC..1DCE0 ->37378`
  （cfg+E8=1024）与 `1DC64..1DC84 ->2AF1C/2AE44`
  （cfg+C0=64、每资源38B），完整使用真实 allocator/base/queue。
- credit **781367A8** 当前 `[capacity,remaining,used,highwater]` 为
  `[1024,1023,1,1]`；dispatch pool **781366E8** 产64个资源，当前剩63；
  owner free queue 当前剩126。

credit 缺失的严格有限对象 Frame 为 `37530` 读 `NULL+48`，存于
`native-missing-credit-pool.json`。通用 ROM fallback 曾把地址48当作
Mach-O header，导致走失败分支；该44条诊断分支及原因独立保存在
`rejected-null-credit/`，排除于上述计数。现安装明确的 `37530` object
RAM boundary。真实 producer 发布 credit 后，用已保存的真实
`85C04` caller-before-load Frame 重入读全局；这是明确的依赖重试 ABI，
保留当前 Bus 和失败 Frame。dispatch 则直接恢复原 `23588` Frame。

随后真实新 worker constructor 碰到 registry 满，实际 `9B41C` 请求
`2+8=10`，完整 `9B170` 用真实 allocator 取得 **D89B8**，拷贝旧2项、
清零其余8项，经 `9B1D8/1E0` 发布新 pointer/capacity。容量变化来自
这个真实 producer；没有扩大软件容量输入。旧 ID0/1 保留，新 worker
ID2 尚未登记。

**当前严格停点**：`9B1E8 ->A58B8 ->9F7AC` 释放旧 registry 时，
`9F7BC: LDUR X8,[X0,#-8]`，`X0=7C301000`，缺
**7C300FF8** 原分配 header。旧有限软件 registry backing 缺真实分配
历史，不能填 allocator header 或给 delete 假返回。factory 尚未返回
`3D2B4`，`508878` 尚未发布。下一依赖是在首次登记线程前生产一个有
真实 allocator 生命周期的 registry；本现场精确保留旧 registry 释放
Frame、真实新 buffer、两个线程以及未返回 worker/factory 栈。

结果位于 `Q/ane-owner-clock-chain/{checks,checkpoint,input,experiment}.json`。
