# Target AVD packet 的实际写者

目标 T8132 AP 原字将 sender 的 X20 绑定到 `this+0x5d0+slot*0x60`，不是旧组件 ABI 地址 `0x600000`。本次新增执行退休 **182 条**：目标 ABORT 构造器生成 80 字节，实际 getter、内核 memcpy、sender/helper 在同一稀疏组件 Bus 消费首字 `2`，停在 `89602dc` 读取 provider 对象 `0x510000`。实际共享 SRAM 生产 0 字节，provider 调用完成 0 次。

这是新离线控制输入 `ABORT(session_tag=0)`。原生 DECODE 构造器独立执行 12 条，在 `895ec7c` 读取缺失 descriptor 的 `+0x10` 停下；原 DECODE 请求、codec/frame 数据仍需真实 backing。原 `packet=0x600000` Frame 完整另存为 `retained-original-frame.json`，新链使用实际 inline 地址 `0x5005d0`。

所有 PC 省略 `fffffe0000000000` 前缀。原字、访存、含 SIMD/FP 状态的可恢复 Frame 在 `Q/avd-community-packet/*.json`。本次引用的旧 checkpoint 对应 revision **0x198**；新执行绑定已恢复的 T8132 21G93/21G101 AP 实现，未新增 firmware revision 路由判断。

## 原调用链与字段来源

- `897572c..8975740` 直接 BL `895ec4c`：receiver=`[x20+8]`，descriptor=`[x19+10]`，W2/W3=`[x19+18/1c]`，tag=`[x19+8]`，flag=`byte[x19+28]`。
- `895ec7c/80` 取 descriptor 的 `u32[10]` 和 codec mode `u32[4]`；前者进入 packet word3，其语义仍为不透明字段，IOVA 从另一个对象字段取得。
- `895ecd4..895ed10` 构造 header、slot 和 80 字节通用前缀；`895ed14..2c` 从 `this+5c0` 取 counter，经 `this+5b8` 取模并写回。
- `895edf4` enqueue：`895ee74` 虚调 `vtable+c0`，目标 format8 链成员解析为 `89daac0`；此 getter 原字计算 `this+5d0+slot*60`。`895ee80` 调真实内核 memcpy `7fc0a50`，长度 **0x50**；`895ee84..90` 将生产 cursor `this+114` 加一并 `&7`。
- `895f718` 按 packet header bits10..13 选择 codec 字段写者；目标 jump table `895f954` 与 authenticated vtable `7b59e38+70/78/80/88` 分别绑定 H265=`89d951c`、H264=`89d98ec`、VP9=`89d9b80`、mode3=`89d9e54`。mode3 名称未绑定。
- `895fbb4..895fc0c` 重新 getter 源 packet，再虚调 `vtable+b0`=`89da288`。`89da2a4` 把 X1 保存到 X20；`89da2ec..310` 计算目标槽 `1092cf4+slot*60`，传 24 个 u32 给 `89602a8`。
- frame host/IOVA 的真实生产入口是 `89d91f0`：`89d9258..926c` 以 `record=this+130+slot*88`、size=`b88d8`、type=2 调 `896cbd4`，8 个槽；`896cc40` 再调 `896cc7c`。host 位于 record+8，IOVA 位于 record+10。本次绑定这个 allocation 入口，未提供其返回值。

`target-fixups.json` 保存本次执行所用 b0/c0 字段的原 word、diversity、page chain；`field-layout.json` 保存四个 dispatch 分支及其 target 原字。

## 24 个 u32：H264 实际布局

下表 I 是从 `this+138+slot*88+8` 取得的 64 位 frame IOVA，F 是同一记录 `+138` 的 host frame backing，S 是 counter 低6位。字段完整原字绑定见 `field-layout.json`。

|word|目标写者/来源|
|---:|---|
|0|`895ecd4..ecec`：opcode1、mode低4位<<10、flag bit9、tag<<16|
|1|`895ed0c/18`：slot:u16/counter:u16；`89d9a10..1c` 再把 I 高10位装入 counter 高10位|
|2|`89d9918`：I 低32位|
|3|`895ed10`：descriptor.u32[10]|
|4|F[18/19] flags、F.u16[1a]、F.u32[3d8]低5位；`89d9948..99fc`|
|5|F.u16[1c]；高16位来自通用零前缀；`89d9990/94`|
|6|通用零前缀|
|7|`109311c + S*1814`；`89d9958..996c`|
|8|I+3dc；`89d991c..24`|
|9|word7+c；`89d997c/80`|
|10/11|I+5c0 / I+838；目标常量 `7187620`，写于 `89d9934`|
|12|I+F.u32[20]；`89d9938..40`|
|13|实际 STR WZR；`89d9944`|
|14/15|常量 `71cca30` 的两个 SRAM 地址各加 S*1814；`89d9998..99a8`|
|16|word7+3ac；`89d99ac/b0`|
|17/18|I+7a4 / I+820；目标常量 `7187630`，写于 `89d9a0c`|
|19/20|word8/10/11/12 的 IOVA 高10位 packed；`89d9a20..90`。word20 高2位保留原 tail|
|21/22|word21 保留；word22 低20位装 word17/18 的 IOVA 高10位，高12位保留；`89d9a24..8c`|
|23|H264 writer 无写入；保留原 allocation tail|

通用 enqueue 只复制 **20 个 u32**，sender 发送 **24 个 u32**。H264 writer 在 `89d9a24` 先读 packet+54 的 64 位，在 `89d9a28` 读 packet+4c 的 64 位，涉及初始 80 字节之外的 tail。当前这 16 字节保持缺失；不能从社区实现的 `[0]*24` 推定目标分配器已清零。

## 新执行的组件边界

|组件|退休|结果|
|---|---:|---|
|DECODE producer `895ec4c`|12|缺 descriptor backing：`895ec7c -> 680010`, 4B|
|ABORT producer `895f164`|44|实际生成 `[2,0,...,0]` 共20字；原 enqueue 在 tracing callee `895e7f0 -> ac86c50`, 4B 停|
|subclass vptr writer `89d90e4..fc`|7|实际 PACDA 写 `this` 的目标 subclass vptr|
|enqueue copy component `895ee4c`|57|实际 authenticated getter、真实 memcpy、生产 cursor 写入；80B 写至 `5005d0`|
|native caller tail `895fbb4`|62|真实 getter/sender/helper 读出首字2；`89602dc -> 510000`, 8B 停|

ABORT 原生 tag 来源是 `8975410: ldr w1,[x20,#8]`，`8975414: bl 895f164`。本次 tag=0 是明确新软件请求，不是已恢复的该原生对象值。

原 enqueue 的 tracing callee 保持停在缺失 global counter；copy component 是明确新入口，参数来自构造器写出的 stack bytes，未伪造 tracing 返回。它使用新的局部栈，并经原 subclass vptr writer 和目标 format8 镜像重定位完成虚调用。IB/DA 沿用既有本地软件 profile，IA 是新本地 QARMA5 profile，见 `component-context.json`。这些 key 不来自目标硬件。原对象已知 bytes 只继承旧 checkpoint；source、provider、codec backing、SRAM 都没有默认填充。

社区 pin `e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270` 的原 `xxde`/`bitrepr32` 实际解释了目标产出的80B，原 `AVDEmulator.get_cmd_addr(None,0)` 实际返回 `108eb30`，与目标 `1092cf4` 分别记录。原模型的命令长度0x60、ABORT opcode2与目标匹配；J293 的 SRAM stride=e68，目标 codec 原字为1814，frame布局也按上表目标原字绑定。缺 frame backing 时不调用需要完整 frame 的 `set_params_*`。

## 运行和检查

在现成 WSL venv 用 `community_packet.py --kernel <target payload> --previous Q/avd-community-queue/slot-0-source/checkpoint.json --community P/sources/eiln-avd-<pin> --output Q/avd-community-packet --session-tag 0` 运行。输出 `results.json`。

`community_packet_check.py` 只读新执行产物并补静态原字绑定，结果 `check.json: PASS`；新执行182条，检查额外执行0条，旧 reset/IRQ/92条案例执行0次。它检查原 Frame、实际 producer/memcpy 写覆盖、helper 首字与 post-index、缺失 provider/codec/tail，以及新 PAC authenticate 事件。

下一输入依赖：原生 request/descriptor/frame backing、`896cbd4→896cc7c` 的 allocation/IOVA 生命周期、packet tail 的分配/初始化写者、diagnostic global counter，以及 provider `0x510000` 的对象生命周期与后续硬件写 backing。
