# Target provider 的构造、发布与真实方法入口

revision **0x198** 的目标 provider 是 **CAvdWrapCtrlCatnip**：typed view `7b5ba90` 的已重定位 name 指向目标字符串 `site.CAvdWrapCtrlCatnip`，size=`0x60`。其 constructor=`8919120`、vtable=`7b55268`、`vtable+10` 的真实写方法=`8919414`。

新增 **36条** 原指令执行后，旧 `89602dc` Frame 已进入真实 provider 写方法，严格停在 **`891941c: ldr x9,[x0,#0x10]`**，缺少 `provider+10=0x510010` 的 mapped-base 指针。当前 X0=`510000`、X1=`1092cf4`、W2=`2`，helper remaining=24，源 post-index 保持旧现场值 `5005d4`。provider 方法进入1次、返回0次、硬件写0次、共享 SRAM 生产0B。

PC 均省略 `fffffe0000000000`。代码、Frame、访存和原字绑定保存在 `Q/avd-community-provider/`。

## 原生类型与发布链

1. `8965fd8` 比较最终 revision=`198`；`8965fe8` 为 typed view `7b5ba90` 调 `85eccdc`；`8965ffc` 调 constructor thunk `89192a4→8919120`。
2. 构造返回后 `8966164: str x0,[x19,#0xb0]` 发布 provider 到 AppleAVD driver+b0。
3. `89669a0` 从 driver+b0 取 X2；`89669a8` 调 wrapper `899f36c`。wrapper `899f380` 保存 X2，`899f3bc/c0` 转发给 communication constructor `89d90c4`。
4. `89d90d8/e0` 保留 X2 并调 base constructor；原 `895e874` 写入 receiver+5a8。已有 helper 原 `89602c0` 读这个字段。
5. helper `89602e8` 使用 DA/diversity=`9d35` 认证 provider vptr，`8960304` 使用 IA/diversity=`5a12` 认证 `vtable+10` 并调用。
6. 目标 format8 链中字段 `7b55278` 的 raw=`80115a1201915414`，目标=`8919414`。该函数从 provider+10 取 mapped base，从 provider+c 取端序模式，最终 `8919438: str w2,[x9,x8]` 写入 mapped-base+u32(offset)；mode=2 分支先 REV，constructor 实际写 mode=1。

不是选择同样 diversity 的其他 revision 类。`target-bindings.json` 包含上述窗口、原 word、typed-name fixup 和实际 provider 方法 fixup 的 page chain。为读取该16KiB fixup page起点，需要读取同页前一 fileset 的原字；没有扫描其他页或引入其他 Bus RAM。

## 三个新执行现场

|现场|退休|结果|
|---|---:|---|
|`native-typed-allocation.json`|4|从原 revision198 factory `8965fe0` 进入 allocator；`85ecce0` 读 runtime typed flags `7b5bab8` 时缺失|
|`provider-constructor-prefix.json`|19|独立 post-allocation 组件入口 `8919120`；实际 PACDA/STR 生成 vptr，写实例字段+8=0、+c=1；在 `891916c` 消费缺失 X1 前停|
|`resumed-helper-provider.json`|13|完整恢复旧 Frame 的 PC=`89602dc`；实际认证并调用 `8919414`，在 `891941c` 缺 mapped-base 指针时停|

native typed view 的 image flags=`0x64`、image size=`0x60` 只作为静态 metadata 保存。Bus 没有这些 runtime flags、zone、stats，也没有采用 view.zone 的 image zero。`85eccf4→8027108` 的原字已绑定：后续会在 `802711c` 消费 view.zone，当前未越过更早的 live flags 读取。

provider constructor 采用明确独立组件 ABI：已经存在的局部 provider 地址 `510000` 有大小0x60的可写存储，初始正文无任何字节；这不是 typed allocator 的返回。W4=0 来自原 native callsite `8965ff8`；X1/X2/X3 没有恢复原参数，使用有标记的局部 register canary。constructor 在 **`891916c: stp x1,xzr,[x0,#0x10]`** 前停止，canary 从未写入 mapped-base 字段。provider vptr 完全由真实 `8919144..915c` 生成。原生 constructor 未完成，driver+b0 发布未执行。

随后只把真实 constructor 已生产的13B接到同一组件 Bus，vtable method 由目标镜像 fixup 物化。PAC 继续使用上轮明确软件 IA/DA/IB profile。原 helper Frame 不改寄存器，从其准确停点直接继续。`retained-original-frame.json` 和每份 checkpoint 保存该 Frame，恢复后 GPR/SIMD/FP 状态都有记录。

## mapped-base 的真实来源

`896470c` 保存 map 对象到 driver+100；`8964740` 调该对象 authenticated `vtable+78` getter，`8964744` 将其返回值存于 native `[SP+48]`。provider native caller `8965ff0` 从 `[SP+48]` 取 X1，constructor `891916c` 将它放入 provider+10。

这个 getter 返回值仍缺失。不能以 DT physical base、已有 X25 physical getter 值或设备0替代。当前真实方法尚未执行最终 STR，后续还需要 mapped-base 对应的实际可写设备 backing。

## 运行与检查

现有 WSL venv：

```text
python -B research/avd/community_provider.py
  --kernel P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload
  --previous Q/avd-community-packet/native-getter-sender-helper.json
  --output Q/avd-community-provider
```

CLI 参数应在同一命令行。`--allocation-checkpoint Q/avd-community-provider/native-typed-allocation.json` 可复用已执行的 allocation 停点，仅运行后两个新组件；本次修正新组件 canonical LR 后采用此选项，未重复已通过的 allocation 执行。

`results.json` 和 `check.json` 为 PASS。直接检查原 Frame 原样恢复、provider正文仅由三个真实 store产生、未知 mapped-base 写前停止、两次实际指针认证、typed runtime字段缺失、hardware write缺失。额外检查执行 guest指令0条，旧 reset/IRQ/92/182案例执行0次。

下一真实依赖是：typed view 的 runtime flags/zone/stats及allocation生命周期；map对象+78 getter返回；constructor剩余IOService/registry参数与原生发布；最后才是 mapped-base+1092cf4 的硬件写 backing。
