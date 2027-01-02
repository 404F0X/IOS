# Actual guard / early_random producer → retained IOBuffer zone expander

**193803条有效新增目标原指令，Unicorn与独立C通过。** 实际执行Args复制、
PE熵消费/擦除、SHA256、NIST HMAC-DRBG、`arm_init` guard发布，以及原来暂停的
zone VA选择。当前真正停点是 `K+80859e0` 读尚未生产的
`zone_submaps[Z_SUBMAP_IDX_GENERAL_0] = *(K+79d3b50)`，8B。
正常通信constructor仍暂停，成功frame资源数0。

## 原生缺口与函数输入

直接恢复 `Q/avd-communication-zone-phase/checkpoint.json.gz`。
原401/612等已通过输入重执行数0；原生guard缺失的完整Frame/RAM保存在
`Q/avd-communication-zone-entropy/native-guard-missing.json.gz`。

后续是同一Bus上的**明确首次熵初始化函数组件分支**。它继承上游空zone库存组件，
没有完成原生启动时序。64B熵必须由调用者提供，本次明确使用软件字节`01..40`；
唯一nonce输入为软件`CNTVCTSS_EL0=0x123456789abc`，不是设备采样。

该首次使用ABI接纳目标中原有的guard0、`early_random.init=0`、DRBG/bootseed BSS
和`prng_ready=0`编译期声明；每次接纳都要求本Bus相应字节尚不存在。
这些初值属于新函数组件输入，原生phase15的live值仍缺失。
输出guard和DRBG没有由Python指定，全部由原目标指令写出。

独立producer栈为`8080000..808ffff`，独立Args源为`8091000..8091187`；
它们与原allocator、factory、communication caller及活动expander栈分离。
进入producer前原expander已实际解锁并恢复preemption0。

## 真正写者与熵来源

匹配公开XNU `xnu-10063.141.1`：

- `osfmk/arm64/sptm/arm_init_sptm.c:624`：复制SPTM Args后发布`SPTMArgs`。
  实际`K+814f6f8..814f718`复制完整`0x188B`，`814f714`发布
  `K+7ad54b0 = K+79d8e68`。源对象的其他字段也是明确软件ABI，不能当原生BootArgs。
- `osfmk/prng/prng_random.c:186`：真实`early_random@81383c4`，先产生bootseed、
  配置HMAC-DRBG、读取一次nonce，再生成8B。实际`81385c8`发布init标志。
  PE消费者`8701d38`检查Args中的`randseed`和length72，消费64B并擦除原seed。
- `osfmk/arm64/sptm/arm_init_sptm.c:902..906`：原`814fe24 BL early_random`，
  `814fe28 AND ...ffffffffffff00ff`清除第二字节，**`814fe34 STR`发布guard**。
  本次实际停在`814fe38`后才原样恢复旧`81383e4` Frame。
- 原生上游是SPTM loader `73698..736d0`，由`751f0`读取
  DeviceTree `/chosen:random-seed`。本Bus没有原生loader DT/熵，边界保留；
  现有`research/apfs_pageout/zone_random_seed_semantics.md:10..30`记录完整来源。

只复用 `Q/ane-initializer-registry-seed/map/source-receipt.json` 的原指令。
SHA描述符、IV、round constants、custom digest指针均从当前21G93目标读取；
format8按接收Bus软件IA profile重定位。没有读取该组件的RAM/checkpoint。

## 实际结果与独立C

首次随机字为`da4119483fbf320d`，实际guard为`da4119483fbf000d`。
`early_random.init=1`，内核`prng_ready=0`，当前使用early HMAC-DRBG。
`native-counter-missing.json.gz`保留函数组件在真实MRS前的缺counter现场。
提供一个明确nonce后，目标实际MRS只消费一次，随后移除软件clock输入。

原zone消费者继续调用两次真实`early_random`，实际选择：

| 输出 | 目标/C一致值 |
|---|---:|
| chunk pages / runs | 1 / 3 |
| data pages / guard pages | 3 / 1 |
| guard mask / leading guard | 4 / 0 |
| 请求VA字节数 | `0x10000` |
| 缺失submap index | 2，GENERAL_0 |

独立C直接复用项目已有的语义SHA256/HMAC/NIST-DRBG实现，额外实现guard规则和
该次实际执行的sequestered sparse-guard选择；核对digest、首次及后两次生成的
最终K/V、完整guard和VA选择。整个检查没有向目标提供算法输出。
完整delta恢复与输入声明、实际写记录一致，共231548个有效RAM字节。

zone仍为`K+ab62bc0`；`zone+20=787a80`的活动expander保持，preemption0，
ticket已解锁。完整GPR/Q/SP/原communication caller/factory与native Frames
都在最终checkpoint。1条未重定位custom指针的适配诊断保存在
`diagnostic-unrelocated-custom-*`；修正为目标真实format8后，该新输入有效执行，
诊断不计入193803条有效结果。

## 下一依赖与恢复

当前Frame：`PC=K+80859e0, SP=787990, X27=2, X21=10000`。
下一原callee为`vm_map_lock@802dc10`，必须先有本Bus真实GENERAL_0 submap。
其来源是`zone_submap_init@87321e0 → kmem_suballoc@80c8e84`，
公开`zalloc.c:10060..10096`先用真实kernel_map划分范围、建立两端entry，
最后发布`zone_submaps[idx]`。这需要先前pmap/kmem/BootArgs内存域；
该初始化应在有序祖先执行，不能嵌入当前活动expander或填入另一个Bus的map。

```python
import communication_zone_entropy as entropy
state = entropy.restore(kernel, Q / 'avd-communication-zone-entropy/checkpoint.json.gz')
# state: bus.memory / frame / registers / code / caller_frame / factory_frame /
#        native_frames / input_abi / stop / stages
```

复现命令使用现有WSL venv：

```bash
python -B research/avd/communication_zone_entropy.py \
  --kernel "$P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload" \
  --results-root "$Q" --output "$Q/avd-communication-zone-entropy" \
  --entropy-hex 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40 \
  --nonce 0x123456789abc --first-use-component
```

有效缓存直接返回。新的输入必须使用新output目录；保存有效stage后修改后继时，
只恢复其实际写记录和Frame，已经通过的guest指令不重跑。
