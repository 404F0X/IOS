# Same-Bus permanent-zone publication and its real allocator successor

本段直接加载 `runs/ane-initializer-registry-pool/allocator-checkpoint.json`，
从原 **8085184 LDADDA** 前续跑；此前279/483/779条的结果直接采用。
原lookup仍保存于 **85c0920**，AP initializer消费者仍保存于 **8eb1388**。
AP boot thread **ac15d88**、TPIDR_EL1发布、entered SMR seq **2** 均来自原Bus。

## 真实生产者与入口范围

**ab61080 = zone_array[1]+80**；zone array为 **ab60f40**、stride **c0**。
真正发布者是 `zone_create_ext@808a2f8` 首次reserved-default循环中的
**808a4a8 STUR W11,[X8,#-4]**，写入 **144**；同一循环初始化38个reserved slots。
本段复用VM线已接受的目标函数map，不加载它的RAM、phase、CPU/thread或SoftwarePAC token。

公开基线为XNU **10063.141.1**，目标为 **10063.142.1**：
[zone_init_defaults](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L9174)、
[zone_create_ext](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L9434)、
[zone_init的vm.permanent调用](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L10453)。
源码保存在旧runs的 `public-zalloc.c`；目标对应关系在本次 `discovery.json`、
`zone-init-calls.asm`、`permanent-setup.asm` 及复用map的 `source-receipt.json`。

入口选实际 `zone_init` 内的 **8731b5c..8731b84** 调用块。
这10条原字自然产生X0..X4：名字 **70528e2 `vm.permanent`**、size **1**、
flags **e200000044000020**、reserved ID **1**、global block **79d3c38**。
新独立32KiB LAB栈 **790000..798000** 初值CC，入口SP **797f00**，明确LAB LR **7fff0000**。
这是同Bus上的真实constructor调用ABI；`zone_init` 更早的VM submap/metadata部分尚未执行。
新增初始内存输入均为目标image的实际静态/BSS：38个zone slots、两个计数、
all_zones_lock、zone_security_array及zone_stats_startup；初态及来源逐段记录于checkpoint。

global block invoke的真实chained-fixup **79d3c48→808adb0** 经原loader解析。
该字段为address-diversified IA、discriminator0；实际 **808a974 BLRAA X9,X8**
以完整字段地址为modifier。读取时用已声明QARMA5 LAB APIA key产生该字段的LAB编码，
随后实际调用认证消费它；独立QEMU C比较目标/完整modifier/签名。
APIA/APIB/APDA、enable和EL路由沿用源checkpoint的显式LAB profile；新路径没有硬件PAC输入。
完整真实callback **808adb0..808adcc** 设置permanent bit和elem_size1并返回。

## 已贯通的状态变化

完整 `zone_create_ext` 返回 **8731b84**，constructor内实际发布：

| 字段 | 目标产出 / writer |
|---|---|
| num_zones | **38**，808a4dc release-store |
| num_zones_in_use | **1**，808a648 |
| zone1+80/+60 | 默认lock **144**，808a4a8/4ac；+80随后经过实际ticket原子操作 |
| +10 name | **70528e2**，808a6b0 |
| +8 stats | **ac167d8**，真实CPU0的startup row1，808a6e0 |
| +28/+30 magic | **20000000**，按调整后的size8计算，808a7fc/808 |
| +38/+3a | chunk pages **1**、chunk elems **2048**，808a7ec/818 |
| +3c | **b00**，含nocaching/nocallout/permanent；callback 808adbc安装permanent bit |
| +34 | 最终elem_size **1**，真实callback 808adc4 |
| +0 z_self | **ab61000**，持实际ticket lock的808a9e0最终发布 |

constructor返回时preemption恢复 **2**，随后原allocator Frame逐寄存器恢复到 **8085184**。
它实际取锁、读空的永久VA队列，进入 **808534c zone_expand_locked**，
发布 **zone1+20=7a7ca0** 的真实栈上expander：next0、thread **ac15d88**、flags0。
永久zone不走VMPRIV设置分支。目标释放ticket lock后，preemption **2→1**；
第一层仍属于原lookup，SMR seq保持 **2**。
本段所有实际preemption写依次 **3,2,3,2,1**，两个3来自constructor自身的实际嵌套锁。

实际 **8085718 BL early_random** 后，继续复用VM线已实现的原字函数体，
只增加该lazy-init flag **abea7e0** 的实际冷启动BSS初态0。
不可变SHA256 descriptor/IV由原image loader读取，**79d8418** 的chained rebase
解析为实际IV地址 **7ad6640**。真实 `ccdigest_init@7fc0224` / `cc_memcpy@7fc0a50`
产生完整112B live digest context **7a7ac0**，包含真实32B SHA256 IV；
真实代码清零64B seed buffer **7a7b30**。

最终严格停止于 **8701d54 `LDR X21,[X8,#4b0]`**，缺真实
**SPTMArgs slot 7ad54b0** 的8字节读取。slot缺值保留；未读seed，也未返回随机数或永久内存。
真实slot发布者是 `arm_init` 的 **814f714 STR X20,[7ad54b0]**，
依赖其entry X1提供的完整SPTMArgs以及 **814f6f8..814f70c** 真实copy。
这与 [PE_get_random_seed](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/pexpert/gen/pe_gen.c#L145)
的CONFIG_SPTM ABI一致；已有metadata-only Args export没有被转作entropy输入。
hash **abf7888**、gIODTPlane **aba4208** 仍等待后继真实分配/constructor发布。

## 新检查与现场

`runs/ane-initializer-registry-permanent/checks.json`：**2例PASS**。
保存的native结果与新增路径的 **1022条原字** 比较（constructor765、allocator163、digest94），
全部GPR/SIMD/SP/PC/NZCV、完整RAM、**385次**顺序写字节一致。
16次实际PAuth操作及block fixup由既有QEMU C QARMA原语独立比较；
新增可读C比较38个defaults、完整permanent-zone命名字段/geometry/stats/self、
ticket/preemption、24B expander及112B digest/64B seed-buffer。
新map仅增加 **17条** 原字，新增ISA语义 **0**。旧套件及native主案例均不重跑。

- `zone-complete-checkpoint.json` / `zone-complete-trace.json`：完整constructor返回、原allocator已到81383c4。
- `checkpoint.json` / `trace.json`：上述基础继续94条，到真实missing-SPTMArgs-slot读取。
- `result.json`、`oracle-trace.json`：最终边界及新增原字逐条结果。

下面命令重建本段；已通过结果交付时无需重跑。VM两个map为已接受的目标map输入。
两次resume分别加载各自保存Frame，第二次不重放constructor/allocator。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
K=$P/vm-vfs-upl/evidence/target/kernelcache.macho
FW=$P/runs/2026-12-09-ane/payload.bin
OUT=runs/ane-initializer-registry-permanent
$PY -B research/ane_sender/initializer_registry_permanent_discover.py --kernel "$K" --artifact-root "$P" --output "$OUT"
$PY -B research/ane_sender/initializer_registry_permanent_build.py --kernel "$K" --payload "$FW" --artifact-root "$P" --base-directory runs/ane-initializer-registry-pool/map --discovery "$OUT/discovery.json" --output "$OUT/map"
ARGS="--kernel $K --payload $FW --artifact-root $P --map-directory $OUT/map --registry-map-directory runs/ane-initializer-registry/map --vm-map-directory runs/apfs-map-entry-zone --output $OUT"
$PY -B research/ane_sender/initializer_registry_permanent.py $ARGS --source-checkpoint runs/ane-initializer-registry-pool/allocator-checkpoint.json
cp "$OUT/checkpoint.json" "$OUT/zone-complete-checkpoint.json"
cp "$OUT/trace.json" "$OUT/zone-complete-trace.json"
$PY -B research/ane_sender/initializer_registry_permanent.py $ARGS --source-checkpoint "$OUT/zone-complete-checkpoint.json" --prefix-trace "$OUT/zone-complete-trace.json" --random-map-directory runs/apfs-zone-early-random
$PY -B research/ane_sender/initializer_registry_permanent_check.py $ARGS --source-checkpoint runs/ane-initializer-registry-pool/allocator-checkpoint.json --random-map-directory runs/apfs-zone-early-random --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```
