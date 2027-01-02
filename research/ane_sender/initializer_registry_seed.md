# ANE自身Bus的真实entropy、HMAC-DRBG及永久allocator续跑

从已接受的`runs/ane-initializer-registry-permanent/checkpoint.json`，
原PC`8701d54`、AP thread`ac15d88`、digest`7a7ac0`、seed buffer`7a7b30`继续。
下文目标地址省略`fffffe0000000000`。

## 实际路径和产出

1. 独立LAB Args输入经真实`arm_init`片段`814f6f8..814f718`，
   将全部`0x188`字节复制到`79d8e68`，真实STR将该地址发布到`7ad54b0`。
   然后恢复保存的原`8701d54` Frame，原线程/SMR/永久zone均来自ANE自身Bus。
2. 真实PE entropy消费者验证`randseed`、复制64字节并清除Args中的entropy。
   目标SHA256生成bootseed
   `20a7ec84684f7fe124cb3727d049734ab0b7da2f52fcafbcef989ecfd91e870b`。
   缺counter样本时，真实`8138544: d53be0ca`严格停；保存该现场后才提供单次LAB样本。
3. 真实HMAC-DRBG初始化、生成及更新执行到`8138680 RETAB`，
   由ANE既有QARMA LAB上下文认证后返回原调用者`808571c`。
   首次随机数`da4119483fbf320d`；digest112字节与seed buffer64字节已由目标清除。
4. 同一Bus/原Frame继续完整`zone_expand_locked`，再调用4次真实early_random。
   五次输出字节依次为`0d32bf3f481941da`、`d2593a6bd3994f71`、
   `79c6fa971022989d`、`8c97926b827e4793`、`daabf5ef360d6928`。
   最终DRBG reseed counter为6；key为
   `5c5d872261b2890f5e7be05b72aeccd61a813cd8935bce70e026a77fb92b4618`，
   value为`67d52b3eece13bf56a59c1e14cbcff9e8bb37f94df49f889ba9147aa72121bcf`。

最终严格边界是`80859e0: LDR X24,[X8,X27,LSL#3]`，
`X8=79d3b40`、`X27=0`，缺`zone_submaps[0]`的真实vm_map。
目标后继`80859e8 BL802dc10`锁该map，随后读取首/末vm_map_entry；
与版本匹配公开`zone_submap_alloc_sequestered_va`吻合。
公开源码`runs/apfs-map-entry-zone/public/zalloc.c:4127`是对应锁调用，
`:10096`是`zone_submap_init`经真实`kmem_suballoc`及guard-entry创建后的发布。
最终preemption=1、SMR sequence=2；原lookup Frame仍为`85c0920`，
initializer消费者仍为`8eb1388`；OSSymbol hash及gIODTPlane等待分配继续。

## 明确输入和加载口径

- 独立`0x188`B Args输入`770000`，entropy为字节1..64；格式由已接受的
  `zone_random_seed_support.lab_entropy_args`生成。入口是实际copy/publisher片段ABI，
  enclosing arm_init/loader调用者尚未接通。
- publisher输出`79d8e68[0x188]`、slot`7ad54b0[8]`为显式可写storage；
  独立LAB stack`760000..768000`。以上初值和原暂停Frame完整保存在checkpoint。
- ANE自己的kernel image声明初始`ab2f590..ab2f6d0` DRBG BSS和
  `abea7e1..abea801` bootseed BSS。cold-case `prng_ready@79d83e8`在实际
  `81385d0`读取，值取自身image的0；本生命周期尚未执行register_and_init_prng。
- SHA descriptor、`7ad6620..7ad6760`完整320B hib_const、
  `ccdrbg_nisthmac_custom@ab2f6d0`来自自身image和真实fixup。
  `79d8418/420/428`按实际字段认证参数重定位；
  chkstk`79c4000`使用IA、完整字段地址modifier。
- `CNTVCTSS@8138544`仅消费一次明确LAB样本`0x123456789abc`；
  新MRS TPIDR_EL1站点沿用自身已实际发布的AP线程。
  `DC ZVA@7fc0c48`绑定实际字`d50b7423`，显式LAB granule=64B。
- PAC仍是ANE原有QARMA LAB IA/IB/DA profile及显式控制路由。
  VM support只复用2146条目标算法词/translator，Frame/Env口径800/48B；
  不导入VM RAM或PAC token。

## 新检查和保存结果

新结果根：
`C:\Users\Color_Fox\apple-research-generated\20261210\ane-initializer-registry-seed`
（WSL同名`/mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-initializer-registry-seed`）。
F盘同名路径以junction连接C盘正式结果；已清除重复副本与废弃中间probe，未重跑native种子路径。

`checks.json` **PASS**：自身新增路径277092条动态原字，全部GPR/SIMD/SP/PC/NZCV、
完整自身RAM及17255次顺序写字节一致。实际PAC站点与认证fixup由独立QEMU C QARMA对照；
可读C使用相同显式entropy/counter，独立比较publisher、seed消费清除、SHA256、
五次DRBG输出/最终key/value/counter。新完整allocator map1164词，core map2146词。
新ISA语义只有`8085834 FMOV D0,X8`、`8085838 CNT V0.8B,V0.8B`、
`808583c UADDLV H0,V0.8B`；另以rich input运行该3词一次，比较upper-zero/SIMD/NZCV。
旧VM110k及旧ANE套件采信已过结果。

- `publisher-checkpoint.json`：真实Args发布后、恢复原Frame之前。
- `strict-counter-checkpoint.json`：无counter默认严格边界。
- `random-return-checkpoint.json`：真实RETAB到原`808571c`。
- 最终`checkpoint.json`保留完整allocator continuation；此前prefix/boundary中间副本已清理。
- `checkpoint.json` / `trace.json`：最终同Bus缺zone-submap边界；
  与历史文件名`checkpoint-checkpoint.json` / `checkpoint-trace.json`内容相同。
- `result.json`、`checks.json`：字段产出、counter消费及新检查。

重建/续跑命令如下；已保存结果无需为了交付重跑。`OUT`选有空间的输出目录。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
K=$P/vm-vfs-upl/evidence/target/kernelcache.macho
FW=$P/runs/2026-12-09-ane/payload.bin
OUT=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-initializer-registry-seed-new
$PY -B research/ane_sender/initializer_registry_seed_build.py --core-directory runs/apfs-zone-random-seed --output "$OUT/map"
$PY -B research/ane_sender/initializer_registry_seed_allocator_build.py --artifact-root "$P" --run-root "$OUT/allocator-map"
ARGS="--kernel $K --payload $FW --artifact-root $P --map-directory runs/ane-initializer-registry-permanent/map --registry-map-directory runs/ane-initializer-registry/map --vm-map-directory runs/apfs-map-entry-zone --random-map-directory runs/apfs-zone-early-random --core-map-directory $OUT/map --allocator-map-directory $OUT/allocator-map --output $OUT"
$PY -B research/ane_sender/initializer_registry_seed.py $ARGS --source-checkpoint runs/ane-initializer-registry-permanent/checkpoint.json
$PY -B research/ane_sender/initializer_registry_seed.py $ARGS --source-checkpoint "$OUT/strict-counter-checkpoint.json" --prefix-trace "$OUT/strict-counter-trace.json" --lab-counter 0x123456789abc
$PY -B research/ane_sender/initializer_registry_seed_check.py $ARGS --source-checkpoint runs/ane-initializer-registry-permanent/checkpoint.json --retained "$OUT" --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```
