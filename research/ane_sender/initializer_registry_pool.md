# OSSymbolPool hash producer and permanent-zone dependency

从 `runs/ane-initializer-registry-thread/checkpoint.json` 保存的 **85c0920** 开始，
保留同Bus的AP boot thread、lookup Frame和entered SMR状态。旧279/483条及其检查直接采用。

## 实际写者

公开XNU `10063.141.1`（目标 `10063.142.1`）的
`OSSymbol::initialize()` 为symbol zone启用SMR，随后placement-new `OSSymbolPool`；
pool constructor初始化mutex、`smr_hash_init(&_hash,4096)`、huge列表及thread call。
目标 **85c0394..85c04ec** 将这些代码内联到OSSymbol metaclass启动constructor：

1. `85c03c0 → 857d86c`，真实base `OSMetaClass` constructor。
2. 由 `85c03d8 PACDA` 安装派生metaclass vptr；`85c0404 → 80903bc` 为symbol zone启用SMR。
3. `85c0408/40c` 产生真实pool地址 **abf7878**；mutex及lock-group字段由目标写入。
4. `85c0454..46c` 产生typed variable-site、**0x8000** 字节、flags **0x84**，调用 **8026c54**。
   这是4096个8字节bucket head的真实分配请求。
5. `85c0470..478` 形成 **0x34** 高16位order及真实allocator pointer低48位，
   `STP X8,XZR,[X19,#10]` 发布 **abf7888** 的 `smrh_array` 与count/resizing初态。

消费者 `85c0920` 正在等待这个encoded-array字。尚未执行第5步；bucket内存由真实allocator生产才可继续。
目标完整constructor和直接allocation/SMR callees已纳入map，没有bucket或lookup成功fixture。

源码对照：
[OSSymbol.cpp](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/libkern/c++/OSSymbol.cpp#L153)、
[smr.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/smr.c#L2279)、
[OSMetaClass.cpp](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/libkern/c++/OSMetaClass.cpp#L574)。
目标完整函数、bounded references、typed-site初态在本次runs的 `discovery.json` / `*.asm`。

## 已执行的生产链

新constructor Frame使用独立32KiB栈 **7b0000..7b8000** 初始CC，LR=7fff0000为明确LAB调用ABI；
函数无有效传入参数，class object/name/parent/class-size全部由真实目标指令产生。
默认运行严格停在 **857d8a4 PACDA X16,X17**，保存 `strict-checkpoint.json`。

可选 `--lab-apda` 为这两个实际PACDA site绑定独立、公开的QARMA5 LAB APDA key profile。
APIA/APIB及EL1/EL2/EL3路由继续沿用已有明确LAB配置；APDA的enable、key、scope另行显式声明。
modifier是目标X17产生的object地址与cda1 discriminator；没有软件token或硬件PAC声明。
默认缺真实APDA上下文仍在原字停止。

从该strict现场只继续新增后缀，真实写出：

- **aba1968+0**：由实际PACDA产生的base metaclass vptr；
- **+10**：真实父类地址 **aba1990**；
- **+20/+24**：class size **32**、instance count **0**。

然后 `857d8d0 → 8027108` 为ExpansionData申请typed allocation，真实flags **8004**；
在 **802711c** 读取typed-site **7ae47a0** 的动态zone word缺值。
该状态保存为 `lab-checkpoint.json`，原lookup依旧preemption=1/SMR seq=2。

沿真实写者继续：公开 `kalloc_type_assign_zone_fixed()` 发布 `kt_zv.zv_zone`；
它受 `kalloc_init` 的heap/zone/type-view初始化支配。
实际startup表已确认的allocator入口 **872d778** 被作为独立真实callback调用，
当前constructor Frame完整保存在 `allocator_bootstrap.constructor_frame`。
新callback使用独立32KiB栈 **7a0000..7a8000** 初始CC、明确LAB LR；所有heap和size参数仍由目标生成。

`872d778 → 872f704 → 8497b1c scnprintf → 8085140` 实际产生：

- **ac14ab8** 的22个size class：16、32、48、64、…、24576、32768；
- **ac14b20=0x8000**；
- stack **7a7e20** 的真实 **`kalloc.16\0`**，formatter返回9；
- 永久zone **ab61000**、本次名字分配大小 **10**、alignment mask **0**。

途中遇到已确认的 `_doprnt_truncates` 读取，直接复用目标S_ZEROFILL初态；
从保存8036a78继续，没有重放此前formatter路径。
新 `8085170 MRS X25,TPIDR_EL1` 读取此前真实MSR发布的同一AP thread。
随后目标实际将preemption **1→2**，第二层属于尚未返回的永久allocator；原lookup仍占第一层，SMR seq保持2。

最终 **8085184 `LDADDA W8,W8,[X19]`** 首次读取永久zone的ticket lock
**ab61080**（4字节）缺值，停止于原PC；原子RMW未提交。
最终同Bus现场是 **`allocator-checkpoint.json`**，新trace为 **`allocator-trace.json`**。
原lookup Frame仍为85c0920，原AP initializer仍保存在8eb1388；gIODTPlane和hash保持缺值。

这个lock的真实生产者已由VM线commit **4866b93** 实现：
`zone_create_ext 808a2f8` 内的首次38个reserved-default循环，
**808a4a8** 将144写入每个zone+80；zone array **ab60f40**，永久zone为index1。
可复用 `research/apfs_pageout/map_entry_zone*` 的原字模型；本例未跨组件复制其RAM、phase或对象。
完整永久zone的创建来自公开 `zone_init()`，之前还需真实VM submap/metadata资源：
[zalloc.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L10400)。
下一段应生产同域zone/lock再从8085184继续，不能把缺值改成0或144。

## 新检查

`checks.json` **3例PASS**，只加载新增native保存结果：
779条新执行原字（constructor 43、allocator 736）与Unicorn比较，
全部GPR/SIMD/SP/PC/NZCV、完整RAM、142次顺序写字节和静态存储定义时机一致。
首次PACDA前同时核对默认strict checkpoint；LAB PACDA值由既有QEMU C signer独立计算。
可读C比较metaclass字段、typed flags、22个size class及名字。
完整新map **858条**，唯一新增ISA为 **8085314 ADD X0,X8,W21,UXTH**；
另用一条原字检验低16位截断、64位回绕和不修改NZCV。旧279/483及其他旧套件未重跑。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
K=$P/vm-vfs-upl/evidence/target/kernelcache.macho
FW=$P/runs/2026-12-09-ane/payload.bin
OUT=runs/ane-initializer-registry-pool
$PY -B research/ane_sender/initializer_registry_pool_discover.py --kernel "$K" --artifact-root "$P" --output "$OUT"
$PY -B research/ane_sender/initializer_registry_pool_build.py --kernel "$K" --payload "$FW" --artifact-root "$P" --base-directory runs/ane-initializer-registry-thread/map --discovery "$OUT/discovery.json" --output "$OUT/map"
ARGS="--kernel $K --payload $FW --artifact-root $P --map-directory $OUT/map --registry-map-directory runs/ane-initializer-registry/map --output $OUT"
$PY -B research/ane_sender/initializer_registry_pool.py $ARGS --source-checkpoint runs/ane-initializer-registry-thread/checkpoint.json
$PY -B research/ane_sender/initializer_registry_pool.py $ARGS --source-checkpoint "$OUT/strict-checkpoint.json" --prefix-trace "$OUT/strict-trace.json" --lab-apda
$PY -B research/ane_sender/initializer_registry_pool.py $ARGS --source-checkpoint "$OUT/lab-checkpoint.json" --prefix-trace "$OUT/lab-trace.json" --lab-apda --bootstrap-allocator
$PY -B research/ane_sender/initializer_registry_pool_check.py $ARGS --source-checkpoint runs/ane-initializer-registry-thread/checkpoint.json --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```
