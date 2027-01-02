# AP205程序地址的实际IOSurface/DMA生产链

新结果位于`C:/Users/Color_Fox/apple-research-generated/20261210/ane-program-load`。
加载已接受的ANE seed checkpoint，保留其自身Bus、AP thread`ac15d88`、
原QARMA LAB上下文和暂停的永久allocator Frame；本段不执行旧seed/AFPP路径。
目标地址下文省略`fffffe0000000000`。

## 已恢复的参数与服务关系

`8f0656c`从外来命令`+18`读取surface ID，`8f06574`取H11ANEIn`+220`的driver，
`8f06578`检查driver`+ca`，随后把命令`+14`的flags交给完整`8f03f54`。
该函数以driver`+e130`找到H11ANEIn；`8ea7a60`创建的描述符holder实际类型是
`OSValueObject<H11ANESharedMemorySurfaceParams>`，metaclass位于`acba178`，
类型字符串`731ccf4`；未初始化的metaclass不能作为现成对象使用。

`8f03fdc..3ff0`把driver`+350`、surface ID、真实GOT所指`kernel_task@7ad2790`
交给IOSurface`a182ec4`。内部`a182f80`先取root`+400`锁，再查task对象缓存/数组。
完整leaf`a1739e4`以`LDR X0,[X0,#30]`返回surface的memory descriptor。
`8f04278..280`把另一个surface getter`a173b50`的返回值截为u32后写mapping descriptor`+0`。

实际`8f042cc..42e8`调用`8ea7b0c`，ABI为：

| 寄存器 | 实际参数 |
|---|---|
| X0 | driver |
| X1 | IOMemoryDescriptor |
| X2 | mapping descriptor+30，输出DMA-command对象 |
| X3 | mapping descriptor+10，输出IOVM地址 |
| X4 | driver+358的IOMapper |
| X5 | 1 |

`8ea7b0c`根据driver`+e118`选择32/64位格式。它从driver`+368/+370` command pool取对象；
缺可复用对象时，以真实`8656af0 IODMACommand::withSpecification`创建。
该调用的output callback来自两个真实GOT：`7c26da0→8653970 OutputHost32`、
`7c26da8→8656dc0 OutputHost64`。二者分别写8B/16B segment并真实返回1。
command的认证vtable`+88`绑定memory descriptor，`+b8`生成IOVM segments。
`8ea7f3c..f58`读取两个scratch格式，按`variant>6f`选择地址，
先写descriptor`+10`，再写descriptor`+30`。

因此AP205地址的直接生产服务是**IODMACommand生成的IOVM segment**；
程序字节本身不能产生该地址，还需要真实memory descriptor、IOMapper及prepared DMA状态。
固定版本公开来源：[IODMACommand.cpp](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IODMACommand.cpp)
的withSpecification、genIOVMSegments及OutputHost32/64；
[IODMACommand.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/IOKit/IODMACommand.h)
的gen32/64IOVMSegments及Segment32/64 ABI。目标对应词保存在唯一discovery/map receipt中。

## 实际执行与边界

主案例从完整`8ea7b0c`入口执行。函数ABI显式给opaque memory-descriptor和mapper标识，
不映射其对象/backing；descriptor输出storage及独立AP栈为CC初态。
真实函数已保存caller寄存器/stackguard，清零offset/count及两种segment scratch，
经真实TPIDR_EL1线程和kdebug cold-disabled分支返回，停在：

**`8ea7b98 LDR W8,[X26]`，X26=`29e118`，缺driver硬件variant四字节。**

`checkpoint.json`是该同Bus现场，`trace.json`只存本段新访问/PAuth，
原永久allocator Frame保存于`initializer.program_surface.paused_allocator_frame`。
两个trace控制字段取自身kernel image的cold初值0；热trace分支保持未映射边界。
stackguard、AP线程和LAB key路由沿用原输入；variant不补值。
当前程序IOVA、ANEH backing、surface对象及DMA prepared状态仍待真实producer。
controller`+244/+245`均0；AP205运输/固件消费继续沿用已有checkpoint，未被本段测试输入接通。

另三个有限外部调用ABI执行到准确读取边界，结果只记在checks摘要：

- `8ea7a60`真实holder factory→`8ea7a78`，缺metaclass`acba178`。
- `a182ec4`真实IOSurface lookup→`a182f98`，缺显式external root`+400`锁。
- `8f0656c`真实caller在显式测试surface ID下→`8f06578`，缺driver`+ca`。

## 新检查

`checks.json` **9例PASS**：上述4条新路径、完整IOSurface getter、完整OutputHost32/64、
两个32/64选择边界。比较全部GPR/SIMD/SP/PC/NZCV、完整自身RAM及顺序写字节；
实际PAuth由独立QEMU C QARMA比较。可读C独立比较调用参数、stack locals、getter、
segment formatter及IOVM地址/command输出顺序。后5个有限ABI案例的33条原字已执行比较；
前4例在首次检查通过，修正Unicorn返回sentinel页映射后用`--resume`跳过。
新增core-only map1128词，复用旧ISA，未复制旧map或旧全RAM结果。
有限segment值只进入新oracle，不交给真实AP205/固件请求。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
OUT=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-program-load
K=$P/vm-vfs-upl/evidence/target/kernelcache.macho
FW=$P/runs/2026-12-09-ane/payload.bin
$PY -B research/ane_sender/program_surface_discover.py --kernel "$K" --artifact-root "$P" --output "$OUT"
$PY -B research/ane_sender/program_surface_build.py --payload "$FW" --artifact-root "$P" --base-directory runs/ane-initializer-registry-seed/map --discovery "$OUT/discovery.json" --output "$OUT/map"
ARGS="--kernel $K --payload $FW --artifact-root $P --source-checkpoint runs/ane-initializer-registry-seed/checkpoint.json --output $OUT"
$PY -B research/ane_sender/program_surface.py $ARGS
$PY -B research/ane_sender/program_surface_check.py $ARGS --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```

当前结果直接加载即可；上述命令供新增输入重建，已有通过案例无需重跑。

## T8132配置字段的真实写者

`program_variant.py`接续同一个driver身份`0x290000`和保留的ANE/AP Bus，
单独保存原DMA消费Frame。目标设备树`/device-tree/arm-io/ane`包含
`compatible=ane,t8132exclave`、`ane-type=0x100`和`pmp-virt-notify=1`。

完整`initializeANESoCConfig@8eb1904`入口先实际清零driver`+e118/+e120`，
停在`8eb194c`读取尚未构造的IORegistry provider`driver+1f0`。这里的零是
进行中的初始化状态。独立的`OSData::getBytesNoCopy`返回ABI把原始DT的四字节
交给真实`8eb1a5c/1a60`读取并发布到driver`+15c`；随后在明确的
`aneType`启动参数不覆盖分支中，从`8eb1b58`的配置选择后缀执行到实际分配服务。
IORegistry/OSData对象、启动参数解析和中间日志调用仍作为该后缀入口的外部依赖。

实际`ane-type=0x100`选择`8eb2180`的T8132分支，产生：

| driver偏移 | 目标写入 |
|---|---|
| `+e118` | `0xc0`，写者`8eb2184`；DMA的32/64位选择字段 |
| `+158` | `7` |
| `+3a28` | 配置地址常量`0x380700000` |
| `+348` | `0x700000` |
| `+3a48` | 配置地址常量`0x381200000` |
| `+35bc` | `6` |

目标代码还复制自身镜像的8B/16B配置常量并设置两项表指针。下一停点是
`85ed560`，实际参数`X0=7c2efc0`、`X1=0x60`，即96B类型化配置表分配。
配置初始化尚未返回，原DMA Frame和`controller+244/+245=0`保留。

输出在`C:/Users/Color_Fox/apple-research-generated/20261210/ane-program-variant/continued/`。
新增3段共63条实际执行的原始指令与Unicorn比较全部GPR/SIMD/SP/PC/NZCV、
完整自身RAM及顺序写字节，通过；PAC复用已验证的显式LAB provider。
`checkpoint.json`保存源现场引用、新Frame与RAM差量，`checks.json`保存结果。

`program_variant_allocation.py`从这份现场继续，执行真实
`IOMallocTypeVarImpl@85ed560`的6词wrapper，再接既有`kalloc_ext@8026c54`
代码实现；Bus、AP栈、已发布配置和原DMA Frame均沿用ANE自身现场。
实际请求为带标记view`7c2efc1`、96B、flags`0x1f1004`、site0，
对应公开基线`IOLib.cpp`中的`Z_WAITOK | Z_ZERO`与内存tag。

新增16条实际执行原字比较通过，停在`8026c88`读取type view的flags
`7c2f008`。这份类型元数据的启动生产者尚未接入，冷镜像字节没有作为运行期
flags补入。输出在同级`allocator/`；原DMA仍暂停，配置表尚未分配。
checkpoint以相对引用保留前一份差量，恢复时保留该两层顺序。

可读实现见`program_variant.c:ane_t8132_config_prefix`：保留11次目标字段写入、
三次原镜像常量读取及真实类型化分配请求，调用者负责完成后续分配。
`program_variant_readable_check.py`使用已保存目标trace离线比较完整自身RAM、
全部顺序读写字节与请求参数，通过；该检查重新执行目标指令数为0。

`type_view_producer.py`进一步把缺失view绑定为`site.H11ANEThermalSensorEntry`。
目标Fileset启动路径的真实`872ef9c`会给flags置`KT_PROCESSED(0x8000)`，
再由`872d97c`消费活态数据堆并分配zone索引。该组件提供严格的真实启动游标续接入口，
当前尚未把它作为已完成的运行期flags生产者。

完整caller中的provider写者已实现：`8eb3144..3154`从GOT `7c26dc8`
经AppleARMPlatform文件内常量`7b3ed70`，得到metaclass地址`ac85c48`，
把X20交给helper `857da14`；`8eb3158`才将真实返回值写入driver`+1f0`。
两级引用都是未认证的文件重定位；metaclass对象具有独立的构造生命周期。
`provider.py`已实现空指针、缺对象、实际vptr后缀三条分支，经原getMetaClass/
safeMetaCast发布并到`8eb1308`；8B后缀组件只提供vptr。`provider_construct.py`
从真正实例constructor `88b0980`执行base和derived写者后，停在instanceCount读取；
独立metaclass constructor已生产size/计数/继承字段，停在ExpansionData的类型视图。
完整对象和两条constructor尚未返回，原DMA和完整initializer继续保持暂停。
