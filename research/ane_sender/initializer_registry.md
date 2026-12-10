# gIODTPlane真实生产者及首个线程资源边界

**fffffe000aba4208是`const IORegistryPlane *gIODTPlane`**，存放IODeviceTree plane，
不是root entry。公开对照沿用XNU10063.141.1：

- [IODeviceTreeSupport.cpp:132](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IODeviceTreeSupport.cpp#L132)：
  `IODeviceTreeAlloc`调用`IORegistryEntry::makePlane(kIODeviceTreePlane)`后发布gIODTPlane。
- [IORegistryEntry.cpp:201](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/iokit/Kernel/IORegistryEntry.cpp#L201)：
  makePlane先生产五个OSSymbol key，再真实分配/初始化IORegistryPlane并注册到gIORegistryPlanes。
- [OSSymbol.cpp:438](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/libkern/c++/OSSymbol.cpp#L438)：
  withCString经strnlen进入symbol pool；199行findSymbol对短名字复制到栈，再进入SMR hash查找。

目标对应：**85ef88c BL85fdd6c**，实际名字由884/888从image产生为`IODeviceTree`；
**85ef894 STR X0,[X27,#208]**是gIODTPlane发布指令。
AP消费者 **8eb1388 LDR X1,[X26]**随后将plane作为X1传给**85f53b8 fromPath**。
新发现工具追踪ADRP基址活性，过滤后续寄存器覆盖的同offset store。

## 完整函数与实际执行

新增map为5个完整目标函数，共**1765词**，复用14904词，unsupported=[]：

| 函数 | 目标范围 | 词数 |
| --- | --- | ---: |
| IODeviceTreeAlloc | 85ef82c..85f0784 | 982 |
| IORegistryEntry::makePlane | 85fdd6c..85fe0f4 | 226 |
| IORegistryEntry::fromPath | 85f53b8..85f56d0 | 198 |
| OSSymbol::withCString | 85c191c..85c1b34 | 134 |
| OSSymbolPool::findSymbol | 85c0828..85c0bac | 225 |

`initializer_registry.py`从**完整IODeviceTreeAlloc入口85ef82c**执行，
复用原R77字符串/分配实现、前段同Bus及明确LAB PAuth/guard。
生产者是独立的实际调用Frame：新32KiB栈7e0000..7e8000初始CC，SP7e7f00；
X0=0沿用既有明确无DT的startup输入，在当前边界前未访问dtTop。
入口LR=7fff0000为明确LAB调用ABI，内部各层LR由真实BL生成。
保存的AP消费Frame保持原PC1388，尚未恢复。

目标实际贯通：

`85ef82c IODeviceTreeAlloc → 85fdd6c makePlane → 85c191c withCString → 85c0828 findSymbol`。

真实strlcpy/strlen/strnlen/memcpy生成**IODeviceTree\0**及长度**12**；
symbol pool对象地址由目标产生为**abf7878**，短名字复制到真实SMR查找栈buffer。

首个真实边界是 **85c08ec，原字d538d088，MRS X8,TPIDR_EL1**。
其后目标依次需要thread+1a8 preemption计数、thread+1a0 CPU对象和CPU编号以进入SMR。
当前缺实际AP线程/CPU上下文，所以原PC严格停止；没有填TPIDR、symbol lookup结果或plane对象。
实际89次写入均已保存；plane分配、注册及85ef894发布还未发生。
**gIODTPlane保持缺值，原consumer仍在8eb1388。**

最终现场：`runs/ane-initializer-registry/checkpoint.json`，top Frame是生产者；
原AP Frame在`initializer.consumer_frame`，producer入口/明确输入在`initializer.registry_producer`。
初次到strlcpy发现R181不是R77的传递代码副本，接入原R77 map后从已保存8125fcc继续；
初段保存为`local-map-prefix-{checkpoint,trace}.json`，未重放此前指令。

## 新检查

`runs/ane-initializer-registry/checks.json` **1例PASS**：新生产者前缀279条实际执行指令
对照Unicorn原字，PAuth指令采用既有QEMU C LAB sign/auth；全部GPR/SIMD/SP/PC/NZCV、
完整RAM及89次写入的顺序字节一致。独立可读C核对真实plane名字、长度和两个目标栈副本。
Unicorn停在原MRS前，不提供当前线程寄存器。
checker只加载native保存输出，旧formatter/GOT/PAuth/mode/AFPP检查均未重跑。
本轮新ISA语义0；新LAB绑定仅覆盖这些实际构造/字符串函数site。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/initializer_registry_discover.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --artifact-root "$P" --output runs/ane-initializer-registry
$PY -B research/ane_sender/initializer_registry_build.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-initializer-got/map --discovery runs/ane-initializer-registry/discovery.json --output runs/ane-initializer-registry/map
$PY -B research/ane_sender/initializer_registry.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --source-checkpoint runs/ane-initializer-format/checkpoint.json --map-directory runs/ane-initializer-registry/map --output runs/ane-initializer-registry
$PY -B research/ane_sender/initializer_registry_check.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --source-checkpoint runs/ane-initializer-format/checkpoint.json --map-directory runs/ane-initializer-registry/map --output runs/ane-initializer-registry --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```

现有交付结果由两段native现场组成，其check命令另传
`--prefix-trace runs/ane-initializer-registry/local-map-prefix-trace.json`；
新建case已直接包含R77，单段输出不传此参数。
[AP线程与早期SMR后继](initializer_registry_thread.md)已执行真实boot-thread发布者和SMR初始化，
从保存的85c08ec推进至85c0920，下一依赖是OSSymbolPool::_hash的实际初始化。
