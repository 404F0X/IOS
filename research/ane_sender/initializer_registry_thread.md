# AP boot thread / early SMR dependency

从已保存 `runs/ane-initializer-registry/checkpoint.json` 的 **85c08ec** 继续，
旧 plane 前缀279条及此前 formatter/GOT/PAuth/mode/AFPP检查直接采信。
本块实际生产AP boot thread / BootCpuData及早期SMR域，然后恢复同一个
symbol-pool Frame，执行到 **85c0920** 的真实运行时 pool hash 缺值。

## 线程与SMR ABI

复用 `research/xnu_bootstrap` 和外部R182原字实现：

- `814f730..818` 真实内联 `cpu_data_init` 初始化静态 **ab4c630**。
- `814f998..9a4` 产生该CPU地址并发布CPU编号，沿用既有明确CPU0冷启动输入；
  W8读自目标 `master_cpu` 镜像初值 `7a78db8`。
- `814f9fc..fa50` 从真实模板 **79d3488** 复制 **0x578** 字节至静态
  boot thread **ac15d88**，设置state/id、`thread+198=0`、`+1a0=BootCpuData`。
  `ab2c7f0` 的真实非认证format8 fixup指向 **abc8240**，目标在那里发布thread。
- 完整 `7fc5a44..a64` 由真实MSR发布 `TPIDR_EL1=ac15d88`，
  由 `CPU+428`、`thread+130` 发布两个EL0线程寄存器，并写 `CPU+28=thread`。
  `814fa4c` 清零preemption count；provider只接受这些真实MSR/MRS site。

`85c08ec` 的ABI是AP当前thread；其后读取thread+1a8 preemption、
thread+1a0 CpuDatap、CPU+0 signed16 cpu_number。
`smr_iokit` 在公开源码中是 `smr_system` 的别名。
目标域 **ab3e180** 的clock读/写序列初值都是2，
**+10** 是per-CPU表指针，**+20** 是早期单CPU读序列。
目标与公开 `smr.c::__smr_domain_init/__smr_enter` 的布局、128字节步长吻合。

目标startup表 `ac70458` 的rank=ffffffff、subsystem=1，
函数fixup指向 **87309b8**，参数fixup `ac70468` 指向 **ab3e180**；
另一项subsystem=7用于后期分配。
本块通过明确函数调用ABI执行完整 **87309b8..8730a90**：
实际读取目标cold `startup_phase=0`，通过真实TPIDR/CPU计算，
在 `8730a18` 发布 `smr_pcpu=ab3e1a0`，真实RETAB返回。

公开对照为Apple XNU `10063.141.1`，目标为 `10063.142.1`：
[arm_init.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm/arm_init.c#L438)、
[smr.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/smr.c#L534)、
[smr.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/smr.h#L832)。
下载源码和目标provenance保存在本次runs目录；实际行为以目标原字为准。

## 明确输入与实际结果

这是所需启动依赖的**冷启动前置片段**，使用目标镜像的CPU0/phase0初态，
与既有bootstrap输入一致。只执行上述所需生产者和首次早期SMR callback，
尚未执行完整boot dispatcher或subsystem=7的SMR后期分配callback。
这条早期分支由实际目标条件选择；没有构造运行时扩容或完整启动履历。

新增输入仅有目标静态存储/模板/常量/真实非认证重定位的镜像字节，
以及独立32KiB LAB栈 `7d0000..7d8000` 初始CC、明确调用者返回地址 `7fff0000`。
原有AP LAB IA/IB/guard继续沿用；线程寄存器由真实MSR赋值。
静态CPU/thread初始BSS与真实thread模板由仓库StrictImage读取，
没有host填写最终thread字段、vptr或SMR lookup返回值。

恢复的同一symbol-pool Frame实际执行13条：preemption **0→1**，
SMR CPU读序列 **0→2**，执行 `DMB ISH`，随后在
**85c0920 `LDR X8,[X22,#10]`** 读取 **abf7888** 的8字节失败。
该字段是 `OSSymbolPool::_hash` 运行时状态，需要其真实初始化生产者。
现场仍处于SMR critical section，不能直接重跑SMR enter；下一步应补pool初始化后从原PC续跑。
gIODTPlane仍缺值，原AP initializer Frame仍保存在 `initializer.consumer_frame` 的 **8eb1388**。

[符号池初始化后继](initializer_registry_pool.md)已定位真实hash发布者，
执行元类及kalloc bootstrap至永久zone锁生产依赖；lookup的第一层SMR状态继续保留。

`checkpoint.json` 保存483条新执行指令/224次目标写入后的同Bus现场；
`trace.json` 保存所有新生产与消费段。中途补入已交付registry map后，
直接从保存的85c08ec继续，未重放旧279条。

## 新增检查与使用

`checks.json` **2例PASS**：483条新路径原字在Unicorn执行，
既有QEMU C LAB sign/auth处理实际PAC site，所有GPR/SIMD/SP/PC/NZCV、
完整RAM和224次顺序写字节一致；可读C独立比较完整boot-thread字节、
早期SMR指针和enter字段效果。
完整新函数54条均已纳入map；唯一新增ISA是晚期分支 **8730a80 STLUR**，
另用一条原字比较地址、8字节存储及寄存器效果。
内存模型为单CPU有序RAM，DMB/release表达该模型的顺序；硬件并发与MMIO未纳入。
checker读取已保存native主线结果，不重跑主线或旧套件。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
K=$P/vm-vfs-upl/evidence/target/kernelcache.macho
FW=$P/runs/2026-12-09-ane/payload.bin
OUT=runs/ane-initializer-registry-thread
$PY -B research/ane_sender/initializer_registry_thread_discover.py --kernel "$K" --artifact-root "$P" --output "$OUT"
$PY -B research/ane_sender/initializer_registry_thread_build.py --kernel "$K" --payload "$FW" --artifact-root "$P" --base-directory runs/ane-initializer-got/map --discovery "$OUT/discovery.json" --output "$OUT/map"
$PY -B research/ane_sender/initializer_registry_thread.py --kernel "$K" --payload "$FW" --artifact-root "$P" --source-checkpoint runs/ane-initializer-registry/checkpoint.json --map-directory "$OUT/map" --registry-map-directory runs/ane-initializer-registry/map --output "$OUT"
$PY -B research/ane_sender/initializer_registry_thread_check.py --kernel "$K" --payload "$FW" --artifact-root "$P" --source-checkpoint runs/ane-initializer-registry/checkpoint.json --map-directory "$OUT/map" --registry-map-directory runs/ane-initializer-registry/map --output "$OUT" --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```
