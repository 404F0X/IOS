# 目标
还原并实现 M4 iPad Pro／T8132／iPadOS 17.6.1（21G101）的系统代码、状态及跨组件行为；以目标原字、公开XNU和独立检查推进，完整启动、硬件边界和未覆盖组件均保留在目标内。

## 已确认事实
- 唯一当前状态为本文件；原长状态保存在Git历史d7151e6及更早提交，已确认结论直接复用。R=C:/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS；P为同级recovered-artifacts；Q=C:/Users/Color_Fox/apple-research-generated/20261210。
- 仓库github.com/404F0X/IOS，分支work/m4-state-continuation，草稿PR #1；允许私有仓库推送。WSL为Codex-AppleResearch/researcher，VHD在G:/Hackergame/research/Codex-AppleResearch/ext4.vhdx，与Docker分开；WSL venv支持Unicorn/Capstone/gcc，Windows Python无Unicorn。证据Git及research/recovery/。
- 目标内核10063.142.1~1／T8132；公开基线P/sources/xnu-xnu-10063.141.1完整恢复。21G101的kernel/SPTM/TXM/ANE/Exclave/DT/TrustCache从Apple CDN范围取得并绑定UUID；kernel UUID db1cf903-19a2-4b68-6ce7-ce4e1131bfa1。证据P/firmware/restore-21G101.json及research/recovery/firmware_restore.py。
- R26基底按原算法命中历史摘要；R77的136函数22896词与原pin匹配，APFS采用38472词retained-cumulative-foundation，137份旧源纳入reconstruction/，materialize_sources可重建P源树；旧R26稀疏PC索引仍缺。证据research/recovery/及recovery-data/恢复包。
- F盘用户确认无法恢复；原WSL于事故后重启，旧RAM已失，4GB交换盘首4KiB外全0，该恢复路线结束。完整旧Ghidra工程/完整总报告未找回。证据d7151e6:STATE.md所记swap-scan.json；不再扫描F或重跑内存恢复。
- 社区原文21份10.8MB、5份旧文档（1完整/4节选）及Wiki快照已保全；论文主要18.4/18.5，M4/17.5.1用于日志，2026 Mac资料与目标iPad分开。证据notes/community-sources.md及recovery-data/20261210-community-materials.tar.gz。
- XNU已有启动/排序/BootArgs/DT/SMR/perCPU/panic/tunable等可执行片段；有限输入完成205个initializer，旧startup停872d324等待完整SPTMArgs。SPTMArgs新同Bus组件经真实CL4查询/标志生产，在75e14写11字段84B，5611条新增原字及C通过，停75fa4缺BootKC-ro物理转换，constructor未返回。证据research/sptm_boot_args/continuation.py及P/runs/sptm-boot-args-continuation-20261210/result.json。
- VM真实kernel_map=K+ac2afc0、范围fffffe0000000000..fffffe8fffffffff已生产，1997条新原字/C通过；pmap在8141b58生产native_pt_attr，454条通过，有效现场仍停814ca60缺mem_size@ab9bfb0。旧kmem写锁保持，pmap未返回、submap未发布。证据research/vm_bootstrap/及P/runs/vm-bootstrap-{kernel-map,pmap}/。
- arm_vm前缀已绑定292词，mem_size writer814ff30、max_mem writer8151060；394条4MiB LAB诊断因原DT PCIe范围冲突列EXCLUDED，入口NEEDS_BOOT_INPUT，未计真实启动进度。cpu_ttep来自SPTMArgs root，PA800024000仍占用。证据research/vm_bootstrap/arm_vm_semantics.md。
- 既有早期VM分支实际生产zone15/16/17库存及SMR/DRBG/静态页等；有限父map曾到nofail panic。不同分支只复用代码，不迁移RAM、PAC key、SP bank或成功结果；各自暂停Frame保留。证据research/apfs_pageout/early_vm_inventory.md、research/ane_sender/initializer_registry_vm.md。
- VM/VFS/UPL五模块已迁入；UPL最后引用callback、mutex销毁、kfree清bitmap/header和magazine返回等新增路径已按原字/C核对；IO→APFS错误传播、ownership与swap回滚有历史实现。证据research/vm_vfs_upl/、research/vm_upl_target/、research/vm_upl_lifetime/。
- 旧VFS root三份RAM未找回。NEW_RECONSTRUCTION已实际生产mount144000、flags204081/锁/三队列并关联vnode；独立owner-unlock后新请求取得UPL(ref1)，bitmap2→6/used1→2/io0→1/iocount2→3。2365条原字对照含7条归档入口诊断，三段C通过；停808d708释放c4000缺slab metadata fffffdf08abf1090。新请求尚未到EROFS，旧waitq及新MAC分配Frame未返回。证据research/vfs_mount/waitq_root.md及P/runs/vfs-root-new-reconstruction/。
- c4000来自acquisition_fixture预置zone100 magazine，分配历史缺失；新真实work-buffer caller给view7ad7d60/flags5，kalloc_init推进759条至80851c4缺永久区metadata fffffdf08abf1704，head98来自旧spec有限库存。新buffer未生产，需真实库存写者。证据research/vfs_mount/work_buffer.md及P/runs/vfs-work-buffer/。
- 新永久区调用块生产zone1身份/stats/permanent标志；独立expander ABI发布context3efe20并释放本区ticket，真实DRBG/VA链83727条原字及五段可读C通过；停802dc30，zone_submaps[0]尚未生产，metadata_init也停8731d00同一依赖。zcram/页库存未执行，旧waitq与zone16扩展保留。证据research/vm_bootstrap/permanent_inventory.md及P/runs/vfs-permanent-inventory/。
- SPTM已实现页状态/页表、acquire/release、TLBI VALE1IS[NXS]、DSB/ISB、PAC返回、异常/SP bank、event与GENTER等有界链；LAB控制bank不作为M4硬件值，原生boot仍停890b0、TTBR未执行。证据research/sptm/、research/sptm_request_lifecycle/及research/sptm_startup_memory/。
- 固定m1n1 loader算法pin1c6e5d8914628250709350418546f6bdc426f8cd；新DT属性按 _→-、--→_ 修正，实际发布DT与TXM入口查询已过。原DT pmap-io-ranges有88行，PCIe800000000+200000000与旧4MiB LAB冲突；MCC aperture不提供RAM容量。LAB TXM-ro810000000和BootKC-ro812974000不在现有区表，不能用其作为原生物理布局。证据research/sptm_startup_memory/loader_io.md、research/txm_exception_entry/region_producer_input.py。
- TXM四组3700词恢复构建，DER/context、relocation与panic→SPTM翻译/dispatch等局部链可执行；原生fatal仍停5805c SVC。新同启动Bus pre-TXM23条实际保存SPRR后停60b14 MDSCR；MDSCR/APCTL/SCTLR及硬件异常投递仍缺，586e8尚未发布。证据research/txm_*及P/runs/txm-exception-entry-*/。
- ANE h16明文ARM64载荷4980736B，UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167，RTKit2419.140.12.release。ring、SET2转换、队列/调度/异常和部分AP初始化已实现；AP运输、DMA/program backing、完整HAL/IRQ仍缺，controller+244/+245均0。证据research/ane*/及research/ane_sender/program_surface.md。
- ANE自身Bus原allocator停80859e0，expander7a7ca0的thread=ac15d88；VM/PE/allocator Frame保留。自身PE/DT→CPU0拓扑22162条通过；显式LAB AP上下文续9条形成selector14请求，停a8c8cdc GENTER#0，注册未完成；1420是m1n1 HVC base。证据research/ane_sender/{initializer_registry_topology,topology_gxf}.md。
- provider常量链7c26dc8→7b3ed70→ac85c48已绑定；空/缺对象/vptr后缀三分支原字/C通过。真正实例ctor88b0980执行32条后缺instanceCount；独立meta ctor执行29条生产size/继承/计数后缺ExpansionData flags7ae47c8。两个constructor未返回、未拼接为完整对象。证据research/ane_sender/provider*.py及Q/ane-provider*/checks.json。
- ANE晚入kalloc_init的884条是EXCLUDED_SCHEDULE_DIAGNOSTIC：新申请等待原暂停分配器的同线程z_expander；不能推断原生缺turnstile。H11与ExpansionData flags尚未生产，必须从原扩展前祖先安排初始化顺序。证据research/ane_sender/typed_init.py及typed_init_admission_check.py。
- 新冷ANE LAB Bus从CPU/thread→PE/DT→KMEM/FIRST执行646条并通过原字/C，首停8732114读sane_size@ab9a148；zone_init/kalloc_init未进入，零指令恢复通过。新Bus没有继承旧expander。证据research/ane_sender/typed_cold.md及Q/ane-typed-cold/。
- ANE实际配置DT type100/variant c0在同Bus驱动通知选择，23条新原字/独立C全Frame/RAM与顺序读写通过，写501660000。原DT首reg300000000经arm-io/ranges转换为500000000..502000000，结果在偏移1660000；receiver是局部ABI，通知值/MMIO/激活尚缺。证据research/ane_ap_notify/t8132.py及Q/ane-notify-t8132/checks.json。
- AVD十份Thumb固件及revision/accessor已恢复；新IOGeneralMemoryDescriptor方法184词、5组原字/C通过。默认options0再执行DMA-operation36条，停8663254读IOMapper::gSystem@ab3f2c0；完整DMA方法549词已构建，输出未改。真实AVD descriptor类型及MMIO仍缺，只有认证target匹配才接新实现。证据research/avd/general_descriptor*.py及Q/avd-descriptor*/checks.json。
- IOMapper明确property-return ABI两例原字/C通过：true实际存gSystem=2后DMA续3条停descriptor+90，false停sMapperLock；平台实际getProperty→symbol pool链150条/C通过，停85c08ec缺自身TPIDR_EL1/SMR，原生property publisher仍缺。证据research/avd/mapper_{policy,platform}*.py及Q/avd-mapper-{policy,platform}/。
- SEP正文仍加密；AP新发送/真实transport/取包后接收共545目标词、43组有限ABI输入、1288条原指令对照通过。真实发布状态8/9、pending、ff接收状态4及队列槽/回绕；transport类与+590绑定postMailbox884ec10，Nub分配及endpoint注册/硬件取包仍缺。失败CAS的Unicorn旧值写回单独记录，8项C-only回调异常检查通过。证据research/sep_ap/及Q/sep-ap-{send,receive,callbacks}/。
- 目标iBoot-10151.140.19载荷1808288B已取得，DER生产/开发KBAG结构与Wiki原文对应，NEEDS_DECRYPTED_BOOT_IMAGE，未分析出明文BootArgs写者。证据research/boot/iboot_source.py及P/firmware/boot/iBoot-source.json。
- 2026-12-10实机USB只读确认iPad16,3/J717AP/t8132/17.6.1，实际build21G93、已有配对/开发者模式。原生ANE/MCC reg/ranges及IODeviceMemory与归档DT吻合，501660000偏移1660000；4份panic的SPTM/TXM UUID与目标相同，内kernel UUID54435f5f-1fb9-373a-9fef-d4640a2c54fb；21G93外KC UUID5b7731ea-0440-fa0c-7929-128cb881cd56与panic一致。证据Q/device-readonly-21G93-20261210T213116Z/及Q/device-binding-21G93/；已完成90+6项离线绑定。
- 21G93发布固件按Range取得差异组件；SPTM/TXM/ANE/DT/ExclaveCore与21G101的Manifest/ZIP身份相同，KC/TrustCache/iBoot不同。KC有11个成员UUID变化含APFS，但全部292成员可执行节10743345词相同；35份当前receipt的51880去重AP地址、APFS38472词/R7722896词全部同PC同字，旧oracle未重跑。证据research/recovery/{build_compare,rebind_21g93}.py及Q/build-21G93-{comparison,rebind}/。
- 516710个format8字段raw/语义/next均相同；kernel/AppleARMPlatform/ANE/IOStorage/IOSurface初始数据相同，APFS仅10B构建日期时间改变。全runtime差800B，含AppleImage4 plist及kmod_info.size@acbcf44的51635→51634；其余差异Prelink2028585B、header194B。后续21G93运行采用P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload及其Prelink，旧21G101现场保留。证据research/recovery/rebind_data_21g93.py及Q/build-21G93-data/。
- 实机MCC19项二进制属性与原DT完全相同；dramcfg-data是固定m1n1控制配置，不提供T8132容量解码。真正DRAM字段是运行态/chosen的dram-base、dram-size各8B，公开arm_init_sptm.c:884..894直接消费；普通诊断plane+name也只给拓扑。证据research/device_snapshot/mcc.py及Q/device-mcc-21G93/。
- 用户态RSD/DVT已在当前普通Windows权限下可用；原生stackshot完整KCDATA记录kernel page16384、空boot_args字符串、10063.142.1~1，三标量与独立解析器一致。系统遥测physMemSize476807=vmUsedCount442218+vmFreeCount34589，服务未给单位，不作BootArgs.memSize；普通诊断没有chosen/memory-map属性。证据research/device_snapshot/{capture,dvt_capture}.py及Q/device-dvt-21G93-*/dvt.json；原生物理BootArgs仍缺。
- VFS同Bus新zone-submap链3811条原字及三分叉C通过：旧空父map真实返回1并到panic；独立kmem_init实际发布kernel_map后缺pmap属性，更早pmap fork实际发布root/pt_attr后停814ca60读mem_size。两个initializer未返回、zone_submaps[0]仍0。证据research/vm_bootstrap/zone_submap.md及P/runs/vfs-zone-submap/。
- 实机单次25秒历史kernel只读流371条、白名单匹配0，NO_NEW_BOOT_INPUT；900秒sysdiagnose等待结束、目录仍缺，接收进程已正常退出。证据Q/device-kernel-log-21G93/和Q/runs/device-sysdiagnose-20261210T215023Z/source.json；不自动重复采集。
- 固定m1n1原utils.Register64与SEPMessage类已实际接入；16发送输入/5个目标产包/22接收输入共43次原类解码回编、27项范围检查通过，零目标指令/硬件操作。123份原Python/LICENSE及新结果126文件保全于recovery-data/20261210-community-sep-codec.tar.gz（290145B，Q相对路径）。证据research/sep_ap/community_codec.{py,md}及Q/sep-community-codec/。
- 原m1n1 SEP/ASCRegs收发、发现及队列方法已直接运行，8组新增软件状态检查通过；目标+638/+630/+640叶函数与原社区方法的16次map调用、3组连接检查通过，端口访问全序列及端点状态一致。FIFO副作用为明确软件约定，原生provider/映射未生产。证据research/sep_ap/community_{session,target}*.py及Q/sep-community-{session,target}/。
- ASC-v6接收+598→884a9c4→+5b8→884aa38已绑定274词、13个有限输入路径通过；映射来自transport+100，控制+8114、数据+8830/+8838，输出+c由后继真实指令清除。独立+638发送及锁/workloop绑定52词、26条新原字通过，发送顺序为+8800/+8808各64位；锁/中断/追踪CAS/活态vptr仍待接。证据research/sep_ap/{mailbox_receive,asc_v6}*及Q/sep-{ap-mailbox-receive,asc-v6}/。
- SEP发现/注册链绑定457词，8路径494条新原字/C通过：AppleSEPDiscovery真实生产10B catalog行、计数和active/version，后停typed allocation8581240(view7d00758,size98)。全局32项对象表写者9501b28已定位但未执行发布；目标重复广告日志/冲突assertion，与原社区字典直接覆盖分开实现。证据research/sep_ap/endpoint_registry.*及Q/sep-endpoint-registry/。
- SEP中断/锁新增62词、110条原字/C通过：同Bus实际CAS取锁/STLR解锁，抢占1→2→1、DAIF200→3c0→200；缺CpuDatap/TPIDR与竞争WFE保持严格输入。证据research/sep_ap/interrupt_lock*及Q/sep-interrupt-lock/。
- SEP目标ASC六层非分配构造完整返回，6次PACDA/STR实际生产vptr7b1b4b8、refcount1及原生字段；159词/211条新原字/C通过。真实分配wrapper仍停instanceCount ac845a4，静态meta ctor停flags7ae47c8。证据research/sep_ap/constructor*及Q/sep-asc-constructor/。
- SEP完整postMailbox单Bus方法ABI3路径571条原字/C通过：实际发包、计数递减、trace/解锁/状态读取；缺末尾control时保持已发已解锁，活跃trace停真实CAS且保持锁。新构造→发送Bus以84+94条实际认证目标构造产出的vptr，真实返回offline后停951ae44；未填vptr、未执行provider start。零指令恢复通过。证据research/sep_ap/pipeline.md及Q/sep-{pipeline,constructor-pipeline}/。
- SEP映射链262词/61条原字/C通过，实际atAddress0写map+28后getter返回0，makeMapping8661a04及metaclass/key/kernel_task/class-zone仍缺，DT PA不当VA；端点superclass/typed前缀160词/61条通过，实际写owner后缺未生产的action flags，另分配停view.zone。全局端点表仍未发布。证据research/sep_ap/{mapping,endpoint_init}*及Q/sep-{asc-mapping,endpoint-init}/。
- fixed typed view新Bus实际生产2048B DLUT及四个view的KT_PROCESSED/size-class index，337789条新增原字/C通过；zone/stats写者8026a78/8026ae8/8026b0c已绑定，真实zone/percpu库存尚缺。声明低位只作pre-ingestion ABI，未填入旧SEP/ANE现场。证据research/typed_heap/sep_views.md及Q/sep-typed-views/。
- SEP失败链新绑定173词、8个新输入303条原字/C通过；实际manager+f8是AppleSEPPanicBuffer，9518f38为发布者。原sender续6条停951ae5c缺该字段；独立descriptor ABI实际执行getBytesNoCopy两分支及状态31/32/索引槽，构造停typed view7d013d8，真实panic buffer未生产。两阶段零指令恢复通过，runner新调用只清error/detail。证据research/sep_ap/failure.md及Q/sep-panic-buffer{,-memory}/。
- makeMapping新增链132条原字/C通过，停865c570缺gIOMemoryLock@abf7e90；真实initializer86685b8调用IORecursiveLockAlloc后由86685d8发布。独立初始化13条停85edf38缺锁组aba20b8，后续typed view7ae54a0。四份现场零指令恢复通过，有效VA尚未生产。证据research/sep_ap/make_mapping.md及Q/sep-make-mapping/。
- 同新typed Bus的ASC MetaClass实际消费flags8064，42条新原字/C通过，生产allocator参数view7ae47a0/flags8004，停802711c缺view.zone；DLUT和四个parser未重跑。证据research/typed_heap/sep_views_meta.md及Q/sep-typed-views-meta/checks.json。
- 锁组真实writer85ec004属于IOLibInit85ebfb4；70词/46条新原字/C通过。冷入口停802760c缺KT_LCK_GRP view7ad6f20的zone/stats；独立raw组init真实清58B/refcount1后停strlen7fc68c0，锁组/映射锁尚未发布。证据research/sep_ap/lock_group.md及Q/sep-lock-group/。
- 同typed Bus第五个panic-buffer view实际parser再执行73条/C通过，生产flags8061/size-index02000028/count5；pending MetaClass完整Frame、740000..748000栈和IB/DA profile保留。旧parser栈本已分离，旧ABI归SUPERSEDED而非失败。证据research/typed_heap/sep_views_meta.md及Q/sep-typed-views-meta/fifth-checks.json。
- 同五view Bus的有限helper两路径39条、真实qsort/iterator三路径630条原字/C通过，实际排序并生产skip list0..5及五类频率；完整BootKC遍历未完成。新软件canary入口再执行24条，停872e094缺kt_fixed_zones@79d1a22；真实TUNABLES/FIRST callback8730e98读PE_state.bootArgs@7ad5568。证据research/typed_heap/sep_zones{,_sort,_budget}.md及Q/sep-typed-zones{,-sort,-budget}/。
- ANE variable首次声明实际生产flags806c，79条原字/C通过后停data-heap header。另开明确镜像初值/default-policy ABI，114条完成data-only链接，再24条实际选KHEAP_DATA_BUFFERS，停8026cc0缺kh_zstart@7ad5e76；共217条新增原字/C通过，设备committed policy仍未知，原ANE现场未注入。证据research/typed_heap/ane_variable.md及Q/ane-typed-variable{,-data}/。
- 旧raw-group方法从strlen原现场续78条原字/C通过，真实复制IOKit及refcount1，停802b620缺startup_phase@7a92e04；compact-ID表、锁组及gIOMemoryLock尚未发布。证据research/sep_ap/lock_group_finish.md及Q/sep-lock-group-finish/。
- 同五view新pre-policy顺序4294条原字通过：PE实际发布BootArgs，两回调消费明确空串确认声明260/0，真实预算/29项qsort与公开XNU C一致；helper参数由预算生产为count1/size16，停8085170缺TPIDR_EL1。完整PE/设备committed policy/zone仍缺。证据research/typed_heap/policy_startup.md及Q/typed-policy-startup/。
- 完整BootKC固定类型声明6820个：6027普通/734data-only/59VM，283section/292成员；公开规则完整分组1728signature/2311额外类型。真实完整首section parser193条原字/C通过，处理6view、写5scratch后停872e698缺data heap kh_zstart@7ad5e76，运行态全量摄入未完成。证据research/typed_heap/bootkc_views.md及Q/bootkc-typed-views/。
- 固定eiln/ane原ane_submit已编译运行2次，目标OutputHost64新4输入28条实际产segment后接原C构造BAR/BTSP；高64位IOVA在社区u32边界停，原生TM/AP205尚缺，旧Bus未注入。证据research/ane_ap_notify/community_ane.md及Q/ane-community-code/。
- 固定eiln/avd原仿真器对目标198/1a0两reset执行34665条，实际清BSS/产启动日志后停WFI，10组新检查通过；124次写请求保留，最终revision/共享内存/IRQ仍缺。上游固定IRQ入口不适用，目标IRQ4为默认WFI。证据research/avd/community_emulator.md及Q/avd-community-code/。
- 恢复包均保存在recovery-data/、使用Q相对路径：20261210的sep-vfs-native-progress/community-sep-state/sep-construct-transport，20261211的sep-typed-lifecycle/typed-policy-continuation/community-ane-avd-typed（均.tar.gz）；源码/检查点/原字/必要RAM保留，可重编译so排除，详细内容见5bac184及此前提交。
- 同策略Bus真实CPU/thread生产458条原字及既有可读C通过：三条MSR发布TPIDR，原永久allocator消费自身thread并将抢占0→1，停8085184的LDADDA缺zone1 ticket@ab61080；未迁入其他Bus RAM或库存。证据research/typed_heap/thread_inventory.md及Q/typed-thread-inventory/。
- 完整BootKC parser同Bus上游kalloc_init新增731条原字/C通过：实际生产22项heap size，明确软件canary后生成kalloc.16并请求永久名字10B，停8085170缺thread；首zone callback真正写kh_zstart在8026980，zone-ID需真实zone创建。证据research/typed_heap/data_heap_init.md及Q/typed-data-heap-init/。
- AVD从旧WFI续六个明确离线IRQ，新增24条Thumb及18条AP原字、12检查通过；IRQ1/2停共享队列头10002894/1000108c，IRQ5真实BX LR后unstack回WFI；AP实际产命令槽地址并停89602a8复制helper，原生投递/共享backing仍缺。证据research/avd/community_irq.md及Q/avd-community-irq/。
- ANE新增246条原字通过：原DMA同源配置overlay后停8ea7ba4缺driver+360 mapper；独立有限原生事件1a400000经8队列×2槽NID查找得qid3/slot1，真实写槽+2290并接TYPE1a分派。社区固定qid4不当原生绑定，真实ANEH/槽发布者仍缺。证据research/ane_ap_notify/target_task.md及Q/ane-target-task/。
- 上述线程、data-heap、AVD IRQ及ANE task现场79文件已保全于recovery-data/20261211-native-irq-task-thread.tar.gz（454517B，Q相对路径），生成so及可重提取固件排除。

## 当前假设与下一个实验
- ANE/VM：新冷启动到sane_size实际读取；补同Bus mem_size/avail_start/gPhysBase生产后再进入zone_init/kalloc_init，原晚入扩展诊断保留。
- VFS：接zone_submap_init→kmem_suballoc的同Bus map/VA生产，再接metadata和永久区页库存；保留当前kfree/allocator/expander停点。
- AVD：平台查询链需要自身thread/SMR/symbol与registry生命周期；原生mapper property publisher未知，实机IODARTMapper存在性单列为运行态观察。
- VM/启动：补有来源的BootArgs physBase/memSize/heap_top/carveouts及RTBuddySeg/物理backing；再接arm_vm、SPTMArgs剩余字段和XNU handoff，现有无效LAB布局不移地址求通过。
- SPTM/TXM：补同域world/SP/ASPSR/VBAR、共享MMU/SPRR及环境寄存器来源，才能接GENTER/SVC与跨monitor往返；保留各当前Frame。
- SEP：继续同新Bus消费typed processed flags，补zone/percpu库存、锁组与真实映射生产，再完成endpoint注册/完整收发；manager panic buffer需要真实共享内存构造，MMIO原生副作用及SEP正文仍待实际输入。
- 实机：用户触发sysdiagnose后再接收hw.memsize、/chosen dram-base/size、memory/reg；已结束的等待/历史日志不重跑。原生物理输入与live RAM仍待取得。

## 待办
- 持续完成目标函数、结构与跨组件实现；完整启动、SEP、驱动/协处理器及硬件行为均未完成。只有整体目标确实达成才结束goal；不刷写、不真实利用、不未经授权发布。
- 检查只覆盖新增行为；通过且输入未变的结果不重跑。新源码及必要现场按完成批次推送私有分支，固件保留外部获取工具与原始输入。
