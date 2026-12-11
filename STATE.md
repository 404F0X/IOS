# 目标
还原并实现M4 iPad Pro／T8132／iPadOS 17.6.1（21G101，必要时对照21G93）的系统代码、状态与跨组件行为；完整启动、硬件边界、SEP及驱动均在目标内，整体未完成。

## 已确认事实
- 本文件是唯一当前状态；已确认的完整历史事实见Git b9f0e8d:STATE.md及更早提交，直接复用，不重新审计。下列各组件文档保存完整输入边界和停点。
- R=C:/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS；P为同级recovered-artifacts；Q=C:/Users/Color_Fox/apple-research-generated/20261210。GitHub 404F0X/IOS，work/m4-state-continuation，草稿PR #1，已授权私有推送。
- WSL Codex-AppleResearch/researcher的VHD在G:/Hackergame/research/Codex-AppleResearch/ext4.vhdx，与Docker分开；venv已有Unicorn/Capstone/gcc，Windows Python无Unicorn。证据research/recovery/。
- F盘恢复路线结束：旧WSL重启后RAM已失、swap有效区域全0；完整旧Ghidra/总报告未找回，核心源码与现场已恢复。证据Git d7151e6:STATE.md及recovery-data/，不再扫描F或旧内存。
- 目标10063.142.1~1；公开XNU基线10063.141.1位于P/sources。21G101固件及21G93差异组件已取得；全部292成员10743345条可执行词一致，SPTM/TXM/ANE/DT相同，后续AP用21G93 KC及其Prelink。证据research/recovery/{build_compare,rebind_21g93,rebind_data_21g93}.py。
- R26核心、R77的136函数22896词及APFS38472词已恢复，137份旧源可materialize；旧稀疏PC索引缺失。证据research/recovery/及recovery-data/。
- 社区21份原文10.8MB、Wiki及5份旧文档已保全；论文主实验18.4/18.5，M4/17.5.1用于日志，2026 Mac资料单独标边界。证据notes/community-sources.md和20261210-community-materials恢复包。
- 社区源码已直接执行：固定m1n1原SEP编解码/ASC/发现、DART walker/寄存器、loader与TCR/PTE类；eiln/ane原ane_submit编译调用，目标64位segment接其u32边界；eiln/avd原模拟器执行目标reset共34665条至WFI。证据research/sep_ap/community_*、research/dart/community*、research/ane_ap_notify/community_ane.md、mmu_community_registers*及research/avd/community_emulator.md。
- 原实机iPad16,3/J717AP/T8132是17.6.1／21G93，已有配对/开发模式，ANE/MCC/DT与固件对应；panic内核UUID54435f5f-1fb9-373a-9fef-d4640a2c54fb。证据Q/device-readonly-21G93-*、device-binding-21G93及build-21G93-*。
- stackshot给kernel page16384、空boot_args与10063.142.1~1；遥测476807单位未知，不作BootArgs.memSize。DRAM容量字段来源是/chosen dram-base/size，MCC配置不能解码容量。证据research/device_snapshot/{dvt_capture,mcc}.py。
- 历史kernel日志与900秒sysdiagnose等待已结束，没有新增BootArgs，输入不变不重跑；最近USB识别为iPhone17,2/t8140/27.2.1/24B156，已在属性采集前停止。证据Q/device-driver-memory-21G93-20261211/result.json。
- Native BootArgs物理布局仍缺：memSize/physBase/DT地址长度/video/heap_top/carveout/RTBuddySeg。4d0000是组件容器；原SPTM arm_init复制0x480B后发布，不自动转换DT+60/+68。证据research/typed_heap/startup_dt_producer.md及research/vm_bootstrap/arm_vm_semantics.md。
- XNU新完整startup表2782项排序314329条、真实3个tunable与cursor前进已通过；第4callback停8700a94缺DTInitialized，PE同祖先停BootArgs+60。证据research/typed_heap/startup_{cursor,log_runtime,callback,dt_producer}.md。
- VM已真实产kernel_map及pmap native_pt_attr，当前814ca60缺mem_size；zone_submaps[0]、metadata和页库存未产。早期4MiB LAB因DT PCIe冲突EXCLUDED。证据research/vm_bootstrap/{kernel_map,pmap,zone_submap,permanent_inventory}*。
- VM/VFS/UPL五模块、引用/ownership/回滚与释放链已恢复；新root mount/vnode/UPL实际生产，kfree停808d708缺slab metadata。新永久区DRBG/VA链83727条通过，缺zone_submap；有序ZALLOC/FIRST祖先已产phase6后缺logged。证据research/vm_vfs_upl/、research/vfs_mount/及research/typed_heap/permanent_zone_*。
- typed heap已有五view解析/排序/预算260/0、CPU/thread、BootKC 6820声明及data-heap选择；kt_fixed_zones/kh_zstart/真实zone-percpu库存仍缺。证据research/typed_heap/{sep_views,sep_views_meta,sep_zones,policy_startup,thread_inventory,bootkc_views,data_heap_init,ane_variable}*。
- SPTM页状态/TLBI/PAC/异常/SP bank/GENTER等有界实现存在；native boot仍停890b0，TTBR未执行。SPTMArgs真实写11字段84B/5611条通过后停75fa4缺BootKC-ro物理转换。证据research/sptm*/及research/sptm_boot_args/continuation.py。
- SPTM新完整8c4f0..8c570 metadata release：14个新输入238条原字/完整Frame/RAM/有序读写/独立C通过，共享6→4/2→0、独占清零和旁路均执行；异常0→fffe/3→1先真实减引用再停94a84。缺输入Frame续接8词真实返回；原native request连接未完成。证据research/sptm_request_continuation/。
- SPTM acquire8c2c8→release同RAM配对新增7输入326条/C通过，共享4→6→4、0→2→0、独占0→2→1→0；竞争保留2→4再诊断。实际93c60内93d98 caller新3输入253条，外围区间真实查询第二记录后直接返回metadata、不加引用；kind25保持4，kind8实际4→2，停93e0c DSB ISHST。证据sptm_request_continuation/{lifecycle,request_caller}*。
- 同caller新2条/C完成真实DSB ISHST，CompletionMemory/OrderedArch覆盖12次write和1次atomic，RAM不变；当前93e14读594e0缺8B metadata数组基址，映射/TLBI未执行。完整Frame/13条完成库存/读fault恢复通过，guest0；证据request_finish*及20261211-sptm-request-barrier恢复包。
- SPTM真实metadata早期writer88af8、MMU后alias writer89428；5bb40/48由887ec/887f8从BootArgs产生，存储由firstAvail/pool2预留。当前request无同Bus88770启动祖先，缺BootArgs/workspace/地区表/库存，保留93e14；新guest0。证据request_metadata*及Q/sptm-request-metadata/。
- TXM四组3700词和局部链已实现；fatal停5805c SVC，pre-TXM停SPTM60b14 MDSCR，world/MMU/SPRR/异常输入缺失，586e8未发布。证据research/txm_exception_entry/mdscr_producer.md。
- DART target方法/寄存器/context/error已核对；DIAG_LOCK六输入551次原字/C实际向三实例写TLB_OP400，严格停7b190缺写后状态。原DMA Bus写入0，MMIO/计时/world仍缺。证据research/dart/{target_driver,target_registers,context_handoff,error_status,diagnostic_lock}*。
- DART保留BUSY分支新30条原字/C通过：实际100/10^9秒等待，以明确24MHz软件频率/0,1,2有限counter和两次event执行WFE/比较/原poll返回7acbc(X0=1)。样本不会充当后续counter，事件消费后清0；完整83871B RAM未改、3epoch恢复guest0。原postwrite硬件状态缺口未接通。证据research/dart/busy_wait*及Q/dart-busy-wait-ns/。
- DART同BUSY分支再90条/C真实scheduler失败返回0并释放锁，外层重试再取锁/读BUSY，停7b1b8缺新counter。owner7/queued1/inflight0保留，完整RAM/Frame/16顺序store及host恢复通过，新增输入0/父重放0。证据research/dart/busy_scheduler*。
- SEP正文仍加密；AP收发/ASC-v6/锁/六层ctor/endpoint发现及panic-buffer分支已可执行。完整postMailbox三路571条通过；实际映射、endpoint表发布、typed库存/锁组/panic共享buffer待生产。证据research/sep_ap/及research/typed_heap/sep_*。
- iBoot-10151.140.19仍是加密载荷；DER KBAG与Wiki对应，尚无明文BootArgs生产者。证据research/boot/iboot_source.py与P/firmware/boot/iBoot-source.json。
- ANE明文UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167／RTKit2419.140.12.release；部分ring/队列/调度/异常与AP初始化已实现，完整AP运输/DMA/program/HAL/IRQ缺失。证据research/ane*/。
- ANE原DT type100/variantc0、首reg300000000→PA500000000/2000000已绑定；通知store501660000是真实偏移1660000，尚缺激活与MMIO副作用。证据research/ane_ap_notify/t8132.py。
- ANE AP同Bus真实H11/start/provider/registry、OSArray/OSSet等已构造；完整配置新调用及原live调用都已返回8eb3040→原start8eb3170，产96B表/nameMatching字典。原生完整PE仍缺BootArgs+60。证据driver_{config_boot,start_context}*。
- AP start_context的3309条及真实CPU/thread/锁转换已通过；新driver_start_resources再15578条/289阶段/C通过，真实构造IOSurface listener/锁/thread_call并使原start返回false。随后由原descriptor/OSArray/registry方法发布全部六项ANE DT物理资源，新完整start取得index0 descriptor182e000后停865e3b8缺kernel_task@7ad2790；映射VA与driver+298尚未产。证据driver_start_{context,resources}*及Q/ane-driver-start-resources/。
- kernel_task真实writer8059160先由proc_task_zone分配，再加proc_struct_size；task+28的map直到80591fc才发布。当前Bus缺footprint policy/max_mem/proc_task_zone/kernel_map，没有完整启动祖先，停止同输入展开。证据research/ane_ap_notify/driver_start_vm.md及既有research/typed_heap/kernel_task_producer.py。
- ANE真实allocator已构造1024mutex/2028sem、owner/spin pool及TASKTERMINATOR/worker；旧有限registry分支保留。有序新registry首分配d98a0/cap8，显式reserve组件真实增长16项d9818并free；2504532条新原字通过。证据research/ane_ap_notify/{resource_pool_native,registry_bootstrap,owner_clock_chain}*。
- bootstrap_scheduler主链新增892条/C真实ready入队/原wait摘链并写state3；334条软件分派诊断单列。显式selector组件选择priority62 TASKTERMINATOR，恢复31GPR/32SIMD/6sysregs后严格停92d60 ERET；native IRQ/旧context-save缺口保留。证据bootstrap_scheduler*，host恢复2109149B/guest0。
- 同Bus bootstrap_eret复用WorkerState.eret，独立C及664条新原字通过，真实返回9c254/SP78138000/EL1t，TASKTERMINATOR注册TLS key0后等待50aa20、state3/ready count2→1。当前9b764 SVC严格缺VBAR，恢复2109173B/guest0；原IRQ/context-save缺口未接通。证据bootstrap_eret*与Q/ane-bootstrap-eret/，现场另存20261211-ane-bootstrap-eret恢复包。
- 同Bus bootstrap_svc新增758条及SVC架构/C通过：原949fc→94a04组件真实产VBAR92800；SVC产ESR56000000/ELR9b768，完整348B TASKTERMINATOR context与C相同，真实scheduler选worker d89d0/context78076d08，当前92d60 ERET。恢复2174709B/guest0，native初始化与早先IRQ缺口保留；证据bootstrap_svc*。
- worker新4348条/C真实startup signal/wait/SVC保存，有限bootstrap+48为0停94878。更早有序首线程工厂1404条产d9830/d94e0；新3373条在显式CurrentEL4/SPSel1下真实返回7c34/D9830，产registry d9450/cap8/ID0、ready1/mask2/current/TPIDRRO，C核对context/record/64heads。现7c40缺外层configuration receiver，constructor不是运行中保存态；原native Frame保留。证据bootstrap_{worker,context,adopt}*。
- ANE新configuration caller4278→8734原940b4/runtime fallback真实分配D9080/2a8B，7bc0保存receiver，完整1cb34/base构造发布5085b8；VM对象D8f70真实发布508718。新2027条/Unicorn/C完整heap4096B/config680B通过，原factory/stack保留；现967e8 AT S1E1R X8=38000缺同Bus MMU/PAR输入。证据bootstrap_configuration*。
- ANE独立早期MMU新增55224条/C，三组明确cold输入实际reset228→94920，32KiB表/14输出一致；启用后fetch/data均走本机原表。非零code输入严格停10000500。原native config SCTLR/AT仍独立未知，未搬RAM或PAR。证据mmu_bootstrap*及mmu_mapping*。
- 同MMU runtime零偏移120条及另列CPU函数251条通过；未知SP_EL1由原MOV真实写eba70，文件patchbay是显式未patch组件。新接data delta10000000/24000000两组，共742条/C/Unicorn通过，栈与patchbay按原表放PA、零偏移别名缺失；独立C核对22地址及完整父表不变，8epoch恢复各98312B/guest0。三组主链都停95354 MIDR_EL1，CPU测试值不回填；code非零仍是父取指边界。证据mmu_runtime_boot*及Q/ane-mmu-runtime-relocated-*。
- 显式non-native CPU/DCZID分支已由reset原表续runtime，43042条/DC10744次清343888B BSS；再按Mach-O _rtk_page_tables/240可写原PTE接CC backing，新245773条/DC61438次真实清3932160B arena，Unicorn全架构/RAM及独立C通过。随后cold-file-image物化未写d9d70四字节，按__data接3932B CC backing，新1014条真实copy3936B DATA后停CLIDR。父重放0，原native CPU/DC/guard未知Frame保留。证据mmu_runtime_{cpu,bss,zva,arena,data}*。
- 同reset Bus新164条真实CLIDR/SIMD/CSSELR/两次CCSIDR产92B cache几何表，显式non-native L1 unified profile为sets128/ways4/line64，缺bank先严格停95904；独立C完整RAM/Unicorn全GPR/SIMD/写序列通过。现94ba8 CTR_EL0未知，原CLIDR Frame保留；新支持8B AND与2S DUP/MOVI/USHL/ADD。证据mmu_runtime_cache*。
- 同Bus明确non-native CTR80040004后新90390条/C与Unicorn通过，原MUL W产32768B容量；原MMU-on分支产50bf08 context并保留TTBR0=f7f80，原9db6c/70实际串8192个40B节点、head508540。新RAM0/父重放0，现94754缺CurrentEL；SPSel由本机50c/9495c/94964原MSR产0。证据mmu_runtime_cache_tail*及Q/ane-mmu-runtime-cache-tail/。
- 同Bus AT S1E1R/PAR初版67软件输入+3adapter/C通过，guest0；ClassicEL1NS/UNKNOWN实现选择必填，原独立configuration967e8 Frame未动。新L2 block分支28调用/C通过，VAf0012345产PARf0012900，AF0产815；原page路径不变，L1block/stage2/MMUoff等仍strict。接口mmu_at*，证据Q/ane-mmu-at*/。
- 普通访存新增mmu_block同Bus walker，16KiB page及32MiB L2 block、AF/AP/APTable/PXN/WXN/PAN与缺字节strict；34输入/C通过，实际block读写可译、执行FSC14。新访存不从其他Bus取表或补PA数据；证据Q/ane-mmu-block/。
- TLBI明确软件域实现VAALE1IS/VMALLE1IS、IS成员过滤、leaf/中间项区别、旧访问退休、DSB完成/ISB状态；27+4+2隔离案例/C通过，guest0。修复pending旧访问ID复用导致误等新访问，旧输入未重放；证据mmu_tlbi*及Q/ane-mmu-tlbi-component/。
- 同reset新47715条/Unicorn全Frame/stack/RAM/domain通过，C核对完整非stack RAM及4124顺序写；真实分配f8000/fc000两张表并初始化4096项、完成资源映射，17 TLBI全由原DSB SY完成。50a548归0/50aae0=2/50bf18=2；现95eb4新函数入口，heap未入，新RAM0/父重放0；证据mmu_runtime_tlbi*。
- 同reset原unmap后继新770条/5段Unicorn全CPU/SIMD/RAM与C完整非stack RAM及26写通过；VA0描述符483→2、第18次TLBI完成，真实进入4278→8734并发布50ae20=50ad40、首extent(d8900,1000)。现936a8 STR缺d98e0可写backing，原Mach-O _rtk_heap/4096B已定位；证据mmu_runtime_unmap*。
- 通用AT安装器修复UnsupportedRegime逃出KeyError-only Native回调；新增越界VA原AT尝试及缺MAIR真实C回调各1次，均strict/PAR与全架构RAM保留、退休0。旧HPD0结果按取指guard消费，旧67/28输入不重放；证据mmu_at_adapter*及Q/ane-mmu-at-adapter/。
- 同reset按Mach-O _rtk_heap/原可写映射接明确CC backing4096B后，新402条/4段Unicorn全CPU/RAM与C全部非stack RAM/23写通过；原边界标签allocator真实产d9638/request2a8，freehead d8900/headerd31、allocatedheader2b2、锁归0，停7b84构造入口。原native缺backing Frame保留；证据mmu_runtime_heap*。
- 同Bus SVC/ERET bank桥已接既有EL1State/WorkerState语义，缺VBAR的800B Frame/完整架构及容器身份原子保持，host-only guard通过/guest0；实际trap仍待本机后继到达。接口mmu_runtime_traps*，不导入旧WorkerState或默认FP bank。
- 同reset配置/VM新88117条/26段Unicorn完整CPU/SIMD/RAM/写序列通过；真实config d9638/VM d9528，C核对680B字段、分配、AT、递归映射及AIDR共8项。明确CC backing2031616B/冷文件槽32B/AIDR0软件输入；原AIDR未知Frame保留。现99e68读Device VA2e0000040→PA501600040缺硬件值，7c14未到；证据mmu_runtime_configuration*。
- 第二extent前80000登记尾C核对完整非stack RAM/14次写通过，freehead d8900保留，guest0；原DATA未patch top700000经原对齐/VM产PA510000/len1f0000，原表Normal映射。证据mmu_runtime_extent*及20261211-ane-runtime-configuration-extent恢复包。
- 同reset callback955bc的C注册算法已接真实C allocator/mutex，从当前heap50ad40计算16B分配d9368并发布head50ac58；18次有序非stack写/6348464B非stack RAM通过，receipt/写回放/新guest均0。证据mmu_runtime_callbacks*及20261211-ane-runtime-callbacks恢复包。
- 控制类35输入/927词与完整23命令已实现；真实C mapper首次分割/初始化2048项/写34叶/35TLBI、复用引用1→2，各6348464B RAM通过。99d70整链接真实mapper后7顺序写/完整RAM/bank/domain一致，停99e68；alias服务/写回放/新guest0。社区ASC布局为跨代推断，native值未知；证据mmu_runtime_device_{dispatch,mapper,chain}*。
- Device叶函数C新增18点故障续接：旧99ea8状态续9条至99ecc缺写，再2条返回99db8；31GPR/有序访存/完整RAM通过，前三写重放0。旧70词/dispatcher仅消费缓存比较改变的C；证据mmu_runtime_device_resume_check.py。
- Device路由已默认接configuration恢复/快照，普通overlay不能充当寄存器；host通道/有限port恢复通过。实际99e68尝试1次退休0，完整800B Frame/全部RAM/架构保持，仍缺PA501600040；既有实机日志无bank值。证据mmu_runtime_io*。
- timer类12组/50调用/2018词通过；再接真实active IRQ start/end/trace-prefix，新增11组/23调用/3068词/C通过，累计1915→2905、count7→8及回绕/缺字段保留通过，旧50例只比较C。原生clock未知，mapper/panic/trace传输a4880仍严格；证据mmu_runtime_timer*。
- AVD真实DECODE wrapper/command/queue已到8919448缺mapped-base；通信构造实际产64KiB backing/tracker，正常IOBuffer/帧资源仍待VM。失败分支单列，成功frame资源0。证据research/avd/{decode_wrapper,communication_init}*。
- AVD descriptor/DT/registry与IODeviceMemory index0消费者已实际运行，真实map停865e3b8缺kernel_task，PA3a0004000+1400000未映射。证据research/avd/{subrange_memory,resource_registry,registry_object,registry_memory_consumer}*。
- AVD有序空库存函数组件真实产zone38/count39；phase组件新增401条/C，由实际writer发布phase15、IOBuffer zone和派生vptr，static ctor返回。原生完整startup/live库存缺口保留。证据communication_zone_{inventory,phase}*。
- AVD entropy新增193803条/C，明确64B软件seed/唯一nonce函数ABI，经真实Args→PE擦除→SHA/HMAC-DRBG→guard写者后恢复原zone消费者，实际3数据页/1guard/VA10000；当前80859e0缺zone_submaps[2]@79d3b50，原活动expander保留。native guard/counter停点独立保存，恢复231548B一致。证据communication_zone_entropy*。
- recovery-data旧包保留；ane-runtime-device含11文件/14843B压缩、configuration-extent含107文件/2128064B压缩、callbacks含12文件/204652B压缩、control-timer-io含177文件/187611B压缩、device-mapper-chain含12文件/631664B压缩；timer-accounting含122文件/67060B压缩。原长状态在Git 0fff429，生成so/o/pyc排除。
- 各Bus只复用代码和明确ABI，不迁移RAM/PAC/CPU bank/成功输出；原暂停Frame和调用栈保留。晚入同线程已持expander/锁的初始化是依赖诊断，不能当原生成功。证据各组件md与EXPERIMENTS.md。

## 当前假设与下一个实验
- ANE runtime：原99e68 Device未知现场保留；另建显式有限5读/5写软件port支线，继续同reset caller到实际CNTFRQ或下一缺项，再以独立端口恢复核对Unicorn和C。软件输入归属继承至后续状态；7c14首线程待同Bus到达，原生Device/频率/IRQ仍缺。
- ANE调度：configuration同Bus以7c14分界，再执行7c30真实首线程factory；本机SPSel0会走EL1t/DAIF检查与SVC，不能移植旧SPSel1绕过路径。trap桥待实际当前线程/context/CPU bank，constructor context不当运行中保存态；独立AT与AP/VM依赖保留。
- AVD：从有序祖先接zone_submap_init→kmem_suballoc→真实map/页库存，保留当前zone+20活动expander；不从其他Bus移植map或在持锁现场晚初始化。
- VM/VFS/typed：接有来源BootArgs内存/DT/video与kernel_map/pmap，再生产zone_submap、metadata、percpu/永久区，续原UPL/free和allocator；相同未知输入不重跑。
- SPTM已定位metadata启动生产链，需有来源BootArgs/loader/pool2祖先再接93e14映射/PTE/TLBI，不能晚插88770到活动request。TXM/SEP待真实world/MMIO/映射库存；DART保留postwrite与counter未知现场，不重复BUSY循环。完整启动/SEP正文未完成。
- 实机：等待目标M4换回通知，再按已授权身份先行的只读采集补输入；已完成历史日志/sysdiagnose不自动重跑。

## 待办
- 持续实现目标函数、数据结构和跨组件状态；完整启动、SEP/驱动/协处理器/硬件仍未完成，整体达成前不结束goal。
- 只检查新增或改变的行为，复用通过结果；按完成批次保存必要现场并推送私有分支。保留资料与环境，不刷写、不真实利用、不未经授权外部发布。
