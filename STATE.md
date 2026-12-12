# 目标
还原并实现M4 iPad Pro／T8132／iPadOS 17.6.1（21G101，必要时对照21G93）的系统代码、状态与跨组件行为；完整启动、硬件边界、SEP及驱动均在目标内，整体未完成。

## 已确认事实
- 本文件是唯一当前状态；已确认完整历史见Git d364c25:STATE.md及更早提交，直接复用，不重新审计。各组件文档保存输入边界、实际scope和停点。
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
- DART target方法/寄存器/context/error已核对；DIAG_LOCK六输入551词/C向三实例写TLB_OP400，严格停7b190缺写后状态。社区AccessSession复用原叶PTE检查RD/WR和跨页拒绝，12新调用及快照隔离回归通过；再接真实64位segment/TargetSegment消费，4新检查/1恢复/7formatter词通过，高IOVA10001fff000保留到原u32边界。partial-subpage unknown/native写0。证据research/dart/{target_driver,target_registers,context_handoff,error_status,diagnostic_lock,community_access}*。
- DART保留BUSY分支新30条原字/C通过：实际100/10^9秒等待，以明确24MHz软件频率/0,1,2有限counter和两次event执行WFE/比较/原poll返回7acbc(X0=1)。样本不会充当后续counter，事件消费后清0；完整83871B RAM未改、3epoch恢复guest0。原postwrite硬件状态缺口未接通。证据research/dart/busy_wait*及Q/dart-busy-wait-ns/。
- DART同BUSY分支再90条/C真实scheduler失败返回0并释放锁，外层重试再取锁/读BUSY，停7b1b8缺新counter。owner7/queued1/inflight0保留，完整RAM/Frame/16顺序store及host恢复通过，新增输入0/父重放0。证据research/dart/busy_scheduler*。
- SEP正文仍加密；AP收发/ASC-v6/锁/六层ctor/endpoint发现及panic-buffer分支已可执行。完整postMailbox三路571条通过；实际映射、endpoint表发布、typed库存/锁组/panic共享buffer待生产。证据research/sep_ap/及research/typed_heap/sep_*。
- iBoot-10151.140.19仍是加密载荷；DER KBAG与Wiki对应，尚无明文BootArgs生产者。证据research/boot/iboot_source.py与P/firmware/boot/iBoot-source.json。
- ANE明文UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167／RTKit2419.140.12.release；部分ring/队列/调度/异常与AP初始化已实现，完整AP运输/DMA/program/HAL/IRQ缺失。证据research/ane*/。
- ANE原DT type100/variantc0、首reg300000000→PA500000000/2000000已绑定；通知store501660000是真实偏移1660000，尚缺激活与MMIO副作用。证据research/ane_ap_notify/t8132.py。
- ANE AP同Bus真实H11/start/provider/registry、OSArray/OSSet等已构造；完整配置新调用及原live调用都已返回8eb3040→原start8eb3170，产96B表/nameMatching字典。原生完整PE仍缺BootArgs+60。证据driver_{config_boot,start_context}*。
- AP start_context的3309条及真实CPU/thread/锁转换已通过；新driver_start_resources再15578条/289阶段/C通过，真实构造IOSurface listener/锁/thread_call并使原start返回false。随后由原descriptor/OSArray/registry方法发布全部六项ANE DT物理资源，新完整start取得index0 descriptor182e000后停865e3b8缺kernel_task@7ad2790；映射VA与driver+298尚未产。证据driver_start_{context,resources}*及Q/ane-driver-start-resources/。
- kernel_task真实writer8059160先由proc_task_zone分配，再加proc_struct_size；task+28的map直到80591fc才发布。当前Bus缺footprint policy/max_mem/proc_task_zone/kernel_map，没有完整启动祖先，停止同输入展开。证据research/ane_ap_notify/driver_start_vm.md及既有research/typed_heap/kernel_task_producer.py。
- AP握手真实writer在ANE_Init8ECBFA8：8EA1D4C分配174h→180h，8ECCA08..ADC填块，DSB ST后GPIO0/1发布设备地址、GPIO7写F7FBDFF9。+438已由同AP祖先产ca9000；+418/+420/+428的72B记录由8EA7410资源工厂/8EA7928发布，依赖IOSurface+350/mapper+358/库存+368，+400另由typed ctor产生。原AP仍865E3B8缺kernel_task/+298，独立11ABI/544原词+C已过，日志前缀停85CBE00/后半8ECCA9C单列，typed分裂/ctor停85ECCDC；主链未回填。证据driver_handshake*与driver_collections*。
- 同reset GPIO 7C34→7CA4新增695原词/完整Unicorn及一次整体C通过；真实method heap三分配产20006BA6F8并发布config D9638+140，89有序非栈读/77写及6348464B非栈RAM、架构/Device一致。counter18/31；旧独立池历史见2d048b3。证据research/ane_ap_notify/mmu_runtime_gpio*、mmu_runtime_object_registry*及Q/ane-mmu-runtime-gpio/。 独立GPIO IO另18ABI/202原词与C通过，含有效/越界/缺输入，缺Device读88F4/写8954及assert291A4保持strict；证据mmu_runtime_gpio_io*及Q/ane-gpio-io/。
- 同reset ISRManager8901原词/4分配产2000684720和库存2000679AA0；IPIManager7CC8→7CE8再979词/3分配产2000679A48，flag0选C000/8000并发布5085E0/config+110；RTOSTimer7CE8→7D5C再2100词/6分配，实际GPTimer0分支发布5087B8=2000679930/D93A8=2000679818。各段完整Unicorn及整体C通过，6348464B/架构/Device一致；counter136/1055。证据mmu_runtime_{isr_manager,ipi_manager,rtos_timer}*及Q对应目录。
- 同reset两次抢占链978/981原词及SVC/context/selector/ERET新C全部通过，完整Frame/RAM/架构一致；首选Task thread200056A9A8/context200056A658，随后真实选回D8948/context2000572110并ERET9B768。Task worker另664原词/完整C首跑通过，TLS key0、wait record2000685F50={50AA20,0}、ready摘链与请求均真实产生，包含逃逸栈及6418096B全RAM。证据Q/ane-mmu-runtime-{environment-switch,task-terminator,task-switch}/及对应C。
- 同reset服务worker9C254→A3D18→command7→A3FC4转换→抢占SVC新增4549原词/完整Unicorn及C通过；records真实10记录/12次空channel失败/6日志/分配D8908，3有效callback及8个null槽均执行。三个状态字段21、mutex释放、priority0/request1/DAIF80。证据mmu_runtime_worker{,_records,_boot_callback,_transition}*；旧独立4348词Bus见2d048b3。
- 同reset CEnvironment前半1752379原词/七段Unicorn及整体C首跑通过：179411非栈读/100185写、3274真实分配、6348464B/架构/Device一致；D88A8的8B cold-file声明与position31晚准入1024软件counter分开保存。两次调度后，1031原词及新C首跑自然返回7CAC，116读/75写/11组真实保存栈、两次分配，发布TaskPool200068F948/PrintLock200069B2D8，counter126/1055。证据mmu_runtime_environment*及Q/ane-mmu-runtime-environment{,-return}/。
- ANE独立早期MMU新增55224条/C，三组明确cold输入实际reset228→94920，32KiB表/14输出一致；启用后fetch/data均走本机原表。非零code输入严格停10000500。原native config SCTLR/AT仍独立未知，未搬RAM或PAR。证据mmu_bootstrap*及mmu_mapping*。
- 同MMU runtime零偏移120条及另列CPU函数251条通过；未知SP_EL1由原MOV真实写eba70，文件patchbay是显式未patch组件。新接data delta10000000/24000000两组，共742条/C/Unicorn通过，栈与patchbay按原表放PA、零偏移别名缺失；独立C核对22地址及完整父表不变，8epoch恢复各98312B/guest0。三组主链都停95354 MIDR_EL1，CPU测试值不回填；code非零仍是父取指边界。证据mmu_runtime_boot*及Q/ane-mmu-runtime-relocated-*。
- 显式non-native CPU/DCZID分支已由reset原表续runtime，43042条/DC10744次清343888B BSS；再按Mach-O _rtk_page_tables/240可写原PTE接CC backing，新245773条/DC61438次真实清3932160B arena，Unicorn全架构/RAM及独立C通过。随后cold-file-image物化未写d9d70四字节，按__data接3932B CC backing，新1014条真实copy3936B DATA后停CLIDR。父重放0，原native CPU/DC/guard未知Frame保留。证据mmu_runtime_{cpu,bss,zva,arena,data}*。
- 同Bus明确non-native CTR80040004后新90390条/C与Unicorn通过，原MUL W产32768B容量；原MMU-on分支产50bf08 context并保留TTBR0=f7f80，原9db6c/70实际串8192个40B节点、head508540。新RAM0/父重放0，现94754缺CurrentEL；SPSel由本机50c/9495c/94964原MSR产0。证据mmu_runtime_cache_tail*及Q/ane-mmu-runtime-cache-tail/。
- 同Bus首SVC/context/selector/ERET754词及5段C通过；新worker第二SVC/timeslice队列/恢复1021词与C再通过，真实选回D8948/context2000572110，ERET到9B768/SP EA7F0/DAIF280。新C200读45写/38架构动作，counter在position15才准入16项，首bank保留。显式软件FP/IRQ栈与native未知现场分开；证据mmu_runtime_thread_{svc,schedule}*、mmu_runtime_worker_switch*。
- 同reset配置/VM新88117条/26段Unicorn完整CPU/SIMD/RAM/写序列通过；真实config d9638/VM d9528，C核对680B字段、分配、AT、递归映射及AIDR共8项。明确CC backing2031616B/冷文件槽32B/AIDR0软件输入；原AIDR未知Frame保留。现99e68读Device VA2e0000040→PA501600040缺硬件值，7c14未到；证据mmu_runtime_configuration*。
- 控制类35输入/927词与完整23命令已实现；真实C mapper首次分割/初始化2048项/写34叶/35TLBI、复用引用1→2，各6348464B RAM通过。99d70整链接真实mapper后7顺序写/完整RAM/bank/domain一致，停99e68；alias服务/写回放/新guest0。社区ASC布局为跨代推断，native值未知；证据mmu_runtime_device_{dispatch,mapper,chain}*。
- Device路由已默认接configuration恢复/快照，普通overlay不能充当寄存器；host通道/有限port恢复通过。实际99e68尝试1次退休0，完整800B Frame/全部RAM/架构保持，仍缺PA501600040；既有实机日志无bank值。证据mmu_runtime_io*。
- timer类12组/50调用/2018词通过；再接真实active IRQ start/end/trace-prefix，新增11组/23调用/3068词/C通过，累计1915→2905、count7→8及回绕/缺字段保留通过，旧50例只比较C。原生clock未知，mapper/panic/trace传输a4880仍严格；证据mmu_runtime_timer*。
- 同reset控制器9739c真实C复用mapper/heap产四分配d9140/d9120/d9100/d90b8、19descriptor；100原store/135规范C写及6348464B RAM/bank/domain/port一致。97b0c续37写真实返回9e4f4，构造重放0；证据mmu_runtime_irq_controller*。
- 明确13独立软件Device读/50write-sink、48MHz、2独立私有MRS/1MSR-sink/1counter后，同reset外围续接175789原词/45stage完整Unicorn状态/63事务通过；两邮箱及cache/service/配置初始化均真实返回，已到7c14当前栈System Thread入口。证据mmu_runtime_peripherals*。
- 架构timer新增7ABI/392词；真实C 94358→97784登记/hash→976b8整链71规范写/6348464B RAM/7架构事件/bank/domain通过，严格97acc。三分配d9098/d9078/d9050由真实heap产。修复CNTP_CTL写值冒充读回，94544独立读host guard通过/guest0；证据mmu_runtime_{arch_timer,irq_registration,timer_read_guard}*。 新保留97acc/1018的C续接8词消费独立read2后返回944b4，31GPR/SP/PC/NZCV、全部非栈RAM及IO一致，port47→49，旧guest/注册/分配重放0；证据irq_registration的resume-enable-checks。
- 邮箱C已接真实mapper/IRQ/同步和callback vector，第一对象返回9e534，第二DA460整链返回9e544；后者两mapper/三IRQ登记/九heap分配，255原store/295规范C写、6348464B RAM/14架构动作/bank/domain及port54→59一致，新guest/UC0。证据mmu_runtime_mailbox_{controller,lifecycle}*。
- cold-file软件支线准入ECDB0的4B计数字、ECDD8/1696B调谐及D8890/8B常量slot；同UUID/S_REGULAR/无重定位/同Normal映射/无覆盖写，mutable RAM新增0，原预启动patch未知现场保留。两私有寄存器8原读写已定位且先读后setter，无原生初值。证据peripherals准入与Q/ane-private-register-source/。
- 同reset调度初始化9c3fc实际C返回855c；priority将worker base/effective62→63，15写/19读/7架构事件一致；记录池真实0→2048/256次malloc256，7426规范写/6348464B RAM/1539架构事件及domain/Device通过。新guest/UC0。证据mmu_runtime_scheduler_init*。
- 同resetA3988完整C真实产worker D8AC0/自分配stack800；registry cap8→256/新表2000582C60/旧表free、记录池0→2048及adopt1701词均通过。第二ERET后System Thread新增148词/C实际返回7C34/X0=D8948/SP EA8E0/DAIF200，完整6418096B RAM/Frame、53访存/4架构动作一致；7C30是BL。证据mmu_runtime_thread_return*及既有service_table/thread组件。
- AVD真实DECODE wrapper/command/queue已到8919448缺mapped-base；通信构造实际产64KiB backing/tracker，正常IOBuffer/帧资源仍待VM。失败分支单列，成功frame资源0。证据research/avd/{decode_wrapper,communication_init}*。
- AVD descriptor/DT/registry与IODeviceMemory index0消费者已实际运行，真实map停865e3b8缺kernel_task，PA3a0004000+1400000未映射。证据research/avd/{subrange_memory,resource_registry,registry_object,registry_memory_consumer}*。
- AVD有序空库存函数组件真实产zone38/count39；phase组件新增401条/C，由实际writer发布phase15、IOBuffer zone和派生vptr，static ctor返回。原生完整startup/live库存缺口保留。证据communication_zone_{inventory,phase}*。
- AVD entropy新增193803条/C，明确64B软件seed/唯一nonce函数ABI，经真实Args→PE擦除→SHA/HMAC-DRBG→guard写者后恢复原zone消费者，实际3数据页/1guard/VA10000；当前80859e0缺zone_submaps[2]@79d3b50，原活动expander保留。native guard/counter停点独立保存，恢复231548B一致。证据communication_zone_entropy*。
- ANE原memset/可选区域16ABI/1443词与C已过。新93B4C分类/锁/边界标签释放及邻接合并3ABI/686原词与C通过；缺库存停939A8，另两例真实释放返回0。已修共享heap.release_block中9A1C8/9A1F0先于9A318的读取次序，旧错误C保留EXCLUDED。证据mmu_runtime_memory*、mmu_runtime_memory_release*及Q/ane-runtime-release/。
- typed IOMalloc前端9ABI/166词、AP前端组合4ABI/101词已过；现真实kalloc_ext8026C54/zalloc_ext8088EB0再3续段/35词+C通过，AP constructor/split→typed→allocator同Bus另2ABI/101词通过。实际停8026C78缺heap hash7A93B24，或8088ED8缺thread抢占；明确单字段分支真实抢占0→1后缺zone cache+40，分配成功服务0。证据research/typed_heap/iomalloc_{type,allocator}*及driver_handshake_alloc{,ator}*。
- AP共享资源工厂/IOVM新11ABI/410词C已过；disabled trace真实返回，post-stock descriptor+40实际8042→8043。现ACBA178已绑定OSValueObject<H11ANESharedMemorySurfaceParms>动态metaclass/S_ZEROFILL；新6ABI/185词/C执行原PACDA/STR发布vptr并被wrapper消费，严格停802711C缺ExpansionData或OSValueObject的typed zone；完整base/注册/实例分配与IOVA仍未产。证据driver_resource_{map,metaclass}*及Q对应目录。
- ANE新三池1DC84→ResourcePool/两mutex/33098 hooks→Sem/Signal→1DCE0共44574词/C，78实际分配。新同Bus API按alignment→三池→原callback发布→host/IPC/对象消费顺序真实执行，49883保全原词/7610有序beats/21336B/Device/DAIF首C一致；基类回6AE0，三Semaphore、derived vptr/callback实际产出，Signal32→31，实际calloc buffer对象后停3C0EC写10020808，缺共享payload backing。另count0 host ABI3186词/C真实free/最终GPIO后返回900000/X0=600000。证据mmu_runtime_channel_{pool_bootstrap,initialized,objects,empty}*。
- recovery-data全部历史恢复包保留，旧清单见Git fd5e25d及更早STATE。新20261212-ane-channel-producers-lifecycle.tar.gz保存8个组件目录157文件/4282835B原文件/1227712B压缩，相对Q解压，依赖fd5e25d及更早包；含输入/原target/C/失败诊断/read-proof/必要构建源，排除so/o/pyc。
- 各Bus只复用代码和明确ABI，不迁移RAM/PAC/CPU bank/成功输出；原暂停Frame和调用栈保留。晚入同线程已持expander/锁的初始化是依赖诊断，不能当原生成功。证据各组件md与EXPERIMENTS.md。

## 当前假设与下一个实验
- ANE runtime：native88F4仍缺AP真实GPIO7应答。原自然顺序组合停3C0EC缺共享payload；另独立64B首record软件ABI仅新增15原词，整链49898保全词/7614有序beats/21400B/Device/DAIF首C通过，真实写record后到61D0→95978缺D9D70/4B。64B不是原生映射；native共享存储仍需AP/VM producer，cache guard未知保留。alignment与callbacks的publication均真实执行，冷DATA与原生live值分开。
- ANE调度：同步SVC保存/完整恢复与timeslice首次enqueue均已对上；新异步IRQ入口9CA84、不同速率9E098及return的非普通状态/trace分支仍严格未支持。后续共享通道caller继续用本机状态，native IRQ/独立AT/AP/VM依赖仍缺。
- AVD：从有序祖先接zone_submap_init→kmem_suballoc→真实map/页库存，保留当前zone+20活动expander；不从其他Bus移植map或在持锁现场晚初始化。
- VM/VFS/typed：接有来源BootArgs内存/DT/video与kernel_map/pmap，再生产zone_submap、metadata、percpu/永久区，续原UPL/free和allocator；相同未知输入不重跑。
- SPTM已定位metadata启动生产链，需有来源BootArgs/loader/pool2祖先再接93e14映射/PTE/TLBI，不能晚插88770到活动request。TXM/SEP待真实world/MMIO/映射库存；DART保留postwrite与counter未知现场，不重复BUSY循环。完整启动/SEP正文未完成。
- 实机：等待目标M4换回通知，再按已授权身份先行的只读采集补输入；已完成历史日志/sysdiagnose不自动重跑。

## 待办
- 持续实现目标函数、数据结构和跨组件状态；完整启动、SEP/驱动/协处理器/硬件仍未完成，整体达成前不结束goal。
- 只检查新增或改变的行为，复用通过结果；按完成批次保存必要现场并推送私有分支。保留资料与环境，不刷写、不真实利用、不未经授权外部发布。
