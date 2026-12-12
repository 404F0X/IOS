# 目标
还原并实现M4 iPad Pro／T8132／iPadOS17.6.1（21G101，必要时21G93）的系统内部代码、状态与跨组件行为；完整启动、硬件、SEP及驱动均在范围内，整体未完成。

## 已确认事实
- 本文件是唯一当前状态；此前完整事实、恢复包依赖与组件历史沿用Gita2ded73:STATE.md及更早提交，不重新审计；各组件md保存详细输入、实现范围与停点。
- R=C:/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS；P为同级recovered-artifacts；Q=C:/Users/Color_Fox/apple-research-generated/20261210。私有404F0X/IOS的work/m4-state-continuation，草稿PR#1，已授权私有推送。
- WSL Codex-AppleResearch/researcher的VHD在G:/Hackergame/research/Codex-AppleResearch/ext4.vhdx，与Docker分开；venv已有Unicorn2.1.4/Capstone/gcc。证据research/recovery/。
- F盘恢复路线结束；旧RAM/swap无可恢复输入，保留已有环境，不再扫描F或旧内存。核心代码/现场已恢复，旧完整Ghidra/总报告未找回。证据Gitd7151e6及recovery-data/。
- 目标10063.142.1~1；公开XNU基线10063.141.1位于P/sources；21G93/101全部292成员10743345执行词相同，SPTM/TXM/ANE/DT相同，AP使用21G93 KC。证据research/recovery/{build_compare,rebind_21g93,rebind_data_21g93}.py。
- 社区21份原文/Wiki/旧文档已保全；论文主实验18.4/18.5，M4/17.5.1用于日志，2026 Mac资料边界单列。证据notes/community-sources.md及community-materials恢复包。 已直接执行固定m1n1原SEP/ASC协议、DART walker与寄存器、loader/TCR/PTE类；eiln/ane原ane_submit编译调用，eiln/avd原模拟器执行目标两份reset共34665词至WFI。证据research/{sep_ap,dart,ane_ap_notify,avd}/community*。
- 原iPad16,3/J717AP/T8132实机为17.6.1/21G93，panic UUID54435f5f-1fb9-373a-9fef-d4640a2c54fb；最近USB是iPhone17,2/t8140/27.2.1，已在采集前停止。历史日志/sysdiagnose无新增BootArgs，不自动重跑。证据Q/device-*。
- Native BootArgs的memSize/physBase/DT/video/heap_top/carveout/RTBuddySeg仍缺；DT/chosen与MCC不能替代。SPTM原复制0x480B后发布，4d0000是组件容器。证据typed_heap/startup_dt_producer及vm_bootstrap/arm_vm_semantics。
- VM已有kernel_map/native_pt_attr，原native pmap停814CA60缺mem_size；完整zone_submap/metadata/原生物理页库存未产；早期4MiB LAB因PCIe冲突EXCLUDED。证据research/vm_bootstrap/及8d6c8eb:STATE.md。
- 真实vm_map_init8735094产zone_array[15]本体AB61A80/self及stats=AC16998；旧同Bus map-create进零库存808534C。6scope1051词/C通过，634词ctor与39词allocator前缀用read-proof复用。旧ID16 security现场保留；新续接见下。证据vm_bootstrap/early_map_zone.md及Q/vm-early-map-zone/。
- 早期vm_map_init调用8733A28早于kmem_init8733A64；功能分支声明首次zone零库存及真实8730D08 upto5 writer ABI，没有分配成功服务；consumer持ticket/preemption1，后续库存从更早祖先产生。证据vm-early-map-zone/startup-context.json及early_map_zone.md。
- VM/VFS/UPL五模块、root mount/vnode及历史引用/回滚链已恢复；实际lookup/insert、多页UPL与979词同Bus lock→两次insert→unlock→UPL两次lookup/cleanup返回0见8d6c8eb与research/vm_upl_lifetime/page_lifecycle.md。 lookup软件CPU为Unicorn2.1.4 pauth_active=false，XPACI identity；错误猜strip已修，native/PAuth-active strip未支持。各Bus不迁移RAM/PAC/CPU bank/成功输出；真实未知保留Frame。证据page_lookup.md及各组件文档。
- typed heap已有view分类/预算、BootKC6820声明及data-heap选择；kt_fixed_zones/kh_zstart/percpu库存仍缺。startup表2782项排序314329词通过，第4callback缺DTInitialized。证据research/typed_heap/及8d6c8eb。
- SPTM页状态/PAC/TLBI/异常/GENTER有界实现沿用research/sptm*/；93E14仍缺594E0 metadata。新loader直接执行固定m1n1 prepare_image三次及CL4一次，20源切片完整字节相等，原顺序产21范围/0x7058000B，独立C四case通过；native缺heap/RAM，软件256MiB止RTBuddySeg，4MiB payload止BootKC-rx，late字段/最终DT尚未发布。证据sptm_loader_plan.md及Q/sptm-loader-plan/。
- TXM局部链存在，fatal5805C SVC与pre-TXM60B14 MDSCR/world/MMU输入仍缺；SEP/iBoot正文加密，SEP AP协议/构造/发现/发送已有实现，原生映射/共享buffer待产。证据research/{txm_exception_entry,sep_ap,boot}/。
- DART真实DIAG_LOCK写三实例、BUSY等待/调度/重试已实现；当前7B1B8缺新counter、原postwrite硬件状态未产；社区AccessSession的RD/WR/跨页/64位segment已接。证据research/dart/及8d6c8eb。
- ANE UUIDccdf9835-1b7b-3e14-b2f9-a57ed24f0167/RTKit2419.140.12；DT通知PA501660000已绑定。AP原start缺kernel_task及driver+298映射，握手表/buffer待AP/VM生产；kernel_task缺proc_task_zone等原库存。证据research/ane_ap_notify/driver_{start_vm,handshake}*。
- ANE同reset软件CPU分支已接MMU/BSS/arena/cache/配置/mapper/外围/调度，SPTM/硬件原输入仍独立；native主线88F4缺AP GPIO7，cache第二record3C0EC缺10020848。历史范围/词数直接沿用8d6c8eb及mmu_runtime_*.md。
- ANE真实基类channel worker已登记IRQ/三multiwait并返回7CAC；callback12458经基类vptr进入CXXPureVirt→9F270，14原词/C已过。实际派生6BE0/6AAC的32B声明表/count/shared buffer待AP/VM生产，不替换原vptr。证据mmu_runtime_channel_{start_return,event}.md。
- 新vm_map_steal_memory873539C实际使用KC静态早期页，365词/C通过，产map/entry/holes各4000B及metadata/buddy基址和真实free-chain；同Bus保留ID16构造Frame。原CPU cram30词停7FC0C48 DC ZVA。证据vm_bootstrap/early_map_inventory.md。
- 新zone_cram_early8731890直接链接现有bzero及真实80870F8 zcram：1435新词/C通过，176122B适用RAM/有序访问/架构一致，实际产78free/avail元素、bitmap AC201C0、partial-list、wired1并解锁返回；明确软件DCZID4/EL1许可，原生CPU现场保留。证据early_map_cram.md及Q/vm-early-map-cram/checks.json。
- 新vm_page_grab_options810C2F0两输入176词/C通过，同Bus真从free队列摘page0、count2→1、qstate3→4，停8727000缺libSPTM ready。percpu软件入口单列，尚未发布magazine或返回页；dense/sparse查询已实现待同域生产者。证据vm_upl_lifetime/page_grab.md。
- 新dw_ctx_zone原声明872EE28 ingest73词/C通过，产flags8062/size0F000208/实际scratch条目，520B选576B类；真实view+0 writer8026A78与私有stats writer8026AE8已定位。完整collector仍先缺data-heap kh_zstart，原UPL缺view字段。证据typed_heap/delayed_context_view.md。
- 旧apfs-available-retype与sptm-shared-export的continued RAM未恢复；已查P及91份恢复包无原文件，不再搜索。可用祖先是20261210-rebuilt-sptm-checkpoints.tar.gz内四份rebuilt-sptm-boot-base文件，后续从其整域继续。证据Q/vm-owned-page-lifecycle/ancestor及现有恢复包。
- 新ID16→callback→ID17→callback→ID18构造528词/C通过，真实self/stats与reserve32/512/0，116有序访问/183922B RAM及PAC/MRS一致；用实际format8及明确软件IA，native IA/CPU拓扑未知现场保留。最终真BL8735148进入首cram。证据early_map_constructor.md及Q/vm-early-map-constructor/checkpoint.json.gz。
- 新原caller三次cram连续4278词/C通过，实际map/entry/holes产78/204/512元素、3页与762次ZVA；512位图真实走8087710向量全1填充，138读/48913写/183834B适用RAM一致。停87351A0缺stolen_count AB5DBFC；后续wire_count_initial AB81D94待vm_page_bootstrap87364FC，当前wire_count实际ABA0FB4。证据early_map_cram_sequence.md及同名Q目录。
- 新SPTM LAB整域884C8/87B68实际重分类82页，24453新词/C通过；76024导出51词刷新真实dense指针至27140000；AP init→锁→insert→完整free→unlock→grab1322词/C返回原页16100000，PA8002B8000。三段25826词，C从初始PA重跑producer后读取，未安装原target输出。证据vm_upl_lifetime/owned_page_lifecycle.md及Q/vm-owned-page-lifecycle/result.json。
- 上述祖先继承4MiB LAB范围800000000..800400000，与DT PCIe row1冲突，原生VM映射仍EXCLUDED；新checkpoint/source明确native_mapping_admissible=false。原生890B0 SPTM-ro/TTBR和AP BootArgs库存仍缺。证据同目录ancestor-classification.json。
- 新同域组合实际发现并修复grab slow-unlock后的preemption读取PC：slow810C71C，fast810C6BC。失败C保留，仅重算新组合C；全部原target与旧cases复用。证据ap/C-difference.json及C-corrected-grab-unlock-PC.json.gz。
- 新map allocator六scope354词/C通过，明确post-randomizer内部ABI实际清bit1/free78→77、metadata1→209，算元素AC28170、解锁/zero-check并真实初始化map；该旧Bus缺ID17 self，后继停8088EE4 NULL+40。完整入口保留PRNG cache ABE44C0缺口，真实early seed writer7词停8138C50 prng_ready。证据early_map_allocate.md及Q/vm-early-map-allocate/checks.json。
- 新PRNG完整Args发布→熵消费/清除→SHA256/HMAC-DRBG→random_bool_init→两次KISS取位，152522新增原词；C从明确64B软件熵/nonce计算，完整111155B RAM通过，crypto内部按算法语义边界，KISS逐有序访问/架构通过。真实cache由writer生产，返回E3/8E；native仍停8138CA0缺erandom callback。证据early_map_prng.md及Q/vm-early-map-prng/checks.json。
- 新四zone/三cram同Bus接上述producer及完整vm_map_create_options，988新消费者原词/C通过186145B RAM/1248B有序访问/全部架构，实际返回map AC2BB20、holes AC311E0，free78→77，真实随机两次E3/8E。旧152125词producer通过22785次read-proof复用，C在本Bus重算；原87351A0计数停点仍保留。证据early_map_runtime.md及Q/vm-early-map-runtime/checks.json。
- 新_vm_object_allocate80E7350及87356AC bootstrap tail实际产四静态对象+普通对象、模板/packed head/锁/refcount/size8000。真实internal flags选择AB8159C，实际UPL缺activity触发panic，新增80F9D18..24创建引用writer后activity0→1→0，完整两页insert/UPL返回818F850/0。八阶段1414原词/C匹配637有序访问/8464B RAM/架构，resident2/锁00420000/group5；完整zone/物理页/UPL分配仍为依赖。证据object_initialize.md及Q/vm-object-initialized-lifecycle/checks.json。
- 新原调用绑定排除VA-only捷径：vm_map_init先需stolen/wired初始计数，真正kernel_map由后继kmem_init发布，zone尺寸另需BootArgs/sane_size；普通map AC2BB20保持函数ABI身份，新执行0。证据early_submap_runtime.md；恢复包20261212-vm-early-submap-predecessors.tar.gz为5成员/42799B原文/14161B压缩，依赖8f7ce52。
- 旧完整UPL获取所需r26-upl-complete/target-spans.json与matrix-2-0-0-False/fixture-a2.json仍缺；24份相关恢复包/旧文档无此路径，不再搜索；当前可用实现与新生命周期保留。证据EXPERIMENTS本轮。
- 新VFS getwithref→两次put_from_pager→get四调用562原词（113读证明复用、449新词），独立C匹配74读30写/18996B RAM/架构，实际IO1→2→1→0→1，use1/hold0/mutex0/preempt0，各返回0。thread+3E0为thread_ro/zone3，原声明60B与真实reciprocal02AAAAAB用于明确软件typed输入，原生vnode/zone3分配仍缺。证据vm_upl_lifetime/vnode_reference.md及Q/vfs-vnode-reference/pager-checks.json。
- 新真实vnode_pageout84FBD4C五case1059原词/C通过；实际inline getalways与getwithref不同，两错误退出归还IO并返回pager2/EINVAL22；invalid UBC真实进入80FFD54后缺AB35440，普通与双脏页实际产VNOP record后需ordinal。每case19837B RAM/有序访问/架构通过。证据vnode_pageout_bus.md及Q/vfs-vnode-pageout/checks.json。
- 新真实ordinal605词、builtin strict33词、APFS注册6091词/C通过，numops63/pageout47、6vectors/194显式项/184默认项，9812B RAM匹配。静态format8声明7F69D58原目标A74492C，实际81D04B0写主slot9300178。动态注册是postallocator ABI，未完成vfstable_add；builtin真实停8085140。证据vnode_ops_initialize.md及同名Q目录。
- 新同Bus真实ordinal/注册→vnode_create81A3F7C..FA0发布v_op/type/fsnode→pageout两ABI366新原词/C通过；6696词原producer按相同GPR/SP/NZCV/SIMD及全读证明复用，C从source/raw storage重算。29737B RAM及2945/2954有序访问/架构/pending一致，两请求真实派发A74492C，IO2/preempt0。证据vnode_pageout_registered.md及Q/vfs-vnode-pageout-registered/checks.json。
- 新thread_ro真实模板/发布39词及stack_init73词→保护复制36词/C通过；软件空commandline由真实解析器执行，stack_size4000由writer产生，39词读证明复用。RO owner仍为raw CC，真实保护链停87269A4缺7AD6468/libsptm_state，原生zone3 stats停点保留，当前VFS仍用明确context ABI。证据thread_ro_initialize.md及Q/thread-ro-initialize/stack-producer/checks.json。
- 新同Bus APFS入口续接19原词/C通过，含逃逸VNOP record的2读/46113B RAM一致；实际vnode_mount返回NULL后81CFF50读8F8/8B停止，未消费fsnode。旧caller不重跑、无新RAM/CPU。证据apfs_pageout_entry.md及Q/apfs-pageout-entry/checks.json。
- 新mount初始化3case861原词与insmntque15case886原词/C通过；producer停81A2370，MAC label真实pending8707C90；同Bus注册→mount→关联→发布→pageout/APFS共7327词，7058读证明复用、269新词，3096有序访问/33101B RAM/架构通过，队列/hold1、IO2/preempt0。实际停A744978读NULL fsnode+98，constructor未返回与ABI接缝已记录。证据mount_initialize.md、vnode_mount_associate.md、vnode_pageout_mounted.md。
- 新MAC label真实mount callee/zone4 wrapper/owned模板116原词/C通过；KC empty_label和owner形成32B逃逸模板，真实stack_init读证明复用并由C重算，停87269A4缺libsptm_state。RO元素仍CC/native zone4分配未产。证据mac_label_initialize.md、Q/mac-label-initialize/checks.json。
- 新APFS fsnode376+8原词/C通过，实际清零/1A8 header/三RW/一mutex/accounting/flags(1<<44)；完整片段的group为明确软件ABI，native allocator/sourceinode未产。修正原oracle尾B callsite，保存APFS/MAC原trace零guest/C元数据检查。证据apfs_fsnode_initialize.md、object_lock_check.py。
- 新真实permanent zone1构造/10B申请256原词、实际expander83456原词/C通过；产self/stats/flags B00/size1，真实DRBG算10页/2 guard/请求30000，最终preempt0，停80859E0缺79D3B40 submap0。C匹配20项前缀访问/24B context/251725B RAM，crypto按算法语义；过宽provider零submap诊断已拒绝保留。证据typed_heap/data_heap_producer.md及Q同名目录。
- 新zone4真实声明AC7F710→8731918→808A2F8及只读geometry已静态绑定；native顺序先zone_init submaps/metadata/zone1+2，再从zone2真实分配stats后写AB61248。运行态新增0，不拿VM库存替换；证据mac_label_zone.md与Q/mac-label-zone/。
- 新同Bus KC setter/292成员adjust→Args/物理前缀→完整kernel/fileset布局133596组成词/C通过；118531 producer词与layout12512前缀全读证明复用，后续2553新词到8150E00→8151668 arm_vm_prot_init。37360公共访问/489009B RAM/pending一致，23segment/2section及end_kern/page几何/VM边界真实产出；native准入false。证据arm_vm_layout.md、Q/arm-vm-layout/collection-adjust-checks.json。
- 新APFS constructor→source inode缓存/属性→实际RW锁→metadata strlen/key大小→真实kalloc408原词/C通过；145原producer读证明复用，C重算。mode81A4/+68=2B008/+98=120001080000，scratch/key各停8026C78/8026C88，native分配/B-tree未产，vop确认AE14880。证据apfs_vnode_prepare.md及Q/apfs-vnode-prepare/allocator-tail/checks.json。
- 新SecureDT Lookup/Property/skip/recursive/strcmp/Init/lockdown结构化C完成34ABI/5458原词；PE_init_platform fresh前缀4scope212词真实消费BootArgs DT/video并发布PE/SecureDT，到8702F60内部边界。公共访问/RAM/arch/strict/返回通过。证据secure_dt.md、pe_bootstrap.md及Q对应checks。
- 新arm_vm_prot_init同Bus初始55词缺PE head；真实Args COPY→PE/DT后软件/原模板1669/12184组成词均返回8150E04，C/公共访问/RAM/arch/返回SP及callee-saved通过。原模板缺TrustCache/AuxKC/五BootKC属性。旧checkpoint pre-BL选择已修，consumer读原target.frame，无重跑原layout。证据arm_vm_protection.md及Q/arm-vm-protection。
- 新BootKC最小真实chain页A8C8394..84F4产804指针（411auth位、inactive-PAuth），4case38349新词/C2通过，含五范围/稀疏slot/缓存/原未解析严格边界；当前仅声明804原字段与metadata，不覆同页raw槽。未导出W8/W16错误flags及完整native loader仍待实现。证据bootkc_ranges.md及Q/bootkc-dt-ranges。
- 新完整同Bus pointer→KC/Args/VM→PE/DT→保护→BootKC范围：软件/原模板3547/14836新consumer词，组成170939/192743词；41906/43907公共访问、497403/796107B RAM/arch/strict一致，分别5段7页与0段0页，到8150F60。全部C从recipient原输入重算，原前缀读证明复用；native准入false。证据Q/arm-vm-bootkc-composed/*/checks.json。
- 新pmap_data_bootstrap含真实DT override、PP/PV carveout、PTD链/锁/scratch与perCPU路径；5scope14329原词/C通过，显式DCZID4路径到87274D4→A8C8CC4 selector13，原native IO缺口保持。证据pmap_boot_data.md、Q/pmap-boot-data/checks.json。
- 新pmap_bootstrap8141ACC真实锁组/静态compact-ID/kernel_pmap并直接调用814CA24，9scope5402词/C通过，原native停8727330读7AD64D0；SPTM debug四case3586词、shared Args两case69词、AP libsptm_init五case170词/C通过，真实130稀疏表、138/140 IO及ready由writer发布。完整静态页/字段事实沿用5ac5287:STATE.md及pmap_initialize/sptm_debug_header/sptm_shared_args/libsptm_initialize.md。
- 新完整软件SPTM shared writer→COPY→AP libsptm_init→VM/layout/PE/DT/offsets→pmap/data共178015词，27421新词/150594读证明复用；C2匹配43092访问/512439B RAM/架构/strict。earliest旧ready/row指针删除为raw输出，IO为显式空软件库存；停7FC0C20写FFFFFE0040200000/8B缺backing。原生IO/DRAM仍待产。证据Q/arm-vm-pmap-composed/checks.json；callee-entry比较修正未重跑target。
- 新真实SPTM IO查询/校验与明确POST复制7case178561词、87334 allocator16case8817词、87100叶查询/877A8权限12case838词全部独立C通过；权限真实写87820后停87824未知DSB，成功service为0，POST未接成allocator返回。证据6134f9a及Q/sptm-{io-ranges,boot-allocate,page-permissions}/checks.json。
- 新同Bus真实88行IO查询→87334→877A8/87100共89258词（1437新/87821读证明复用），10553公共访问/402393B RAM/C一致；产count88、pool2used1/kind2/16KiB zero，停8713C缺5BB30，IO pointer尚未发布。证据sptm_io_allocate_composed.md及Q/sptm-io-allocate-composed/checks.json。
- 新88208 DMB/8820C ISB显式软件域已接：单PE同步Normal RAM/固定取指上下文，193词读证明复用、10新词真实返回，35公共访问/323599B RAM及order/fetch epoch一致；默认unknown保留，TTBR/PAC/TLB未填。证据4a1ef42、vm_bootstrap/sptm_boot_barriers.md及Q/sptm-boot-barriers/。
- 新88618区域合并12case4599有效原词/C通过；零page、双邻接、u32溢出与88750降序匹配，等pages行序7,1,2,3,4,5,6,0；直接复用AppleLibc qsort，明确算法边界。采集失败另55词保留，旧IO未重跑。证据sptm_boot_regions.md及Q/sptm-boot-regions/。 此前qsort五case38505原词/598比较结果沿用a2ded73，BSD许可和固定上游源码已保留。
- 新88F14..890A4完整mapping315172原词/C通过58147公共访问/340087B RAM/6屏障；2528 reserve、3 commit、正常L3有240leaf/保护L3零leaf、2 region、pool0/1/2 used4/0/13、flags73→173。bit8属软件转换阶段，实际TTBR0/1写893A4/893B8。证据ec18c18及Q/sptm-boot-mapping/。
- 新earliest冷零count/A5描述符与工作区→原workspace/三883D4→prefix→完整mapping，同Bus372670组成词全部CPU/原词/有序读证明复用；C从earliest自产一次prefix后接mapping，320289公共访问/604215B RAM/6个重算屏障一致，无targetRAM安装/成功服务。原main调度未接、prefix/qsort仍算法语义。证据sptm_boot_mapping_composed.md及Q同名目录。 新恢复包20261212-sptm-mapping-phase.tar.gz保存四目录106成员/3638227B原文/456274B压缩，源ec18c18，依赖a2ded73及此前包/固件；含全部输入/target/C/Frame/读证明/失败与RESTORE，排除编译产物。阶段319781有效新原词，整体未完成。
- 新文件后备44原窗口/2816B、8未知边界/10overlay写probe通过；三完整RO查询+缺RTBuddySeg四case2911新原词/C匹配，真实pending94A44。ADT为prefix对象的函数ABI，非final boot DT；未接本loader域映射/TTBR。证据sptm_loader_backing.md、sptm_loader_queries.md及Q对应checks。 恢复包20261212-source-loader-prefix.tar.gz为39成员/248440B原文/57509B压缩，源77bd367，依赖既有固件/固定m1n1/TrustCache。
- 新实际SPTM物理入口68388→6B000已执行到6B374首DSB前：原公开loader前三赋值产32B显式BootArgs前缀，两内存配置+三严格case共49666新原词；table body独立C匹配8204/8205写及各131072B表，41次实际描述符walk各通过，根来自本域完整固件。尚未启MMU/接SPRR或完整handoff。证据sptm_entry_tables.md及Q/sptm-entry-tables/checks.json。 新恢复包20261212-sptm-physical-entry-optional.tar.gz为54成员/361255B原文/123461B压缩，源1397e4e/依赖737d570及既有固件。
- 新真实74664..74A6C六项optional descriptor块6case22272原词/C匹配3194公共访问；当前prefix六缺项真skip，存在case自产5行count2→7，错误/部分写均保留。RTBuddySeg/SEPFW/preoslog是m1n1必拷策略、目标SPTM允许缺省；native存在性仍未知，后继74A7C必查BootArgs。证据sptm_optional_blobs.md及Q对应checks。

## 当前假设与下一个实验
- VM页：SPTM LAB所有权→AP页roundtrip已成链；原生准入仍缺有效BootArgs/物理范围与loader，保留EXCLUDED分类；不继续把LAB范围当作原生映射。
- 早期map：完整函数ABI map/holes已返回；原caller两计数仍依赖vm_page_bootstrap→pmap_startup/steal→87364FC，原生最早缺814CA60 mem_size/BootArgs；kmem/submap的VA-only路径已排除，下一步仍需同祖先真实物理启动生产者。
- typed context：永久zone1已构造，真实expander先需VM submap0；下一步同祖先生产kernel_map/submaps/metadata与原生页库存，再接permanent分配、data/shared-heap及view/stat writer、UPL。各原Bus保持独立。
- 新source-loader域实际_start自产初始identity/highVA根并停6B374 DSB，下一步同域串行RAM屏障、原SP/LR到SPRR控制和后续TTBR/SCTLR；静态6B378/37C把X30指向73638。旧88770主mapping域保持独立；optional块待接前驱/必需BootArgs，native heap/RAM/最终DT仍缺，旧LAB EXCLUDED。
- VFS真实mount/关联已接APFS，VREG fsnode初始化及source inode属性已推进到metadata/真实kalloc；下一步data/shared heap与native分配、metadata zone AE14D28/B-tree，再接formatter/vnode_initialize/A709690回链。volume仍需typed view7F6D4B0/container A71C278和setter；不拿root DIR或STAGED替代。
- 实机等待M4换回通知，再按已授权身份先行只读采集；不重跑已结束历史日志/sysdiagnose。

## 待办
- 持续完成目标函数、结构与跨组件原生状态；完整启动、SEP正文/驱动/硬件仍未完成，整体达成前goal保持active。
- 只检查新增或改变行为，保存必要现场并推送私有分支；保留资料/环境，不刷写、不真实利用、不未经授权发布。
