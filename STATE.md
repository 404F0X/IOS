# 目标
还原 M4 iPad Pro／T8132／iPadOS 17.6.1（21G101）的系统状态与可执行行为；复用公开 XNU，逆向目标差异与闭源组件。当前材料P=C:/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts；仓库R为同级IOS。原F材料目录已失效。

## 已确认事实
- 用户授权并行及仓库 https://github.com/404F0X/IOS；main首批9e155bc，当前work/m4-state-continuation及草稿PR https://github.com/404F0X/IOS/pull/1；固件/生成运行数据作为外部输入。
- 本文件是唯一当前状态；旧长状态归档至 P/notes/legacy-status-20261206.md。旧证据以P为基准，新代码以仓库为基准。
- 目标内核10063.142.1~1／T8132，公开基线10063.141.1完整源码已重取。21G101的kernel/SPTM/TXM/ANE/Exclave/DT/TrustCache均从Apple CDN按范围恢复；kernel137个旧字匹配，SPTM/TXM/ANE UUID匹配。证据P/firmware/{restore-21G101,kernel-binding-restored}.json及research/recovery/firmware_restore.py。
- insmntque真实生产签名mount/队列/hold/ref并接APFS。root-mount post-allocation ABI已实际生产defaultIO/锁/三队列/vfstable/flags204081，同mount消费导致真实MNT_RDONLY→EROFS30→UPL清理/swap回滚（bitmap6→2、iocount3→2），停waitq873166c。真正root入口缺mount_zone，另pending MAC-label zone4分配；磁盘/元数据仍为有限输入。证据：research/vfs_mount/root_alloc.md、runs/vfs-root-alloc/{checks,association-checks,root-pageout-checks,root-pageout-finish-checks}.json。
- VM/VFS/UPL原有5个Python模块与两份contig源码已原样迁入仓库；迁移示例errno0、offset512/resid0、abort[1]。证据：research/vm_vfs_upl/README.md、runs/vm-migration/stdout.json。
- 普通UPL最后引用的完成回调新增99词及可读C；2例与Unicorn原机器字的寄存器/内存/访问序对齐，ref1→0先解锁再认证分派到显式callback90000，ref2→1直接返回。证据：research/vm_upl_target/README.md、runs/vm-upl-target/result.json。
- UPL真实写者/内联发布/实际callback已接；释放入口连续解锁/销毁mutex/group，再执行真实kfree_ext清零bitmap16B/header160B、插入magazine并返回90000/SP34000，新增allocator例与原机器字/可读C对齐。前三入口I/O衔接为显式handoff。证据：research/vm_upl_lifetime/README.md、runs/vm-upl-allocator/result.json。
- VM真实UPL→APFS空registry→EBADF9/512→blockmap34→清理/真实PAC返回与swap回滚已接；真实boot页kind0 ownership4/panic保留。独立组件147页0→11后VM通过ownership进入kmem；真实vm_map_init/zone_create_ext发布zone16 self/stats=ab61b40/ac169b8。保留旧fault Frame，分叉caller真实重读后进入zone_expand，VMPRIV/24B活跃context已写，锁释放/preemption3，独立LAB熵/计数器经真实Args复制/PE seed/SHA256/HMAC-DRBG后ready1、reseed_counter2，RETAB返回808571c/X0=da4119483fbf320d后，实际VA选择14页/4guard/mask2421；真实vm_map_steal_memory→vm_map_init续体→zone_cram_early供三静态页，zone15/16/17库存78/204/512；实际kmem_suballoc构造map ac2afc0/holes ac318a0，因有限父map17000的min=max0，vm_map_enter返回1并到872d078 nofail panic。6803新增原字/四段C通过，counter8/preemption3/VMPRIV/held页保留。证据：research/apfs_pageout/early_vm_inventory.md及C输出checks.json。
- XNU新实现137条指令，4项有限检查通过；X23来自静态BootCpuData ab4c630；TPIDR发布先于阶段3/4；allocator表项属阶段7。证据：research/xnu_bootstrap/README.md、checks.json。
- qsort与实际比较器1474条指令已接通；真实2782项startup表排序完成，下一边界841b92c；新增2例通过。证据：research/xnu_qsort/README.md、runs/xnu-qsort/checks.json。
- early trace 47条指令已接通，实际写早期buffer，真实startup抵达首个initializer 8730e98(X0=ab24e30)；新增1例通过。证据：research/xnu_trace/README.md、runs/xnu-trace/checks.json。
- 普通tunable initializer/parser新增295条；PE_state.bootArgs发布者新增257条。显式空命令行经目标8702eb0发布，startup自然完成3项并推进cursor到ac6f2a0，下一函数8730d20。证据：research/xnu_bootargs/README.md、runs/xnu-bootargs-continue/checks.json。
- DT initializer新增94条，复用同目标R81；再补14条SMR check-in间隔回调后，无DT/空命令行fixture自然完成161项，cursor=ac70170，下一872ce18。SMR字段对应公开smr.c/rtclock换算。证据：research/xnu_startup_next/README.md、runs/xnu-startup-next/checks.json。
- perCPU/stack_init/panic_init及两个格式化小函数共新增201条，3例自然完成197项initializer；目标写16KiB栈大小/掩码及LC_UUID字符串，下一87324fc。证据：research/xnu_percpu/README.md、research/xnu_stack_init/SOURCE.md、research/xnu_panic_init/SOURCE.md、runs/xnu-panic-init/checks.json。
- zone/SFI与exclaves_check_sk新增94条、2例，已完成205项；7ad54b0为SPTMArgs，下一872d324读取sk_bootstrapped(+c0)时因未发布对象停在地址c0。真实发布者为814f714，之前复制0x188B。证据：research/xnu_tunable_tail/README.md、research/xnu_sk_bootstrap/README.md、runs/xnu-sk-bootstrap/checks.json。
- SPTMArgs真实对象a5018由75e14完整210词constructor生产；sk_bootstrapped来自58220及CL4地址算术。新增274词，1例停必需CL4-entry查询72858，XNU205项结果复用；跨monitor60eb0字00201420仍缺。证据：research/sptm_boot_args/README.md、runs/sptm-boot-args/checks.json。
- 动态DT链新增683词：7382c真实发布589a0重定位指针，复制488B BootArgs、发布DT wrapper/memory-map节点，flags0→1→3；独立后继调用实际查164B原始DT并停94a44缺CL4-entry。证据：research/boot_dynamic_dt/README.md、runs/boot-dynamic-dt-relocated/checks.json。
- SPTM73638→88770实际生产pool/region/root与arena→CPU+e38→Args+0，真实CPU initializer在LAB MPIDR下返回。实际89428/89488重发布dense/sparse，PA-backed组件view及独立物理页oracle接通；显式LAB冷缓存ABI下65次实际分配使pool2 used13→78、flags17b→37b，10个CPU的+420/+428/+430均由目标生产。原88770的12项保存字完好，staged诊断少恢复70B SP曾误读返回帧；已按原写者恢复架构SP并真实RETAB返回74f90。后继GENTER按已guarded的LAB bank保存异常态；真实SPRR权限视图/维护/切SP/PAN及RET返回74fa4，再完整counter设置；新m1n1源算法LAB loader按目标MachO/Exclave v3/TrustCache生成21项稀疏描述符，真实72924→74db0→76524发布12范围并返回，753b8校验六组至75634缺ACC_CTRR_C_EL1。19197新输入原字/PA/栈/独立C通过；LAB shadow非M4硬件控制状态。真实boot仍停890b0/TTBR未执行。证据：research/sptm_startup_memory/{genter,guarded_permissions,counter_setup,loader_layout}.md，world/SP/PAC diff审查无P1/P2。
- 真实kind19表项调用8b818 callback（28指令），写frame+4后返回owner，推进至869fc acquire边界；新增2例通过。证据：research/sptm/callbacks.py、runs/sptm-callback/20261209T194426.496565Z/checks.json。
- 869fc是a53f8上的RCpc acquire读，发布者8909c用LDSETL置bit8；非法flags的94a64已实现，新增1例到94948。证据：research/sptm/authority.py、runs/sptm-authority/20261209T195450.292528Z/checks.json。
- 显式串行domain同backing实现acquire，真实release RMW后owner写PTE并到86b38 barrier；2例通过，memoryview宽度缺陷修复另增1例通过。证据：research/sptm/ordered_memory.py、runs/sptm-order/20261209T200335.877385Z/checks.json、20261209T200643.750528Z/checks.json。
- 86b38 DSB ISHST已按同步backing/store完成契约接入；2例到86eb0 SYS，新增排序diff审查无发现。证据：research/sptm/ordered_arch.py、runs/sptm-barrier/20261209T201908.990567Z/checks.json。
- 86eb0字d50893a9是标准Arm TLBI VALE1ISNXS（FEAT_XS），并非Apple私有SYS；编码、ASID/TTL/VA字段及nXS副作用已对上固定m1n1和Arm官方文档。证据：research/sptm/sys93a9-source.md。
- 有限TLBI provider接真实X9，按显式regime/VMID/PE/ASID/XS状态失效叶项，旧XS0访问完成独立记录；5例通过，自然到86b5c DSB ISHNXS，新增diff审查无发现。证据：research/sptm/tlbi_va.py、runs/sptm-tlbi/20261209T204001.968177Z/checks.json。
- DSB/ISB新增5例含一次审查后的窗口回归：原PC等待/恢复、epoch由取指消费、连续两轮按各自PTE/TLBI/DSB关联成功；自然返回owner到8fbd0 STLRH，锁仍1。证据：research/sptm/dsb_nxs.py、isb_sync.py、runs/sptm-isb/20261209T210020.549274Z/checks.json、runs/sptm-isb-window/20261209T210645.271845Z/checks.json。
- 8fbd0实际X19同域STLRH释放已接，正常锁1→0并恢复寄存器/SP，下一8fbec RETAB；2例含部分写故障保留unresolved且不恢复。证据：research/sptm/release-source.md、runs/sptm-release/20261209T211152.940962Z/checks.json。
- owner显式APIB/SP签名认证新增2整链例及12次原QEMU C auth对照，真实栈保存/恢复后返回60324 DAIFSet边界；另1例支持guarded EL2有效key配置，EL2不套EL1的HCR.API trap。真实M4 EL/key未知。证据：research/sptm/owner-pac-source.md、runs/sptm-owner-pac/20261209T212800.665835Z/checks.json、runs/sptm-owner-pac-el2/20261209T214056.601881Z/checks.json。
- caller DAIFSet/实际保存X0..X7/签名栈返回和SPSel已接；4例及1个审查回归在显式世界/SP bank下DAIF80→3c0、切栈/恢复上下文并到8e918 PACIBSP；活动bank随SP写入同步，60278故障恢复不重放SPSel。证据：research/sptm/caller-source.md、runs/sptm-caller-stack-regression/20261209T220114.554643Z/checks.json。
- SPTM event5旧clear分支实际按状态2选择60eb4，APIA认证后恢复X0..X7及SP bank，沿75cc8真实诊断到947d4；3例。slot签名为明确实验loader输入。证据：research/sptm/event5-source.md、runs/sptm-event5/20261209T221412.720172Z/checks.json。
- SPTM76300匹配kind33→5/PTE2000ff→2000a3，经VALE1IS/DSB/ISB后7633c发布100→4100并RETAB；3新例及1个审查回归通过，普通TLBI等待完整old_all_accesses（含初始已失效页的XS1）。证据：research/sptm/startup-README.md、runs/sptm-startup-old-xs1-regression/20261209T225429.166029Z/checks.json。
- SPTM6088c→event2→2→3/6021c→76300→event5→3→2/60b64及nesting0→1→0已接；新增尾段实际恢复SPSR13c5/SP0/ELR到60bf0 ERET，LDP第二拍故障延迟提交已修。750dc/8ed24实际发布3个handler/mask且拒绝重复；完整启动交接待接；ERET已按固定m1n1分派：旧LAB快照13c5是虚拟EL1h，严格停缺CL4上下文；独立虚拟EL2t/h样例实际ERET字经架构hook/C对齐，保留同SPTM/MMU/key；审查发现的inactive SP0误拒已修，唯一新增回归通过。证据：research/sptm_request_lifecycle/{README,REGISTRATION,ERET}.md、runs/sptm-return-registers/20261210T091511.040393Z/checks.json、runs/sptm-registration/20261210T092743.757277Z/checks.json。
- 真实89d5c构造CPU fffffff02709c030，state0→2到ERET；staged panic消费2→15，认证到完整612c8，实际读CPU+950的3fe40后停612d8 WFE，新增3例与原字/C对齐。该旧panic入口CPU+428属boot输入；新实际栈写者另见mapped_view.md。证据：research/sptm_panic_action/README.md、runs/sptm-panic-action/20261210T072308.702803Z/checks.json。
- TXM R173/R174内部连接已恢复；四组3700词真实映射完成构建/加载，原parser/bounds/prepare导入通过，R167表按原算法重建，跨monitor硬件往返待实现。证据P/reconstruction/runtime/txm-foundation-recovery/REPORT.json及research/recovery/txm_foundation_restore.py。
- TXM新增260ac调用者/库函数197条，同Frame/Bus执行实际内嵌299字节DER经parser/evaluator返回40；空DER清输出返回12c40，2例通过。证据：research/txm_context/README.md、runs/txm-context/checks.json。
- TXM260ac已补可读C实现；8例与目标caller差分，比较完整输出/状态/调用顺序，含fresh sentinel与部分写故障；callee仍复用原始指令实现。证据：research/txm_context/context.c、runs/txm-context-readable/checks.json。
- TXM constructor/DT/字符串/输入发布者新增1081条；6例覆盖research/device状态、目标错误分支、DT context/ready与bootargs真实写者；C guest布局偏移断言通过，日志1cd24待接。证据：research/txm_constructor/README.md、state.h、runs/txm-constructor/checks.json、publisher-checks.json。
- TXM日志/formatter/copy与restore新增1306条、5例；同状态DT publisher→真实caller→bootargs已接，constructor实际写64B iPad policy及指针，下一1b378 PACIA(target1b1c8/modifier a51f)。证据：research/txm_log/README.md、runs/txm-log/checks.json、runs/txm-restore/checks.json。
- TXM显式实验PACIA与原始QEMU C的16次primitive/32次AddPAC一致；新增UDID143词，1例完整constructor返回，9个签名指针/UDID/DER状态由目标写入。真实M4算法/key/控制寄存器未绑定，默认仍停PACIA。证据：research/txm_pacia/README.md、runs/txm-pacia-{oracle,constructor}/checks.json。
- TXM完整constructor/UDID已有可读C，9例与目标差分覆盖全状态/写序列/外部调用/PAC及故障停止；损坏DER到50e84 BLRAA认证边界。证据：research/txm_constructor/SEMANTICS.md、runs/txm-constructor-readable/checks.json。
- TXM真实重定位函数处理1179项/573签名后，同Bus实际读取并认证错误日志callback；3例含错误key/缺上下文停止。保存现场再经真实fatal格式化到5805c SVC，另1例通过，X16=fe00000000、panic全局=1。证据：research/txm_relocation/README.md、runs/txm-relocation/checks.json、runs/txm-relocation-panic/checks.json。
- TXM/SPTM分阶段接收复用原panic Frame/RAM，实际60ab8保存的5环境字段由FE分支读回并发布原panic指针到record；4例与Unicorn原机器字对齐，停87a74。编码已对上m1n1 SPSR/ESR/ELR_GL1及TPIDR_GL2；异常投递和寄存器硬件副作用仍缺。证据：research/txm_sptm_panic/README.md、runs/txm-sptm-panic/checks.json。
- Panic实际87a74转换/8c08c dense metadata/86694三层遍历已接，60ff0把结果写回原record+38并恢复SP，下一61008；5新例与原机器字及可读C对齐，实验VA3fe40→PA8a0003e40。证据：research/txm_panic_translation/README.md、runs/txm-panic-{translation,page-walk}/checks.json。
- Panic后继真实切SP bank/生成40B诊断记录/CASH选owner/分派event9或11到8e918；4新例对上Unicorn原字及可读C，失败CAS写回为明确backend配置。证据：research/txm_panic_dispatch/README.md、runs/txm-panic-dispatch/checks.json。
- SEP正文仍加密，AP侧代码单列进度。证据：P/reconstruction/firmware-runtime/sep-container-evidence-r129.zh-CN.md。
- ANE目标固件名h16；载荷4,980,736B明文ARM64 Mach-O，UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167，RTKit 2419.140.12.release。证据：P/runs/2026-12-09-ane/inspection.json。
- ANE IPC六指令片段已实现；bufNbr允许0..8，6项边界/顺序检查通过。证据：research/ane/README.md、runs/ane-ipc/checks.json。
- ANE首索引为endPointId；状态/计数器/ring规则已实现，676指令handler窗口运行，4例与可读模型的访问顺序对齐，正常到935b4；输入仍为合成manager/command。证据：research/ane/send_buffer_state.py、runs/ane-send-buffer/checks.json。
- ANE状态写者1a554的46条指令已接入同Frame/Bus；新增1例写state2并更新计数后供handler读取。state2为显式参数，已观察到的直接caller 199b8传0。证据：research/ane_producer/README.md、runs/ane-producer/checks.json。
- ANE消息caller/dispatch新增276条，type4→vtable→switch case6→handler真实接通；endpoint来自message+24，command index来自+10；新增1例到935b4。证据：research/ane_dispatch/README.md、runs/ane-dispatch/checks.json。
- ANE填充服务新增99条，明确64B ZVA输入下实际清零1024B并装配消息；计数/索引服务新增51条，counter41→42后到22c64(resource)，两项接入case通过。证据：research/ane_services/README.md、research/ane_sequence/README.md、runs/ane-sequence/checks.json。
- ANE索引池64条与ring/copy/cache wrappers567条接入；2例实际回收节点、产index5/seq42、写212B消息并发布write offset 0→100，停267cc doorbell写。证据：research/ane_index_pool/semantics.zh-CN.md、research/ane_ring/semantics.zh-CN.md、runs/ane-ring/checks.json。
- ANE完整ring constructor与实际分配/锁依赖新增721条、1例；4次CAS消耗两个有限空闲块，真实产生writer字段和size/version共享头后接消息链，下一仍267cc通知写。证据：research/ane_ring_producer/semantics.zh-CN.md、runs/ane-ring-producer/checks.json。
- ANE完整setup caller/reader reset新增351词、1例，6次真实分配/12次CAS生产并发布两个ring、configured=1/state1，再写212B消息。证据：research/ane_ring_setup/semantics.zh-CN.md、runs/ane-ring-setup/checks.json。
- ANE AP通知地址选择新增81词、1例，真实分支按显式driver字段e0/200算出401660000；设备身份未绑定，SET2布局转换由后续固件代码实现。证据：research/ane_ap_notify/semantics.zh-CN.md、runs/ane-ap-notify/checks.json。
- ANE SET2转换新增319词、2例：opcode2a经3e280/4063c和真实aperture映射至24570 barrier；独立40784→1a72c写者实际生成内部dispatch2至23dec排队服务。证据：research/ane_set2/semantics.zh-CN.md、runs/ane-set2/checks.json。
- ANE队列/线程依赖新增668词、1例，SET2连续经barrier dispatch-5入队、事件等待和真实线程阻塞至9b6c0 scheduler；barrier未返回。证据：research/ane_set2_queue/semantics.zh-CN.md、runs/ane-set2-queue/checks.json。
- ANE scheduler新增103词/1例到真实9b764 SVC；复用完整checkpoint，有界EL1t异常与79词实际init/vector新增2例，产生SP_EL1=eba70/VBAR=92800并保存全部GPR/SIMD，下一947ec线程选择；reply仍待signal。证据：research/ane_exception/semantics.zh-CN.md、runs/ane-{scheduler,exception}/checks.json。
- ANE实际空ready选择/accounting/寄存器恢复到92d60 ERET，sender仍blocked、队列0/1且reply未signal；另真实ready插入独立例，2新例。SIMD checkpoint严格512B拒绝511/513，审查回归1例。证据：research/ane_thread_switch/semantics.zh-CN.md、runs/ane-thread-switch/{checks.json,checkpoint-length-check.json}。
- ANE默认server/manager/worker真实barrier返回，SET2停AFPPLoaded；AP205 writer/884bc及C已接，缺surface/程序PA，+245/+244仍0。完整AP initializer经LAB PAuth/guard/GOT与snprintf写/arm-io/ane0，停8eb1388缺gIODTPlane；其真实生产链IODeviceTreeAlloc→makePlane→withCString→findSymbol已接。实际boot-thread发布TPIDR_EL1=ac15d88/CPU=ab4c630，完整早期SMR callback返回，恢复symbol lookup后preemption0→1/读序列0→2，实际OSSymbol metaclass/typed表及kalloc_init已接；同Bus真实zone_init发布38个reserved defaults及permanent-zone1 self/stats=ab61000/ac167d8。原allocator经自身Args发布/PE seed消费清除/SHA256/HMAC-DRBG真实RETAB到808571c，再完成4次随机数调用；counter6/preemption1/SMR2，停80859e0缺zone_submaps[0]。277092新原字与独立C通过；hash/plane待分配。AP205程序地址实际来自IODMACommand genIOVMSegments，真实DMA-map完整入口停8ea7b98读driver+e118；getter/Host32/64/输出发布等9例原字/C通过。证据：research/ane_sender/{initializer_registry_seed,program_surface}.md。
- AVD已定位10份静态有界Cortex-M/Thumb固件，共403,844B；定位6项、selector新增5项检查通过。13种revision映射已实现，归档DT的0x198经运行MMIO细化后对应两份候选。证据：research/avd/README.zh-CN.md、SELECTOR.zh-CN.md。
- AVD accessor还原this→map→descriptor与锁行为，按真实ABI调用descriptor+98物理段服务；新增2例通过；descriptor实际vptr和运行MMIO待取。证据：research/avd/ACCESSOR.zh-CN.md、runs/avd-accessor/checks.json。
- 社区原文21份10.8MB重取并压成4.29MB云端恢复包，5份旧文档（1完整/4节选）和Wiki快照及来源索引已保全；原论文主要18.4、Mac研究与目标17.6.1分开。证据notes/community-sources.md；公开XNU在P/sources/xnu-xnu-10063.141.1。
- WSL仍为Codex-AppleResearch/researcher、VHD在G，与Docker分开。2026-12-10约14:35Z原F项目及P整体消失；C新结果保留，未推送源码已按精确会话补丁恢复至上面的C仓库。F/G/D/E及用户常用目录有界搜索、回收站未找到原P；清理命令核查无整个父目录删除记录，消失原因未定。WSL缓存救回39份旧源/小元数据及23份分析文本至同级recovered-artifacts；用户确认F盘无法恢复。guest于17:00:52Z重启（晚于14:35事故），旧RAM已失；只读扫描交换盘4294971392B，首4KiB以外全0（同级../../memory-recovery/swap-scan.json），WSL旧内存路线结束。SPTM历史sparse仍缺原物理前像，目标固件已重取；R26原LAB基底851968B按原算法重建并命中历史摘要。4MiB物理基底/Frame及loader状态已新生产并打包，12组范围写入后停75634缺ACC_CTRR_C_EL1；新overlay绑定新基底，未套用旧overlay。

## 当前假设与下一个实验
- AVD：剩余运行this/map/descriptor、实际descriptor vptr和MMIO输入；按vtable+98准确ABI接物理段服务。
- XNU：需动态CL4/BootKC/TXM属性和75e14前monitor上下文生产完整188B，再接60eb0真实handoff；startup保持872d324，完整PE/拓扑/时钟及非空DT仍缺。
- SPTM：LAB loader已实际生产范围；下一需要ACC_CTRR_C_EL1控制状态及RTBuddySeg实际blob来源/长度。真实890b0 loader/TTBR仍未执行；M4世界/MMU/key及异常来源待接；新物理基底的LAB loader生产已完成，恢复包使用相对base引用并可零指令恢复到75634。
- ANE：永久allocator与VM扩容共同缺早期map库存/submap；保持ANE自己的Bus/Frame/PAC/SMR，待VM实际producer复用。已执行AP205的IOSurface/DMA-map prefix，下一实际生产driver+e118 variant，再接prepared DMA/IOVM地址与ANEH backing及+245/+244；hash/plane、完整boot/HAL/IRQ待接。
- TXM：连续硬件链仍停5805c SVC；真实CPU状态0→2已供staged panic消费并转15，完整action读原panic指针并停612d8 WFE；事件/异常唤醒、M4 PAC/key/世界、完整启动及跨monitor投递待接。
- VM/UPL：下一从真实kmem_init/bootstrap生产父kernel_map及地址范围，再由实际caller重读；17000源于有限fixture，不能直接补min/max。库存/随机数/VA旧路径不重跑。VFS root pending MAC label的zone4资源与真正mount_zone分配待接；完整FS/mount/extent/media、VM bootstrap、swap mutex释放及真实loader entropy/TXM-rx/bit14仍缺。

## 待办
- format8解析/StrictImage已原语义迁入research/kernelcache_image.py，ANE GOT loader去掉两份外部Python源码依赖，证据runs/kernelcache-image-migration/checks.json；已恢复底座源码已纳入reconstruction/及r40 lift，按原字节保留行尾pin，materialize_sources可重建P源树；104份关键保留输入/现场压成5.87MB恢复包。R77 136函数/22896词源码和map.so命中历史pin；APFS明确采用38472词retained-cumulative-foundation并构建成功，原R26稀疏PC索引仍缺。证据recovery-data/及P/reconstruction/firmware-runtime/apfs-vnode-pagein-r77/recovery-apfs-cumulative-build-result.json；当前work/m4-state-continuation。
- 检查仅覆盖新增行为，已有有效结果直接复用。
- 完整启动、真实架构操作、跨monitor调用、SEP明文与完整驱动仍待完成。
