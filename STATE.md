# 目标
还原并实现M4 iPad Pro／T8132／iPadOS17.6.1（21G101，必要时21G93）的系统内部代码、状态与跨组件行为；完整启动、硬件、SEP及驱动均在范围内，整体未完成。

## 已确认事实
- 本文件是唯一当前状态；此前完整事实、恢复包依赖与组件历史沿用Git8d6c8eb:STATE.md及更早提交，不重新审计；各组件md保存详细输入、实现范围与停点。
- R=C:/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS；P为同级recovered-artifacts；Q=C:/Users/Color_Fox/apple-research-generated/20261210。私有404F0X/IOS的work/m4-state-continuation，草稿PR#1，已授权私有推送。
- WSL Codex-AppleResearch/researcher的VHD在G:/Hackergame/research/Codex-AppleResearch/ext4.vhdx，与Docker分开；venv已有Unicorn2.1.4/Capstone/gcc。证据research/recovery/。
- F盘恢复路线结束；旧RAM/swap无可恢复输入，保留已有环境，不再扫描F或旧内存。核心代码/现场已恢复，旧完整Ghidra/总报告未找回。证据Gitd7151e6及recovery-data/。
- 目标10063.142.1~1；公开XNU基线10063.141.1位于P/sources；21G93/101全部292成员10743345执行词相同，SPTM/TXM/ANE/DT相同，AP使用21G93 KC。证据research/recovery/{build_compare,rebind_21g93,rebind_data_21g93}.py。
- 社区21份原文/Wiki/旧文档已保全；论文主实验18.4/18.5，M4/17.5.1用于日志，2026 Mac资料边界单列。证据notes/community-sources.md及community-materials恢复包。
- 已直接执行固定m1n1原SEP/ASC协议、DART walker与寄存器、loader/TCR/PTE类；eiln/ane原ane_submit编译调用，eiln/avd原模拟器执行目标两份reset共34665词至WFI。证据research/{sep_ap,dart,ane_ap_notify,avd}/community*。
- 原iPad16,3/J717AP/T8132实机为17.6.1/21G93，panic UUID54435f5f-1fb9-373a-9fef-d4640a2c54fb；最近USB是iPhone17,2/t8140/27.2.1，已在采集前停止。历史日志/sysdiagnose无新增BootArgs，不自动重跑。证据Q/device-*。
- Native BootArgs的memSize/physBase/DT/video/heap_top/carveout/RTBuddySeg仍缺；DT/chosen与MCC不能替代。SPTM原复制0x480B后发布，4d0000是组件容器。证据typed_heap/startup_dt_producer及vm_bootstrap/arm_vm_semantics。
- VM已有kernel_map/native_pt_attr，pmap停814CA60缺mem_size；完整zone_submap/metadata/原生物理页库存未产；早期4MiB LAB因PCIe冲突EXCLUDED。证据research/vm_bootstrap/及8d6c8eb:STATE.md。
- 新真实vm_map_init8735094产zone_array[15]本体AB61A80/self及stats=AC16998；同Bus map-create已消费并进零库存分支，停808534C zone_expand_locked(zone,8004)。6新scope1051词/C通过；634词ctor与39词allocator前缀用read-proof复用。完整initializer在ID16 security读取暂停。证据vm_bootstrap/early_map_zone.md、Q/vm-early-map-zone/checkpoint.json.gz。
- 早期vm_map_init调用8733A28早于kmem_init8733A64；功能分支声明首次zone零库存及真实8730D08 upto5 writer ABI，没有分配成功服务；consumer持ticket/preemption1，后续库存从更早祖先产生。证据vm-early-map-zone/startup-context.json及early_map_zone.md。
- VM/VFS/UPL五模块、root mount/vnode及历史引用/回滚链已恢复；实际lookup/insert、多页UPL与979词同Bus lock→两次insert→unlock→UPL两次lookup/cleanup返回0见8d6c8eb与research/vm_upl_lifetime/page_lifecycle.md。
- 新vm_page_remove810A9F8及memq helper810AE7C已实现；6新case1145词/C通过，同Bus真实移除hash/memq/hint/resident/owner/offset，连续清空后lookup NULL。证据page_remove.md、Q/vm-page-remove/C/checks.json。
- 新free_prepare_queues810A688、queues_remove81088DC、specialq8109FB8：16新case1138词/C通过，noQ/active首尾/wired-tag/gobbled/realtime/special1/2真实更新；60B原跳表为独立只读输入。laundry/ledger/local库存保持原停点。证据free_prepare_queues.md。
- 新free_prepare_object810A8EC：9新case1244词/C通过，真实remove→page_init原常量模板、保留lopage/外部PPN；array不触+30，private转fictitious。wanted真实清位后停8047C54，缺常量停810A948并保留前序写。证据free_prepare_object.md。
- 新vm_page_release810736C与802CA00实际解锁：468新词/C通过，两页真实形成head→page0→page1→head，free_count/pages-freed=2，mutex/preemption归零；缺原生库存停81073BC读AB81E48。显式one-color/compact-token/counter/disabled-policy ABI单列。证据page_release.md及Q/vm-page-release/{checks,unlock-checks}.json。
- 新完整vm_page_free_unlocked810A520直接链接queue/object/remove/init/unlock/release C；4新ABI1579词、283有序访问/9821B完整适用RAM通过，两次原调用正常返回，resident/hint归0、两页owner0/offset-1/qstate3、两mutex及preemption0。未搬receiver输出，只复用明确INPUT。证据page_free.md、Q/vm-page-free/C-linked/checks.json。
- 新AST输入发现并修复802CA00 tail-B返回地址硬编码，现消费实际caller ret，原目标与C都保留810A684并停815E44C；旧AST0输入未重跑。证据page_free.md及AST-extension-input.json.gz。
- 新UPL→delayed queue811097C：2新ABI1226词/C通过，真实生产两条mask308、取锁/处理两页/解锁，target算available28。缺pressure停80F78DC；明确disabled软件policy时真实返回并UPL解锁后停808D6A0 context-free。证据delayed_queue.md及Q/upl-delayed-queue/checks.json。
- context free808D6A0是typed-free，7AD7D60为dw_ctx_zone view地址；原生读缺view，明确520B context按目标类表取576B，软件DCZID4实际7次ZVA清576B/magazine归还/UPL早退返回5已通过。native view/slab/CPU库存仍缺。证据context_free.md及8d6c8eb。
- lookup软件CPU为Unicorn2.1.4 pauth_active=false，XPACI identity；错误猜strip已修，native/PAuth-active strip未支持。各Bus不迁移RAM/PAC/CPU bank/成功输出；真实未知保留Frame。证据page_lookup.md及各组件文档。
- typed heap已有view分类/预算、BootKC6820声明及data-heap选择；kt_fixed_zones/kh_zstart/percpu库存仍缺。startup表2782项排序314329词通过，第4callback缺DTInitialized。证据research/typed_heap/及8d6c8eb。
- SPTM页状态/PAC/TLBI/异常/GENTER有界实现存在；原native启动停890B0，SPTMArgs11字段84B/5611词已产后缺BootKC-ro转换；request acquire/release/DSB已接，93E14缺594E0 metadata数组基址。早期writer依赖BootArgs/pool2祖先。证据research/sptm*/及8d6c8eb。
- TXM局部链存在，fatal5805C SVC与pre-TXM60B14 MDSCR/world/MMU输入仍缺；SEP/iBoot正文加密，SEP AP协议/构造/发现/发送已有实现，原生映射/共享buffer待产。证据research/{txm_exception_entry,sep_ap,boot}/。
- DART真实DIAG_LOCK写三实例、BUSY等待/调度/重试已实现；当前7B1B8缺新counter、原postwrite硬件状态未产；社区AccessSession的RD/WR/跨页/64位segment已接。证据research/dart/及8d6c8eb。
- ANE UUIDccdf9835-1b7b-3e14-b2f9-a57ed24f0167/RTKit2419.140.12；DT通知PA501660000已绑定。AP原start缺kernel_task及driver+298映射，握手表/buffer待AP/VM生产；kernel_task缺proc_task_zone等原库存。证据research/ane_ap_notify/driver_{start_vm,handshake}*。
- ANE同reset软件CPU分支已接MMU/BSS/arena/cache/配置/mapper/外围/调度，SPTM/硬件原输入仍独立；native主线88F4缺AP GPIO7，cache第二record3C0EC缺10020848。历史范围/词数直接沿用8d6c8eb及mmu_runtime_*.md。
- ANE真实基类channel worker已登记IRQ/三multiwait并返回7CAC；callback12458经基类vptr进入CXXPureVirt→9F270，14原词/C已过。实际派生6BE0/6AAC的32B声明表/count/shared buffer待AP/VM生产，不替换原vptr。证据mmu_runtime_channel_{start_return,event}.md。
- 新恢复包recovery-data/20261212-vm-page-reclamation.tar.gz保全7目录210文件/1375427B原文件/461011B压缩，相对Q、依赖8d6c8eb及更早包；含原输入/原target/初版C/直接链接C/暂停现场，排除so/o/pyc。旧恢复包保留。

## 当前假设与下一个实验
- VM页：从已真实释放的同Bus free队列接vm_page_grab_options810C2F0；真实percpu refill和SPTM物理元数据来源待接，不能回填取页成功。
- 早期map：从vm_map_init更早祖先实现zone_cram_early/zone库存，保留consumer持ticket现场；BootArgs/pmap stolen-memory为上游依赖。
- typed context：定位并实现dw_ctx_zone view字段实际producer，复用typed_heap/BootKC声明，再接当前UPL context-free原callee。
- ANE继续真实派生channel/AP/VM producer；SPTM需BootArgs/workspace祖先再接metadata/PTE/TLBI；DART不重复BUSY循环。三个新增任务由原sol并行推进，未完成文件留下一批。
- 实机等待M4换回通知，再按已授权身份先行只读采集；不重跑已结束历史日志/sysdiagnose。

## 待办
- 持续完成目标函数、结构与跨组件原生状态；完整启动、SEP正文/驱动/硬件仍未完成，整体达成前goal保持active。
- 只检查新增或改变行为，保存必要现场并推送私有分支；保留资料/环境，不刷写、不真实利用、不未经授权发布。
