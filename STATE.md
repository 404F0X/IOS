# 目标
持续还原并实现M4 iPad Pro／T8132／iPadOS17.6.1（21G101，必要时21G93）的系统代码、内部状态与跨组件执行；覆盖SPTM、TXM、VM/VFS/UPL、SEP、启动及驱动，整体未完成。

## 已确认事实
- 本文件是唯一当前状态；完整历史事实继承Git457cdb2:STATE.md及各组件md，默认采信，不重新审计；长过程仅在EXPERIMENTS.md和外部结果目录。
- R=C:/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS；P=同级recovered-artifacts；Q=C:/Users/Color_Fox/apple-research-generated/20261210。
- 新结果经Q同名junction落G:/Hackergame/research/apple-research-results-20261212；WSL Codex-AppleResearch/researcher的G盘VHD独立于Docker，venv有Unicorn2.1.4/Capstone/gcc；证据research/recovery/。
- 私有404F0X/IOS的work/m4-state-continuation和草稿PR#1可授权私有推送；前批恢复点30be159，最新进度以分支HEAD及下列恢复包为准；保留无关typed_turnstile五个未跟踪文件。
- F盘恢复路线结束，旧RAM/swap无可恢复输入，不再扫描；核心代码/现场已恢复，旧完整Ghidra/总报告未找回；证据Gitd7151e6及recovery-data/。
- 目标内核10063.142.1~1，公开基线xnu-10063.141.1在P/sources；21G93/101全部292成员10743345执行词及SPTM/TXM/ANE/DT相同，AP用21G93 KC；证据research/recovery/{build_compare,rebind_21g93,rebind_data_21g93}.py。
- 原iPad16,3/J717AP实机17.6.1/21G93，panic UUID54435f5f-1fb9-373a-9fef-d4640a2c54fb；最近USB为iPhone17,2/t8140/27.2.1，身份检查后已停采集，历史日志/sysdiagnose无新增BootArgs；证据Q/device-*。
- 社区21份原文/Wiki已保全，论文主实验18.4/18.5而M4/17.5.1用于日志，2026 Mac资料单列；已执行固定m1n1的SEP/DART/loader/SPRR、eiln ANE原ane_submit及AVD原仿真器；证据notes/community-sources.md及对应community*.md。
- Native BootArgs/运行态blob仍缺，4d0000是组件容器；SPTM main复制0x488字节，XNU公开复制0x480；额外8B是入口6B01C读取的debug记录缓冲区指针，非零初始化SPTM魔数等并发布6A020，门槛是首64bit有符号GE3；证据sptm_entry_seed.c:93及sptm_main_bootargs.md。
- 固定m1n1@1c6e5d8914628250709350418546f6bdc426f8cd原loader产source21范围；连续source首先缺live RTBuddySeg/SEPFW/preoslog及可能LPOL，AuxKC无默认sentinel，TrustCache取live pair，当前F600是显式file输入；证据sptm_loader_plan.md、sptm_boot_range_order.md。
- 原m1n1 BootArgs完整writer十五case通过，ADT原parser/build十三case通过，BootArgs→ADT原顺序发布五case通过，原_remove_oslog五case通过；独立C均从raw重建并保留partial，真实T8132模板无OS_LOG匹配；证据sptm_{bootargs_source,adt_source,boot_publication,adt_oslog_source}.md。
- 实际物理入口→冷SPRR/PAuth→MMU已接，十标准key由producer产生，UC_TLB_CPU用自产16KiB根表真实RET到FFFFFE00186F7638；仅物理image映射，vendor/shadow仍是明确软件域；证据sptm_entry_{seed,control,sprr_source,pauth,mmu}.md。
- 同MMU完整438 fixup共7289原词，254 PACIA1716+1 PACIBSP由保留CPU实际签名，C raw重算全部前驱/节点，891有序访问/69260B RAM/defined CPU一致；native Apple PAC未独立验证；证据sptm_main_fixups.md。
- 同域phase/BootArgs复制原32B输入28词停6BBD0缺PA300FFFC020/8，完整明确软件r2+424B尾部由source/C各自产生后245词范围真实到72924；证据sptm_main_bootargs.md。
- 原source21+IPSW模板实际DT初始化156词在7269C→79418范围诊断，模板长度80000011未mask；原m1n1 HV.init1425读运行态ADT，adt.py保留bit31模板字符串，resolved runtime ADT是缺失前驱；证据sptm_main_dt_initialize.md。
- 明确无模板递归软件树实际DT初始化939词、330全访问/72196B全RAM/34PAuth一致，phase3、X19..29/SP及signed LR已验证，RETAB真返回73698；证据同上及Q/sptm-main-dt-initialize/software-tree/C-software-v2/。
- 新73698→checked8B randseed头部→736C8 BL751F0共35词/C通过，33418旧词全读证明，72204B全RAM含所有helper栈；DT后volatile/SIMD未知，逐原词定义证明无未知消费；证据sptm_main_seed_header.md。
- 新751F0 entropy三case共3348新词含新seed树DT967词，seed64真实复制01..40并清零原源后返回736CC，340全访问/72460B全RAM/36PAuth一致，缺seed及capacity32真实诊断匹配；证据sptm_boot_entropy.md及Q/sptm-boot-entropy/checks.json。
- Domain.write_physical只从本C raw/自产字节初始化新CPU物理页，CPU写成功后提交Reader，修复ctypes吞未映射ADT写异常；positive C-seed64-v3复用875词target通过，父scope结果在live continuation前冻结；证据sptm_main_fixups.md。
- 通用relocated memmove四case64新词，checked8B/17B、缺源保留8B后停6BCD8、oversize停6DC4C，完整31GPR/SIMD/VA-PA/RAM/PAuth通过，旧32234词仅read-proof；证据sptm_memmove_relocated.md。
- 新workspace/bzero显式base/profile8在实际MMU两case16388词/C通过，正向245810访问/315348B全RAM/18PAuth/3838次显式DCZVA，清3C000并发布到73914；未知DCZVA停6BA24，该scope是函数ABI；证据sptm_boot_workspace_relocated.md。
- main736CC二次熵已实现：缺cl4的750词及cl4-128的914词均通过，复制/擦除128B并发布seed总长72；新raw树953词DT/875词首次entropy亦独立C匹配；证据sptm_main_entropy_tail.md。
- ASMB736F4四case共2569新词通过，缺node/property到73878，lp-sip2长度4检查指针并发flag，长度8停74B78；known-GPR/SP/NZCV及全RAM匹配；证据sptm_main_asmb.md。
- 实际同main由两次熵→ASMB→workspace连续到73914，raw21 source pair由ADT writer自产，无ABI queryglobals/寄存器移植；17790原词/246278访问/319609B全RAM/82PAC/3838DCZVA及13knownGPR/SP/PC匹配；43词adapter现场续跑未重执行；证据sptm_main_workspace_check.py及Q/sptm-main-workspace/same-main/C-v1/checks.json。
- range/order显式base/profile8已接真实helper，source21缺Aux停73AA0 NULL/8，Aux-disabled控制暴露A00 TrustCache gap；10145新词/所有VA-PA/PAC/316KB全RAM匹配，祖先/workspace仅read-proof；证据sptm_boot_range_order_relocated.md。
- 真实同main workspace→range/order已接，4354新词/903访问/146PAC/319609B全RAM及13known入口GPR/SP/PC一致，四pair后缺AuxKC-ro在73AA0 NULL/8严格停；无寄存器/queryglobals覆盖；证据sptm_main_range_order.md及Q/sptm-main-range-order/C-v1/checks.json。
- range成功状态、image/883D4、optional/runtime显式base/profile8及known-state已实现，独立ABI共38939新词通过，source21缺Aux与TrustCache gap保留；证据sptm_boot_range_order_state.md、sptm_boot_image_descriptors_relocated.md、sptm_runtime_blobs_relocated.md。
- 显式raw输入控制由同main完整range→image→optional→runtime到74D38，32297新词/5824访问/1104PAC/320213B全RAM及中间/最终knownCPU通过；实际自产20条40B描述符，BootKC-bx kind6；Aux-disabled/TrustCache10000/BootArgs4000在原始ADT发布前声明，padding仍未知；证据sptm_main_image_descriptors.md及Q/sptm-main-image-descriptors/C-v1/。
- arm-io显式base/profile8六case5088新词/1459访问/142PAC通过，原T8132 compatible flag0，软件t8140/8B前缀flag1，三条strncmp RETAB均匹配；证据sptm_boot_arm_io_relocated.md。
- 实际同main20行inventory→arm-io缺节点路径574词/218访问/24PAC/320221B全RAM通过，真实75138→94A44参数一致；571词绑定现场只续跑最后3词，无caller/queryglobal覆盖；证据sptm_main_arm_io.md及Q/sptm-main-arm-io/C-v1/checks.json。
- 新raw树以固件T8132 compatible发布arm-io后，同main连续arm-io→CTRR共9261新词/2048访问/319PAC/320486B全RAM通过，flag0、十二query/global自产，真正首766C0/D518B000未知vendor严格停；六变更producer合计65840词亦全通过，总75101新词；证据sptm_main_arm_io_ctrr.md。
- CTRR显式base/profile8两case14787新词通过：unknown首766C0/raw D518B000严格停并保留十二global，明确community/maintenance软件域真实返回74EFC；全86946B RAM及knownCPU/PAC/vendor匹配；证据sptm_boot_ctrr_relocated.md。
- post-CTRR显式base/profile8两case601新词通过，真实两descriptor和phase OR8均保全，正常74F8C→88770 pending，bit3诊断74B18→94A84；证据sptm_boot_post_ctrr_relocated.md。 新state wrapper接实际74F8C BL88770同Bus/调用栈到88A78，phase7共476词/166访问/88461B RAM/15PAC/known3ff80003通过；phase5另15词真实拒绝；证据sptm_post_layout_state_check.md。
- CTRR四bound来自固件DATA_CONST初值59230/59238=MAX、59240/59248=0，已在SPTM-ro；88770后按自产descriptor flags20/40更新min/max，首次CTRR无需fixture补值；证据sptm_ctrr_bounds_producer.md。
- SourceSPRR显式masked扩展直接复用固定m1n1原VREG_MASKED/ALIAS，在既有同handle上38case及别名反写通过，扩展创建CPU0/host操作0；旧state/默认build不变，硬件强制未知；证据sptm_ctrr_cold_source.md。
- PC-aware88770→88A78新结构化C两case493新词通过，原phase/descriptor组minmax/VA分配/87A74真PAuth及87388B全RAM/knownCPU匹配；外层帧仍活跃，后续workspace待接；证据sptm_boot_layout_entry_relocated.md。
- 显式base/profile8的87334 allocator三case2838新词通过，pool0/2真返回88D20，provider拒写保留counter=1；另保留2790词默认provider控制；证据sptm_boot_allocate_relocated.md及Q/sptm-boot-allocate-relocated/C-v2/checks.json。
- 活跃layout88A78→88D1C的新workspace/metadata实现通过两局部case5153词及完整软件RAM17990词，生成256KiB metadata/19个descriptor页kind/16个metadata页kind，4094DCZVA、349572B全RAM及knownCPU匹配；证据sptm_boot_layout_workspace_relocated.md。
- 同layout recipient首BL88D1C→87334→88D20接通，新1396词/总19386词、264730访问/365956B全RAM通过，PA30086A4000、85PAuth/4094DCZVA；是函数ABI，actualmain=false；初版统计标签已离线纠正，证据sptm_layout_first_allocation.md及Q/sptm-layout-first-allocation/report-v2/checks.json。
- 同recipient续88D20→88F14通过新增29682词/总49068词、295686访问/607228B全RAM/647PAuth；自产root30086A8000/second30086AC000/pool2十页、254空闲节点/10记录，外层帧活跃；证据sptm_boot_layout_inventory_relocated.md及Q/sptm-layout-inventory/C-v1/checks.json。
- table reserve/commit显式base/profile8三scope3290新词通过，真分配两页并发布leaf/refcount后严格停88208 DMB；leaf/writer三scope342词通过，writer先87820写PTE再停87824 DSB；全RAM/PAC/knownCPU一致，证据sptm_boot_tables_relocated.md、sptm_page_permissions_relocated.md及各Q/C-v1/checks.json。
- 86C4C失效指令分派六case441新词/119访问/19PAuth通过，kind8/18与kind17 ASID、单页/范围/零页/坏对齐均保留实际语义；action20停于issue前，emitted0，证据sptm_tlb_dispatch_relocated.md及Q/sptm-tlb-dispatch-relocated/checks.json。
- 同layout库存→reserve新增3642词/总52710、300187访问/639996B全RAM/674PAC一致，4次预留后第5次6BAC0缺L2；原因是full-ram fixture工作区移入冷入口主动跳过的首32MiB，真实73878 producer从source21 BootKC-rs(30058F4000,3C000)自产映射内14页pool1；证据sptm_layout_reserve.md、sptm_boot_workspace.c及sptm_entry_tables.c。
- 真实BootKC-rs query/clear→明确layout ABI→库存/2084次reserve全部接通，291912新词/643795访问/902312B全RAM/4859PAC一致，14页pool1用1页；同recipient再381词提交首descriptor两页PTE/refcount后停88208 DMB，总292293词/4872PAC通过；证据sptm_layout_source_workspace_check.md、sptm_layout_commit.md及两Q/checks.json。
- 同recipient独立leaf_commit_barrier_domain串行软件域再2805词通过，三个descriptor/18页映射结束到89094，总295098词/645147访问/902312B全RAM/4973PAC；六屏障epoch与known CPU一致，事件logger重复仅离线纠正、guest/C均未重跑；证据sptm_layout_commit_serial.md及Q/sptm-layout-commit-serial-isolated/audit-v2/checks.json。
- retype/restrict原串联286+38词停86C78缺旧raw根metadata，两层return0保留；新source/layout实际分配root kind8→86C4C消费75新词通过，row VAFFFFFE00190A1AA0、真实VAALE1IS及dispatcher RETAB完成，541726累计访问/874048B全RAM/knownCPU一致，X4仍未知；显式函数ABI，两层retype/restrict返回尚待；证据sptm_source_root_tlbi_check.md及原restrict文档。
- 同writer877A8→软件DSB→真实VAALE1IS→DSB/ISB→RETAB共236词通过(新增12)，88访问/85752B全RAM/8PAC/unknownX4保留；raw probe证实本CPU地址/权限失效，无host flush；native多核/DMA完成未知；证据sptm_permissions_tlb_cpu_check.md、sptm_tlbi_cpu_probe.md。
- regions/small/median/large/20行递归及64行采样均已通过；direct64及direct32/64等键组通过；新非对齐4/8B及9B奇数宽三case14896原SPTM词+单列1368caller词，6033访问/222PAC/全RAM及knownCPU一致，完整记录/tag/payload真排序RET89098；接口additive、默认88750保留；证据sptm_qsort_{scalar,scalar_groups,unaligned}_check.md及原large文档。
- 同source-workspace layout再88词regions+341词真实qsort+169词phase通过，总295696词/645386访问/902388B全RAM/4990PAC；phase173后因原节点缺SPTM-ro停72904→94A44；3cmp/2swap真返回89098；另新89094真实调用→20条区域自产→递归5099词/1875访问/86932B全RAM/96PAC通过，Q0由8864C真实读取产生；证据sptm_layout_recursive_sort_check.md及原sptm_layout_regions_sort.md。
- 固定m1n1尾/late/finalADT七/八/四case通过；真实source handoff三scope409词通过：r3冷入口8词停6B01C缺+480指针，r2/r3 main ABI分别162/239词保留424/8B缺口；软件top3009080000/ADT3664B；证据sptm_loader_{late,final_adt,handoff}.md及各Q/checks.json。
- 新loader物理X0=300907C000自然传至X1，经MMU/full438、copy、DT、header、两段熵和workspace到88A78；32234+1198+19614新词、55770词逐读复用，八producer及339090B RAM一致，22条描述符16375个互异PA；证据sptm_entry_{source_slot,slot_copy}.md及Q/sptm-entry-slot-copy/layout/C-v1/checks.json。
- 同main实达88F14库存，539780新词，34798次预留再3845516新词，20次commit再2230003新词到89094；2577598次访问、149518事件、1039934B全RAM一致；单核同步RAM；证据sptm_main_source_{inventory,tables,commit}.md。
- 旧SPTM image/optional/runtime/arm-io/CTRR/post/range-order及372670词mapping组合保持独立已验证域，source21仍有Aux/TrustCache A00 gap，不能跨域移植旧RAM/Frame/keys；证据各sptm_boot_*.md及Git457cdb2:STATE.md。
- VM/VFS/UPL五模块及root mount/vnode引用/回滚、979词insert/UPL生命周期已恢复；新PTE/PTD四scope44428词通过，bootstrap自产629库存真实用尽后停814CDE8，89688B适用RAM/PAC一致，显式独立PAC软件CPU；证据pmap_pte_page.md；native zone/物理启动仍待。
- 四zone/三cram自产库存→PRNG→vm_map_create_options/object初始化/两页UPL各自Bus已过；nonnull-pmap PACDA软件DA917词RET，未知DA465词停80D4F80/store前，签名字段/186145B RAM及函数效果一致。native vm_map_init缺stolen_count；writer8106484在真实偷页映射后，前驱需vm_page_bootstrap→pmap_bootstrap及arm_vm_init库存；首缺virtual_space_start@AB81B48，first_avail@79D9270亦未产。证据early_map_{runtime,submap_runtime}.md。
- 旧4MiB LAB PA800000000..800400000与原DT PCIe冲突，所有native映射准入EXCLUDED；LAB SPTM重分类→AP页roundtrip只保留该域；证据owned_page_lifecycle.md及ancestor-classification.json。
- 完整软件KC→Args→VM/PE/DT→保护→BootKC→pmap组合178015词已通过，native仍缺IO/DRAM并在7FC0C20写FFFFFE0040200000缺backing；证据Q/arm-vm-pmap-composed/checks.json。
- typed heap view/DRBG/permanent zone1等已实现，真实expander停80859E0缺submap0；zone4 stats和UPL原生分配均依赖真实VM库存；证据typed_heap/data_heap_producer.md、mac_label_zone.md、delayed_context_view.md。
- VFS注册→mount→关联→pageout已接APFS，APFS inode属性/锁/metadata kalloc已推进，native分配/B-tree仍待typed heap；证据vnode_pageout_mounted.md、apfs_vnode_prepare.md。
- SPTM j717ap 75E3C→760F0 在只读源上自产95次写入/701B、144B共享描述，2704条原指令的587次访问一致。单入口 txm_log/monitor_session.py 直接接三套树12420/18728/18832B、槽0和CPU0、XNU及TXM的125B配置。--state接十槽50字段和同轮3条CPU0写证据，另9槽语义未知。TXM 51次全局写逐项匹配318B/267独立B，拒读113未知B；SPTM来源独立，缺TXM头1B仍接AP/XNU/树。冷日志2条、运行树诊断4条、模板3条，576B/81920B与原词一致。见monitor_globals_check.py、monitor_state_check.py。TXM直接读新内存，独立1/10项首请求再113条至22890。见 monitor_publication_check.py、monitor_records_check.py。两套75D50构造器自产103次写入，595次访问、392B参数一致，144B中写128B。--saved-counter 软件时钟另7条至75D54，自存自取64B栈和18个已知通用寄存器一致。--cpu-fields 续 6 次读和 3 次当前 CPU 写至75DE8，确认均为CPU0，累计107次存储、607次访问。--vm-prefix compare 公开视图在814FF3C缺8B，独立软件尾分支读自产配置至8150028，17个全局和根记录匹配。见 monitor-current-fields/、monitor-vm-session/。各自22镜像、11区域、100/133已用页。TXM 0/10项对应8/18次外部页请求，十项均自行反查地址到22890，后续20850分段。两者均在20BDC报25，IPSW的62976B单模块缺iBoot目录，真实目录未提供。AP/TXM 同序发布124B及就绪位，AP 根转换成功。C 从三套现场物理字节接11区域、22镜像和TXM冷启动，模板投影248B输入、576B状态及81920B缓冲对齐，型号2与默认1各24条至1B324完成64B表和两指针。--compare-firmware 同一冷启动的独立模板诊断4157条与原执行一致。两套树冷启动续1635条至1CF9C，101次读取只用230B，48B初始状态和64KiB范围一致。--page-accounting 另接249条请求观察至1CFA0，4次请求、15次区域读和24B描述均匹配，22项目录和11个区域中唯一对应TrustCache，见 monitor-account-session/。--ap-copy 从本轮目录和Args复制1152+392B，XNU由自己的副本发布125B；r2公开736B、复制的软件尾416B。见 monitor-session-metadata/。AP 分段 J717/iPad16,3，时钟缺 device_type 或运行时输入。见 txm_log/monitor_start.h、monitor_firmware_check.py。r3 已写1096B，TXM 可读16B文本，AP 缺+478容量，r2 的该位置属软件尾。见 monitor_{ap_input,platform_model,carrier_ap}_check.py、txm_log/command_check.py。接口复制、列表、工作区、页及记录服务仍为边界。见 research/txm_log/README.md。fatal5805C SVC与pre-TXM60B14 world/MMU输入仍缺，SPTM93E14旧scope缺metadata；新source-layout实际76024导出51词通过，Args108=root30086A8000、110=自产dense VA/PA3009080000，34新访问/874193B全RAM/knownCPU一致；后续aliases/AP world尚待；证据sptm_shared_export_relocated.md及research/txm_exception_entry/。
- SEP/iBoot正文加密，SEP AP原协议/构造/发现/发送已接，原生映射/共享buffer待产；DART三实例DIAG_LOCK/等待重试及社区walker已实现，实际寄存器/页表仍缺；证据research/{sep_ap,boot,dart}/。
- ANE真实AP start/握手与固件reset/MMU/调度已有局部实现，native停GPIO7/cache record及派生channel表/共享buffer，kernel_task仍需真实zone；AVD原仿真器两reset34665词到WFI；证据research/{ane_ap_notify,avd}/各md。
- 旧apfs-available-retype/shared-export continued RAM及r26-upl-complete原fixture已确认未恢复，不再搜索；可用祖先和仍缺路径见Git457cdb2:STATE.md与对应组件md。
- dt-main-source至layout-roots-tables历批恢复包均已私有推送，源commit/依赖/统计继承Git7c39d3d:STATE.md，各包MANIFEST/RESTORE保存原输入/target/C/失败/全栈/源码快照；roots-tables源86cbb95、依赖8eb3593及first-allocation链，打包无guest/C运行。
- 早期恢复包继承Git8a20f8b:STATE.md；XNU诸包继承Gita28d69e:STATE.md及MANIFEST。static-sgx-and-region-reclassification源83b8087（759文件/9186456B）接GENTER/source-IO；region-page-loop-and-authenticated-returns源4979b5d（22文件/312906B）接static-sgx；ctrr-setup-and-lock-regs-source源9cb5ac4（12文件/199155B）接page-loop，含904词及原固件未发布572B节点。恢复包/新scope均在G，经原Q/recovery-data junction访问；Git自动重打包已关。

## 当前假设与下一个实验
- 新物理入口库存539780新词到88F14，BootArgs/AVAILABLE末页分属kind11/0；34798次reserve、20次commit后真实13287个叶槽对应13287个不同PA，之前的重复已消除。2577598次访问、149518事件、1039198B RAM一致；证据Q/sptm-entry-slot-tables/C-v1/{inventory-checks,checks,page-inventory}.json。
- 新lock-regs分支库存539780词，表2577598访问/149518事件/13287个不同物理页，区域11区16375页。二次DT、CPU0及十核栈后20564B设备树、88条I/O范围；范围表216891词、SART、NVMe均通过。UAT回调5959词，四棵静态子树三处完整。组合配置入口与两种长度复制独立通过。证据Q/sptm-boot-region-transition-live/{lock-regs-io,dt-config-services}。
- AP CPU6/pmap_data5988词已过，仍8727330缺IO表；XNU24972906词/source GENTER1+维护5/SPTM133词已闭合，594F8 mask0真实拒绝94A64。X28=10000000由I/O89F14自产mem_size，需8AC2C/8AC3C/8AC44恢复outer-frame回74FC4；新增74FC4..75084的49词C仅绑定/编译。750F8→8ED24原登记mask2仍待该真实main连接；证据sptm_xnu_startup.md、sptm_main_io_return.h。
- VFS/APFS 已取 21G101 系统映像 APSB（XID 423，+108=1）。卷构造至 A7CBD9C 单次 C 2124 条，生成卷锁交给 fsync 返回 0。构造卷头接入混合叶资源叉 A758170→A758194 首次 12626 条、重查 882 条，默认设备回调经 VFS/specfs/IOMedia 查询 512、4096 各514条，A6FA778 发布至 +4F4；reclaim 各593条读到对应值并到 85ECED0。见 apfs_vnode_prepare.md、20261217-monitor-diagnostics-and-device-geometry.tar.gz。块计数 A6FA780→798 已接 getSize，成功各530条，6例通过。第三回调8例已过；服务平面、符号及空字典三例已到802711C，迭代器分配及空父查询、析构归还三例通过，设备字段实写0，见 apfs_iterator_check.py。表512显式非空父边的继承属性查询1934条、清理1883条，借用空字典引用保留1，见 apfs_parent_check.py；IOMedia 消费空字典286条，初值0，首键 Barrier 未命中，布尔单例生产284条，消费797条，空字典返回 A6FA1B8 且 errno 和特性字均0，见 apfs_boolean_check.py。后续240条进入 DKIOCISWRITABLE，A15997C 首缺 IOMedia+9D 的可写性字节，见 apfs_media_return_check.py。原生资源与实际媒体来源仍缺。原压力样本 X23、A758054 卷字段、构造后半段、库存与锁组来源、非空驻留页及等待写回仍待接。
- 等M4换回通知后按已授权身份先行只读采集；不重跑已结束的历史日志/sysdiagnose。

## 待办
- static-SGX真实main到UAT缺gfx-shared-region-base。独立729F8区域链11406词，23页中19页kind2→3、4页表保留。新572B六节点已发布，首次DT 981词、main布局76523词。独立解析首缺aperture-count，四子节点均缺page-size-shift，必填cache-status诊断、可选enable正常返回。共执行配置相关158/509个不同指令地址，详见sptm_boot_region_transition.md。缺GPU/AMCC运行态配置和CL4/TXM交接。
- 只检查新增/改变行为，保存现场并推送私有分支；保留用户资料/环境，不刷写、不真实利用、不未经授权发布。
