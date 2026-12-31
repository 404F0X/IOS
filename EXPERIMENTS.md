# 实验记录


## 2026-12-09：并行恢复
- 假设：XNU直接上游、SPTM局部服务、AVD嵌入固件与ANE h16容器可分别提供新代码或排除具体假设。
- 预期与判据：得到目标代码/状态连接/载荷解析，资料汇总单列。
- 结果：XNU新增137指令与4项检查；SPTM显式SYS和诊断wrapper与3项检查；AVD定位10份固件与6项检查；ANE取得明文Mach-O并实现IPC片段与6项检查。
- 结论：四条线均有新目标证据或代码，AVD revision选择继续推进。

## 2026-12-09：ANE IPC消息范围
- 假设：bufNbr断言能关联到可还原的范围验证分支。
- 预期：引用附近具有字段读取与条件跳转；以实际指令确定宽度、偏移、范围和访问顺序。
- 结果：19224读取command+10并比较4，19230读取command+18并比较9；无符号HS到19300/19334。六目标指令和断言绑定；5项边界/顺序与1项第二读取故障检查通过。
- 结论：该消息bufNbr允许0..8，与运行库127 outstanding上限分属不同层。
- 过程：inspect.py命名遮蔽标准库，改名ane_inspect.py；连续Capstone解码覆盖不足，改用对齐原始ADR/ADRP/ADD扫描找到19334引用。

## 2026-12-09：AVD revision 选择
- 假设：最近revision工厂决定十份固件的选择。
- 预期：还原revision到实际构造器的映射，保持运行MMIO输入显式。
- 结果：13种revision对应十条构造器路径，无codec参数；归档DT给出初始0x198，实际最终revision还依赖mapped-base+0x1100000及特定分支accessor返回。新增5项selector检查通过，定位6项直接复用。
- 结论：已实现选择逻辑；本目标当前有0x1bb2a0/0x1a3a40两份条件候选，实际MMIO值待提供。

## 2026-12-09：完整局部服务与状态生成
- 假设：补qsort可使真实startup入口越过排序；SPTM非空callback和AVD accessor具有可独立还原的本地行为；ANE已有范围检查的后续命令状态可由目标代码生成。
- 预期：每条线产出同状态连接的本地函数／状态逻辑，执行到更后的实际服务边界。
- 判据：以原始目标指令和实际内存读写确定推进，保留未知架构／运行输入；已有案例不重跑。
- 结果：qsort/比较器1474条指令执行，2例通过，真实2782项表排序后到trace841b92c；SPTM真实kind19 callback 28指令接入，2例通过，到869fc权限边界；AVD accessor和map method接入，2例通过，剩余descriptor+98服务与真实对象输入；ANE 676指令handler窗口可运行，可读状态/计数器/ring模型新增4例逐访问对齐，正常到935b4。
- 结论：四条线均推进至更后的准确边界；ANE command+10已由断言文本确认为endPointId。旧检查均复用。
- 过程：ANE首次调用默认python缺capstone，改用既有research venv；共享Frame遇动态加载类型差异，改为ABI缓存及同缓冲区视图，4例随后通过。

## 2026-12-09：追状态来源与启动初始化
- 假设：ANE最近caller/初始化写者能生产一个当前合成字段；XNU真实trace快路径可继续至initializer；SPTM当前权限边界能定位到准确输入来源。
- 预期：得到一个实际生产者和同状态接线，或明确剩余外部架构输入；仅推进目标代码可达路径。
- 判据：新增目标执行或排除明确来源假设，既有检查不重跑。
- 取舍：向Claude咨询后优先追ANE生产者；生产者参数可以显式来自上游，不要求一律从静态DATA取得。启动服务仍按实际依赖推进。
- 结果：XNU新47条early trace指令写真实buffer路径，新增1例抵达首个initializer 8730e98；SPTM确认869fc为a53f8的LDAPR RCpc acquire，发布者8909c LDSETL已在原实现内，本轮补94a64八指令，新增1例至94948；ANE新增46指令状态写者及1例同Frame/Bus接入至935b4。
- 结论：XNU首initializer待实现；SPTM剩Bus的acquire顺序和共享字；ANE剩运行命令/manager/ring来源。校正上一实验的“权限边界”为acquire顺序接口。ANE newState2为测试参数，目标直接caller 199b8传0；本轮恢复写者及其副作用，真实激活状态的因果来源继续追。

## 2026-12-09：已有VM/VFS/UPL模型迁入仓库
- 假设：原有模型及其两份contig源码可在仓库内按原行为直接运行。
- 预期与判据：原样迁移5个Python模块及输入，既有kernel-example在新路径运行成功；不重跑未改语义的原有检查。
- 结果：单次迁移示例运行exit0，errno0、offset512、resid0、abort[1]，输出保存runs/vm-migration/stdout.json。
- 结论：仓库现可直接运行既有有限VM→UPL→I/O→wait→abort；这是实现迁移，目标二进制覆盖没有据此增加。
- 过程：复制完成后的中文路径打印遇控制台cp1252编码错误；文件复制已全部完成，随后CLI运行成功。

## 2026-12-09：首initializer、派发与顺序内存
- 假设：首initializer的本地目标行为、ANE真实dispatch和显式串行acquire接口能把已有实现推进至更后边界；TXM最近parser调用者可提供下一段目标参数生产。
- 预期与判据：新增同状态接线，值来自目标指令或明确外部输入；旧检查复用，只跑新增行为。
- 结果：XNU新增295条initializer/parser与257条PE_state.bootArgs发布者，3个新增case依次到缺命令行、首项返回、自然完成3项后到DT initializer8730d20；ANE新增276条消息caller/dispatch，1例到935b4；SPTM串行domain新增2例跨acquire写PTE到86b38及短读停止；TXM新增197条caller/库函数，实际内嵌299字节DER与空DER共2例通过。
- 结论：XNU空BootArgs是明确fixture、全局指针由目标写者发布；ANE真实消息字段进入handler；SPTM已将acquire本地读做实，barrier为下一边界；TXM局部context路径使用目标内嵌数据返回40，完整constructor/跨域往返仍待实现。
- 过程：TXM首次真实输入暴露memcmp/memchr veneers与本地库函数缺口，补齐目标代码及REV/UXTB、byte DUP/SUB翻译后通过。一次SPTM diff审查发现memoryview按元素数检查宽度，修为先转bytes再查长度；新增1例64字节view用于8字节读的回归通过，原2例复用。本实验共9个新增case。
- Claude取舍：采纳单backing/显式domain、失败不记completed-acquire、等值不推断reads-from；准确记录有限串行执行子集，未采用其不一致的多副本表述。

## 2026-12-09：DeviceTree、屏障与可读实现
- 假设：DT initializer、显式串行barrier与ANE935b4服务能推进真实状态链；TXM260ac可写成可读实现并与目标指令执行作独立差分。
- 预期与判据：以目标原始指令、同Frame/Bus和明确输入推进；可读模型比较完整输出、返回码与调用顺序；旧结果复用。
- 结果：DT initializer94条接入同目标R81，1例完成57项；再补14条callback，另1例自然完成161项，下一872ce18。ANE填充99条及索引/计数服务51条，2项case到22c64。SPTM同步完成代理与DSB ISHST新增2例到86eb0 SYS。TXM可读C caller与原始caller执行差分8例通过。本实验共14个新增case。
- 结论：XNU无DT分支/空命令行仍为明确fixture，非空模板树来源继续开放；ANE状态1/零buffer及counter/mode等输入明确；SPTM只在同步串行store完成契约下推进；TXM可读caller覆盖输出/调用协议，CPU细节与callee复用原始指令实现。
- 取舍：Claude确认DSB完成性独立于RLock排序，store-only门限不应被read fault永久阻止；实现保留未决部分写。读取Arm官方ACLE的ISHST选项和DSB完成性说明作概念对照。一次新排序diff审查无发现；旧检查均复用。
- 来源推进：SMR回调已定位官方10063.141.1 smr_cpu_checkin_init_min_interval_us及两个字段；固定m1n1和Arm DDI0601编码表确认d50893a9为标准TLBI VALE1ISNXS，校正此前“Apple私有SYS”称谓。nXS的XS1失效策略为实现特定，目标regime/VMID/TLB状态等尚缺。Arm内容API正文另存runs/sptm-isa-source/（base64 content解码），未重跑模型。

## 2026-12-09：CPU 回调、TLBI 与上游构造器
- 假设：XNU 下一 CPU 回调、ANE resource-index 操作与明确架构输入的标准 TLBI 能继续当前同状态链；TXM 实际 constructor 可复用已有 parser/caller。
- 预期与判据：补齐下一段原始目标代码、记录真实状态写入和下一边界；输入来源逐项明确，既有结果复用。

- 结果：XNU新增201条（perCPU、stack_init、panic_init和两个小函数），3例自然完成197项，下一87324fc；ANE新增631条，2例完成索引池/消息复制/ring发布，下一267cc doorbell；SPTM有限TLBI新增5例到86b5c DSB ISHNXS，一次diff审查无发现；TXM新增1081条，6例覆盖constructor/DT输入与两个实际publisher，均停真实日志或错误边界，C guest布局断言通过。本实验共16个新增case，旧通过结果复用。
- 结论：目标代码实际写出XNU栈与UUID状态、ANE索引/序号/共享写指针、TXM研究标记/设备类型/DT context/bootargs；SPTM TLBI在明确实验上下文中修改有限叶项，旧XS0完成状态独立记录。真实设备/跨域/中断与MMIO状态继续开放。
- 取舍与过程：Claude就TLBI输入完整性和请求/完成分离提供一次咨询，DSB措辞按Arm原文修正。TXM首次C构建暴露switch case临时变量作用域冲突，局部加花括号后编译通过；输入publisher额外82条加入时只运行其新增3例，原constructor3例及旧组件检查复用。DT publisher已找到且单独执行，完整上游因日志未返回仍待串联。

## 2026-12-09：日志、后继屏障与通知来源
- 假设：XNU下一initializer、SPTM后继DSB和ANE对象字段生产者能推进现有状态链；TXM日志可由目标格式化实现实际写缓冲并返回。
- 预期与判据：新增目标代码或准确生产者接线、明确架构输入/等待条件；只执行新增行为的检查，旧结果直接复用。

- 结果：XNU新增94条、2例，完成205项initializer并确认SPTMArgs对象发布来源；ANE新增721条、1例，完整constructor通过4次CAS与实际有限堆分配生产ring字段/共享头；TXM新增1306条、5例，真实日志返回后连接DT→caller→bootargs，constructor写64B策略到PACIA；SPTM新增4例完成DSB等待/恢复及ISB取指同步，到8fbd0 STLRH。本实验共2121条新增目标指令和12个新增case；原通过案例复用。
- 结论：下一处分别为XNU完整SPTMArgs对象、TXM PACIA key/result、SPTM release_store及ANE通知设备绑定；都保留具体原PC和已提交状态。SPTM同一次PTE/TLBI未重放，ISB epoch由实际后续取指准入消费；ANE malloc返回与TXM日志返回均由真实目标代码产生。
- 取舍与过程：向Claude咨询一次DSB输入完备性和TXM原子hook边界，采纳精确u32旧值/回绕与单backing完成性；nXS依Arm原文限定。TXM构建补齐SXTB/DUP.2d和实际copy依赖后正常路径通过；restore第二条日志从已保存写轨迹离线确认，未重跑目标。XNU新负向case准确停未发布SPTMArgs的c0读，没有给对象字段补值。
- 审查修复：一次集中diff审查发现ISB把第二轮最新PTE与历史首条TLBI比较，导致正常重复同步被拒绝。已改为本轮PTE之后/DSB之前的TLBI窗口；仅新增1个回归验证两轮epoch1→2、缺第二轮TLBI/乱序/旧token拒绝。最终本轮13个新增case通过；旧例未重跑。

## 2026-12-09：参数、release 与 PACIA
- 假设：SPTM参数真实写者、owner release及ANE上游caller能减少当前人工字段；TXM显式PAC算法/密钥/VA配置可跨首个PACIA继续目标constructor。
- 预期与判据：参数和状态由实际目标代码生产；PAC实现与独立原始算法对照且拒绝未知架构配置；只验证新增行为。
- 结果：新增提升849条目标指令（SPTMArgs274、ANE setup351、AP通知地址选择81、TXM UDID143）。SPTM release新增2例，实际锁1→0及尾声恢复/部分写保留；另4个目标行为案例覆盖CL4-entry真实查询停止、双ring真实分配发布、AP地址选择及实验PAC下完整TXM constructor返回，共6例通过。PAC软件另与独立编译QEMU原始C做16次primitive/32次AddPAC比较全部一致，未知配置拒绝。旧通过结果直接复用。
- 结论：SPTM下一8fbec RETAB需真实PAC权威；XNU保留205项与872d324停止，完整对象依赖动态CL4/BootKC/TXM值和60eb0真实handoff。ANE setup实际6次分配/12次CAS生产两个ring及state1；AP SET2 opcode2a/长度30与固件legacy setup尚未转换，通知设备身份开放。TXM在公开实验配置下真实写9个签名callback、格式化UDID并完成内嵌DER初始化；默认未绑定M4算法/key/寄存器时仍停PACIA。
- 取舍与过程：向Claude作一次PAC配置边界咨询，选择显式算法/key/VA/TBI/版本/EL与trap控制，拒绝用QEMU的implementation-defined xxhash冒充Apple算法。oracle保留原C函数体，仅其原有uint64_t与-1比较的编译警告按QEMU语境抑制；新constructor检查纠正UDID零填充长度和STP成对写的断言后通过，目标实现未改变。只运行新增行为。
- 审查：对本批release/PACIA、双ring分配发布、AP地址选择及SPTMArgs边界作一次限定diff审查，无发现；CCMN的加法语义从已有translator的sub集合排除关系确认，未新增重跑。

## 2026-12-09：可读 constructor、返回认证与协议生产者
- 假设：完整constructor/UDID可还原成可读C并复用真实目标callee；一致的显式key-B上下文可执行owner入口签名和RETAB认证；ANE SET2与动态DT还有可接的真实生产/接收函数。
- 预期与判据：可读代码的状态副作用、外部调用和停止与目标指令对齐；签名/认证保持同一key和真实SP；协议/属性不从不匹配布局或不完整对象拼接。仅运行新增行为。
- 结果：可读完整constructor/UDID新增9个差分例，状态写入、全局/日志/计数、外部调用及原PC停止对齐。SPTM owner新增2整链例及12次QEMU原C认证对照，正常实际返回60324，损坏签名停8fbec；另1个guarded EL2入口/尾声组件例和配置拒绝通过，完整链仍为原EL1实验。DT新增683词的一条扩展链实际重定位/复制BootArgs/发布DT，然后独立required查询真实缺CL4-entry。ANE SET2新增319词/2例，队列和线程依赖另668词/1例，连续路径实际阻塞至9b6c0 scheduler。最终16个新增行为例、12次独立auth比较通过；新增提升1670词，已有constructor/UDID318词观察构建不重复计数。
- 结论：AP SET2确经固件转换成内部dispatch2；连续接收当前仍在前置barrier等待，独立转换写者没有冒充连续成功。XNU原205项结果复用，动态CL4/BootKC/TXM数据、完整monitor上下文和60eb0真实切换仍开放。TXM损坏DER停50e84的BLRAA日志callback认证；SPTM实验认证仍缺实机key/运行EL/guarded绑定和调用者DAIF，未当作真实M4认证成功。
- 过程：向Claude就完整可读C与services边界咨询一次；依赖继续实际执行目标代码，snprintf没有改用宿主libc。首次BL观察发现旧helper map含原caller，返回后漏采四次调用；新helper-map排除caller后九例通过。EL2支持按QEMU trap中的el<2/el<3条件修正，固定m1n1说明guarded/APCTL key近似处理，实际有效key保持未知；原通过案例不重跑。
- 审查：本批按冻结的constructor/DT、SET2/队列、owner认证三个互不重叠部分完成同一次限定diff审查，均无发现；已通过结果直接用于提交。

## 2026-12-09：真实重定位、调用者上下文与线程调度
- 假设：TXM真实链式重定位签名可生产错误日志callback并供BLRAA认证；SPTM调用者DAIF、ANE调度与VM/VFS/UPL下一段能继续既有目标状态。
- 预期与判据：原始编码由目标代码解码/签名/写回，同Bus实际读取认证；缺上下文或错误key原PC停止；其他线只用真实函数和完整显式输入推进，旧有效检查复用。
- 结果：TXM实际重定位函数处理1179项/573签名，3例完成同Bus错误callback认证/实际日志、错误key及缺上下文停止；保存checkpoint另1例经真实fatal格式化到5805c SVC。SPTM caller新增4例执行DAIFSet、真实寄存器保存、签名栈返回与显式SPSel到8e918。ANE scheduler新增103词/1例到SVC，保存现场后另79词/2例实现有界EL1t异常及实际向量到947ec。VM/UPL完整99词与可读C新增2例，同Unicorn原始机器字的寄存器/内存/访问序对齐，覆盖最后引用callback分派和保留引用返回。加审查回归最终14个新增case通过。
- 结论：10488原值为format7重定位编码，运行签名现在由目标54000函数生产；实际M4 PAC上下文仍待绑定。TXM停在SVC异常路由，ANE停在线程选择且reply待signal，SPTM停在下一handler PACIBSP，UPL停在显式callback。跨monitor、worker执行和callback真实上游继续开放。
- 取舍与过程：向Claude以事实摘要咨询一次重定位/签名/认证连接，采纳同backing、保留原始next字段与checkpoint分叉三个判据。独立检查复用既有R16原始记录和已验证QARMA原语；旧loader/算法与旧组件case未重跑。TXM初次日志断言误用completed counter，改读allocation counter；panic断言按目标格式化的十进制328000修正。目标实际代码保持来源绑定。
- 审查修复：一次限定diff审查发现caller尾声SP写入没有同步已绑定活动bank，以及成功SPSel后PC未前进。修正活动bank同步，并从60278继续/故障恢复；仅新增1个联合回归，验证完整bank从60324输入、60278读故障后恢复且SPSel总计一次，最终到8e918。其余已通过例直接复用。

## 2026-12-09：异常接收端、线程选择与 UPL 上下游
- 假设：TXM panic SVC可从既有SPTM异常分派中定位真实接收端；ANE947ec、SPTM event5和UPL context生产者/销毁代码能继续当前已保存状态。
- 预期与判据：使用已有目标字节与运行checkpoint连接真实函数和字段；架构切换需明确完整现场，缺值原PC停止；新增可读实现/状态链由原机器字或版本匹配源码独立对照，旧有效结果复用。
- 结果：UPL context真实写者、内联set_iodone和vm_swapout_iodone接通；running1释放入口连续解锁/返回/销毁mutex/group到kfree_ext，3新例通过。SPTM event5状态2真实选择60eb4并认证、恢复寄存器/SP后到TXM-not-fixed-up诊断，3新例通过。ANE实际空ready选择/accounting/现场恢复到ERET，独立ready插入亦通过，共2例；worker真实构造者已定位。TXM/SPTM分阶段接收新增104词/4例，原panic现场、实际5字段保存→恢复和panic记录写入与原始机器字执行对齐；C环境布局编译通过。加审查回归最终13个新增case通过。
- 结论：UPL已复原context到callback和销毁的实际生命周期片段，allocator和I/O服务衔接仍缺；ANE保持sender阻塞及barrier待signal；SPTM按当前backing的bit14-clear走诊断。TXM异常投递仍停SVC，新增接收端明确分阶段输入。
- 来源与取舍：Claude一次咨询建议先接真实FE消费者并显式保留异常边界，采纳；固定m1n1 cpu_regs.h直接对上SPSR/ESR/ELR_GL1、TPIDR_GL2及5字段编码，目标60af0写SPSR_GL1=13c0。其mode0与旧PAC的EL1实验配置分别标明。根初次新对照driver修正Capstone对象不可deepcopy、Unicorn写回有符号值和边界页映射后通过；原固件代码未变。VM continuation按新到达的锁校验将线程owner改为合法28位输入，旧案例结论复用。
- 审查修复：一次限定diff审查发现ANE checkpoint的SIMD memcpy缺长度校验；已严格要求512B，新增1个联合回归验证511/513在memmove前拒绝，旧目标链不重跑。其余新增范围无发现。
- 路线调整：后续进度以完整函数、真实生产者/消费者、对象生命周期和可运行入口衡量；减少按指令数/测试数组织主线，收敛正式实现、分析工具与外部旧依赖。

## 2026-12-09：释放、worker 构造与真实发布者
- 假设：UPL allocator、ANE worker构造、SPTM fixup发布及panic地址转换能减少当前状态链的人工输入。
- 判据：实际函数生产/消费同一状态并运行到下一真实服务；补可读实现与必要的新行为对照，已确认结果直接复用。
- 结果：UPL实际allocator释放bitmap/header并返回；完整vm_swap_put实际扫描槽、获取vnode引用并生成I/O参数到vm_map_create_upl，两条新链对上原机器字/可读C。SPTM76300匹配kind33→5/PTE变更，经普通VALE1IS/DSB/ISB后真实发布bit14，3例含等待/恢复与独立物理first_avail入口。ANE真实worker构造、ready发布、SVC/ERET调度和统计tick换算接通，消费目标产生的startup signal后进入23c84，2新例。TXM panic的完整87a74转换函数及dense metadata/三层页表路径写回同一record+38并恢复SP，5新例通过原机器字、翻译实现和可读C对照，公共resume入口复用该现场。
- 边界：UPL下一80fb0a4需要真实kernel_map/UPL服务；SPTM原owner返回VA与物理first_avail分开保留，独立物理入口到bit11诊断；ANE下一38088需要owner registry；TXM分阶段下一61008，连续硬件异常投递仍停5805c SVC。目标硬件上下文未以实验配置替换。
- 过程：panic有序域最初把16B LDP作为单事件而Unicorn分两拍，改为统一8B访问拍；resume最初误按二元行解析四元receipt，改取前两项。新增公共入口改变后只重跑对应页表例；旧案例/旧算法不重跑。
- 审查修复：一次限定diff审查提出初始已失效条目仍带未完成XS1的候选；既有_validate接受此初态且不要求旧request存在，确认普通TLBI的DSB会遗漏该访问。已按完整old_all_accesses等待，仅新增1个回归：修前复现提前通过，修后停87840且bit14未发布，显式完成后恢复DSB/ISB/LDSETL到4100。其余限定diff无P1/P2。最终13个新增行为/回归例通过，旧结果复用。

## 2026-12-09：UPL 获取、worker 注册与启动后继
- 假设：真实UPL创建、owner/pool注册和SPTM区域表发布可以继续既有状态；panic接收后继可以从保存现场生产诊断记录与实际dispatch参数。
- 判据：使用实际调用/返回、同一Frame/RAM生产字段并供消费者读取；不替换callee返回值，不跳过未知输入门限。只检查新增行为，复用已过结果。
- 已得结果：真实vm_map_create_upl/vm_object_iopl_request生产UPL/页信息，再经完整vnode_pageout与VNOP参数块派发到已注册APFS a74492c；两项新例对上原机器字与可读C。SPTM实际8efc8请求选择与602cc调用现场认证/执行76300、恢复返回，3新例减少host选择callback/参数/DAIF/返回现场。Panic后继实际切栈/写诊断记录/16位CASH选owner/分派event9或11到8e918，4新例通过原字/翻译/C对照。
- 取舍与过程：一次Claude事实咨询讨论CASH失败同值写，采纳显式限定backend行为；Unicorn(MAX)确实在失败时写回旧值，Bus将observed-value/none作为明确profile，保留写权限/故障和锁内RMW，没有通用写轨迹过滤。XPACI公式直接对照固定QEMU v9.2 pauth_strip/pauth_original_ptr；Arm页面直达链接404，未引用其内容。原字执行需在Unicorn首次内存映射前选CPU模型，已仅对新driver增加可选参数；默认旧路径不变。
- 新增认证/原子状态diff限定审查无P1/P2；旧算法与旧检查直接采信。CPU+438经目标8ec48在event0时由表项0→2，60ab8/FE接收不写它；实际CPU对象构造与manager握手继续实现。
- 最终结果：89d5c在真实CPU地址9c030初始化状态0，event0发布2并到60b60 ERET，3新例；新增staged集成恢复该RAM/原TXM SVC Frame，以同一native Frame/RAM/domain执行FE/转换/panic，再由8e944实际读2、8ec48写15、APIA/BRAA到612c8，1新例。重叠checkpoint字节必须相等，新增region/record/CPU-id/loader签名输入逐项记来源，未把旧180000对象搬到真实CPU。硬件投递仍为stage。
- ANE结果：37680真实owner保留TASKTERMINATOR slot0，在slot1构造worker并经真实handle查回manager，1新例；完整23564产生独立startup gate/reply/queue-ready并完成creator握手。经两次明确queue API交接原node后，真实worker loop消费command-5、应答原sender，queue1/1、history-5、reply owner0、sender state0；接入1例及MOVI两编码联合回归1例。未把startup acknowledgement当barrier完成，sender完整context恢复仍待接。
- 结论：本轮16个新增行为/回归例通过；UPL到APFS真实入口、ANE原barrier消费应答、真实CPU状态生产消费均已接通。下一APFS操作体、sender context与612c8 action，以及真实GXF/完整启动继续开放。旧已过输入/算法不重跑。

## 2026-12-10：启动分配器与现有消费者续接
- 假设：89ed8 的 bit11 发布前，87334 依据三个 pool 的 u32 游标分配16KiB页，真实清零、标记metadata，并在 pre-MMU 状态通过59220完成VA转换；可由完整目标函数生产592d8的10个指针。
- 预期/判据：同一Frame/RAM执行89ed8实际调用，21次分配累计推进游标，10个表项由89f54写入，所有页由目标清零；在真实DT查询边界保留未发布bit11。与独立可读C的游标、metadata、页内容、返回PA一致才接受。
- 并行：ANE接原sender上下文及返回，SPTM接612c8 action，APFS接a74492c；旧结果直接复用。
- 结果：正式采用bit8/9=300的MMU阶段输入；原87334和89ed8执行35570条指令，21页清零、11页unmap、10页权限更新及21次维护完成，L3引用数21→10，89f54实际发布10指针后停72440。完整寄存器/RAM/访问序对上Unicorn，游标/metadata/页表对上独立C。证据：runs/sptm-startup-memory/20261210T072910.583966Z/checks.json。bit8清除的早期控制例保留在runs，不作为完整启动证据。
- Panic action：完整612c8只有24B，实际读CPU+950得到3fe40后停612d8 WFE；3例原字/C全状态对齐，未新增主例状态输入。证据：runs/sptm-panic-action/20261210T072308.702803Z/checks.json。
- ANE：实际发布原exception保存的context并经scheduler/ERET恢复sender，原barrier返回40784，再产生dispatch2到23dec；新增连续例和原字例通过。context关联仍为明确恢复输入。证据：runs/ane-sender/{checks,word-checks}.json。
- APFS：完整541词pageout体进入cluster_pageout/cluster_io/VNOP_BLOCKMAP；分阶段状态到a739968缺container/superblock，原VM快照仍缺mount停81cff50。7新原字例及可读前缀通过。证据：runs/apfs-pageout/{checks,readable-checks}.json。
- scoped diff审查：启动allocator/unmap/维护/612c8无P1/P2；仅审查本批相应patch，不重跑既有检查。
- APFS后继：新增303个指令地址，7新阶段实际生产NXSB header/geometry及volume+d0→container+c8→device；blockmap读取该指针。真实默认provider准备DKIOCGETBLOCKSIZE，停8027628缺allocator stats；几何可读C对照通过。输入为模拟的新建FS请求和设备handle，未供应extent/IO成功。证据：runs/apfs-container/{checks,readable-checks}.json。
- ANE后继：新增885词，dispatch2实际入队→完整17a9c生产双ring/IRQ68→应答→scheduler恢复sender→释放mutex，1a72c返回407c8/X0=0。新接入、返回、状态和IRQ constructor/mask原字两例通过，旧sender/barrier结果直接载入。下一controller+178仍AA、+244仍0。证据：runs/ane-command/{checks,state-checks,oracle-checks}.json、runs/ane-command-return/checks.json。

## 2026-12-10：真实DT范围表、设备分派与server资源
- 假设：固件DT中的实际pmap-io-ranges和早期594d0生产者可继续原89ed8；VFS allocator/spec vnode生产者可将已保存的blocksize请求交到真实驱动；ANE缺失伴随对象由真实AneServer constructor生产。
- 判据：保存的Frame/RAM续跑，参数/指针/表项由目标代码生产；只补明确资源输入，不供应I/O成功、callee返回值或最终对象字段。新增路径与原字全状态/访存及独立C对照，旧有效检查复用。
- DT结果：按原ZIP目录只取j717ap DeviceTree成员并解压得到299284B/371节点。明确清86个length bit31作为loader投影，数值属性不改；实际BootArgs copy/72924发布后原72440消费88条range，再真实分配/拷贝/完整排序527次认证，pool2=22，下一8a264缺record表。两个阶段原字Frame/RAM/访问字节与C一致；独立完整sort新例亦通过。证据：runs/sptm-startup-dt/20261210T075516.435460Z、runs/sptm-startup-sort/20261210T075103.380085Z。
- Record结果：88d10真实选择pool0，经87334分配/清零/权限维护，发布594d0和bit6；恢复consumer从8a2a0重算指针，写首条record后到8a27c。pool0页PA280000→VA B50000为显式保留页输入，原固件/已存RAM该页全零；完整88770仍未连接。新增原字全状态/访存与C例通过，见runs/sptm-record-table/20261210T075926.213445Z。
- APFS结果：真实allocator生产context并构造DKIOCGETBLOCKSIZE；实际8198188生产六个operation vectors，bdevvp/vnode_create生产spec vnode，bdevsw_add注册目标IOStorageFamily表，请求经spec_ioctl及PAC495f到IOMediaBSDClient a15f35c，再停a15f384缺minor registry。major1/minor0/有限allocator是明确新输入，真实块大小/extent仍未知。context新增1例、spec新增4段原字/C对照通过，见runs/apfs-{context,spec-device}/checks.json。
- 一次新认证/release diff审查无P1/P2。DT续跑调试补齐LDNP/STNP功能RAM语义，恢复fetch epoch时显式区分旧dump缺失的TLB清单；没有复用旧phase输出冒充新架构快照。
- I/O映射结果：复用record现场且无新初态，完整8829c/87de4/8810c实际发起kind9页表页分配；PA284000缺region，沿8d558/94a84到947d4。新增183指令原字全状态/访存及C例通过，pool0 used仍1、flags342、record count0。成功映射及完整88770的cursor/库存生产者待接。证据：runs/sptm-io-map/20261210T080623.984691Z。
- ANE结果：实际99f98扩容heap并分配server；旧registry2/semaphore16来自fixture。一次Claude摘要取舍后，追到真实1cb78..1cbb4发布默认registry128/semaphore2028等参数，独立新生命周期执行资源/37680/完整88030、真实worker调度和buffer/event绑定，3d3cc发布+178=9c3408。新增接入及新ISA/默认参数原字检查通过；未把旧407c8请求跨registry迁移，+244仍0。证据：runs/ane-server{,-boot}/、research/ane_sender/SERVER.md。
- APFS空设备路径：真实a15fec8/IOMallocType分配并发布空minor registry，真实驱动返回EBADF9，APFS实际日志/格式化/msgbuf写入后自行写局部fallback512；context释放至808d708缺slab a0900，device+4f4仍未发布。新增1例/4段原字全状态、访问及架构状态和独立C持久语义对齐；16B registry/568B wrapper有限allocator及静态console fixups为输入，无成功media对象。证据：runs/apfs-empty-registry/checks.json。

## 2026-12-10 SPTM 请求入口与对称返回

假设：旧state2直入decoder遗漏了上游event迁移；从6088c真实入口观察同一请求的状态与返回动作。
结果：6088c保存上下文和nesting0→1，event2选择2→3/6021c；实际decoder/76300/caller后event5选择3→2/60b64并nesting1→0。下一60be0 GXF寄存器写。原启动75cc8入口仍单列。
新增420原字，一例两阶段全部Frame/RAM/访问/SP banks对齐Unicorn；独立C完整CPU保存/恢复一致。审查发现oracle RETAB误写X30，修正后只重跑该新例通过。证据：runs/sptm-request-lifecycle/20261210T084944.933335Z/checks.json；源码research/sptm_request_lifecycle/。

## 2026-12-10 APFS错误传播与新ANE manager

APFS同context zone103的实际free加入页元数据后，context240000清零入magazine，真实发布512，再由blockmap产生34、UPL清零；新868词/三段原字及C通过（runs/apfs-context-free）。原8500be4归档锁定SP33f90，实际BL/PACIBSP生产同一token并返回80b773c，vm_swap_free回滚slot/bitmap/计数；新439词/两段原字及C通过（runs/apfs-swap-error）。下一全局waitq初始化。
ANE同新registry实际构造manager9abb98/queue/worker，独立barrier真实往返，SET2到41d84 AFPPLoaded条件；新836词，index-pool完整229dc对照原字616写入和可读80项链表通过（runs/ane-request）。下一AP205真实程序描述符写者。

## 2026-12-10 SPTM早期pool与VA布局

实验入口显式指定virt/physBase、4MiB RAM、firstAvail和BootKC reservation，让实际73638重定位/883d4描述符/workspace及88770生产pool/VA/root元数据，替代该实验的host结果填充。目标生产pool0起始8/用4、pool2起始96/用13、a5408=B+3000000、594d0=B+20000、root800024000；下一890b0→72858缺SPTM-ro。1新例376152原字全Frame/RAM/access及独立C持久RAM通过，runs/sptm-boot-layout/20261210T084833.120457Z/checks.json。旧晚期DT88范围例单列，真实loader布局仍待接。

SPTM布局C审查P2已修：回调失败统一立即退出，错误码原样返回、stop_pc0且保留先前成功写入。新增1例/4注入覆盖读、写、清零、排序批量读，失败后回调数0、record/MMU后续发布未发生；原正例未重跑。证据runs/sptm-boot-layout-fault/20261210T085757.884156Z/checks.json。

## 2026-12-10 waitq真实全局初始化

目标8731374经真实parser处理显式wqsize=48，发布79d3a68=2并实际请求16KiB/flags100103/tag11的kmem；page-grab发现perCPU/global free均0，停810eba4 vm_page_wait。新增1061原字，一例两段全Frame/访问/定义性/架构及C持久状态对齐。原wakeup Frame保留，真实表8731444发布及873146c初始化尚未执行。证据runs/apfs-waitq-init/checks.json。

## 2026-12-10 ANE AP205输入与可读实现

实际AP调用链把外来IOSurface ID映射到H11ANEIn+230，8f05c8c..5cd8写48B描述符/56B packet；884bc真实分配c110到server+5180=98daf8后，886fc首次读取程序PA。新增352词，3个独立producer ABI场景及一次原字对照通过（runs/ane-afpp），尚未连成205 queue成功消费。新增独立C的6例复用保存的原字快照，含两mode完整字节、未知mode部分写、consumer整对象/调用顺序及缺资源strict stop，ARM/Unicorn旧例未重跑（runs/ane-afpp-readable/checks.json）。+245/+244仍0，真实program/driver mode/IOSurface/AP PAC保留输入边界。

## 2026-12-10 SPTM请求返回寄存器尾段（进行中）

假设：保存的60be0 Frame/RAM已含全部三项返回值，可由实际MSR/LDP恢复SPSR_GL1、SP_EL0、ELR_GL1至60bf0，而无需重跑6088c前缀。以固定m1n1的VREG_STORED定义约束寄存器存储；预期3项写入、两次数据读及其余Frame/RAM与原字一致。GXF ERET的world/MMU/PAC切换继续保留显式架构边界。

返回尾段结果：runs/sptm-return-registers/20261210T090904.669289Z/checks.json，2新例原字/全Frame/RAM/两读三寄存器写/独立C通过，已实际恢复SPSR13c5、SP0=B+c6000、ELR=B+6093c，下一60bf0 ERET。新finite取指库存，SP banks按保存结果重建；缺guarded bank第一条MSR停止且Frame不变，原请求check未重跑。

返回尾段审查P2已修：LDP第二拍失败前不可提前提交X10；共享startup与C现在延迟成对提交。新增原始60be4未映射第二拍例，Unicorn报READ_UNMAPPED，模型/C目的寄存器均保持原值，前一SPSR写保留，SP0/ELR不发布。三例通过，证据runs/sptm-return-registers/20261210T091511.040393Z/checks.json。

SPTM新上游：BootArgs+20→真实74f04/0c→a51a8/AVAILABLE，消除独立firstAvail数值填充；BootKC workspace来自真实两次BootKC-rs查询。两入口27880原字/全Frame/RAM/access及C通过，停BootKC-rs/TXM-ro缺失（runs/sptm-boot-caller/20261210T090714.971846Z）。loader_regions C复用已有写轨迹，与missing-SPTM-ro原字诊断/持久RAM一致（runs/sptm-loader-regions/20261210T090253.450896Z）。未重跑旧376152条前缀。

## 2026-12-10 VM有限物理页与ANE driver字段生产

VM：新48B页描述符/PFN1235/arrays/colors=1作为明确输入，经目标真实初始化/释放写者生产free list/count0→1→0、q_state3→4，恢复原kmem页获取；下一实际8726ff8因7ad6468为0返回1并到872d078 panic。新427原字、6段对照及C持久状态通过，证据runs/apfs-vm-page/checks.json。页PA48d4000与SPTM布局实验域单列。
ANE：8eb1348/134c和8eb13ec生产driver+e0a8/W20=1，实际8eb1880 STRH产生e0e8/e9=01/00。原AP205 writer消费mode0写packet mode1；下一surface关联280230缺失。1新例原字/C通过，新5词、旧mode/AFPP例未重跑，证据runs/ane-mode/checks.json。完整initializer前缀另从真实caller到8eb1308 PAC缺AP上下文边界，源X0/X19及LR由原指令产生；runs/ane-initializer/checks.json。

## 2026-12-10 同域共享元数据与实际注册

SPTM实际76024..760ec后缀把88770生产的同一张dense16B表导出至Args+110；XNU真实libsptm_init发布ready1，同域root PA查询status0/inflight0，两端原字/C通过。新constructor尾部只在显式LAB计数器样本下写Args+180、恢复真实prologue产生的栈并RETAB；完整CPU/loader前缀仍缺。证据runs/sptm-shared-export/20261210T091840.862618Z、runs/apfs-shared-metadata、runs/sptm-constructor-tail/20261210T092704.018001Z。

同域AVAILABLE选页排除保留描述符/SPTM已用pool/非零metadata后得到PA8001b4000；真实vm_page init/release/grab使free0→1→0，inflight0通过，随后真实ownership读kind0返回4→panic872d078。7段新增原字与C通过；下一真实handoff/retype，未改变kind或查询返回。证据runs/apfs-same-domain-page/checks.json。

实际750dc caller/8ed24在保存boot RAM上生产三个8efc8 handler及mask2/4/8；PACIZA使用显式LAB APIA，真实XPACI后存储。原字全Frame/RAM/顺序访问与C持久状态一致；同表重复注册停8ee20，2新例通过。初次重复调用错误使用RETAB保留的有签名X30，改为重入实际caller参数/BL块产生canonical LR；目标代码未变。证据runs/sptm-registration/20261210T092743.757277Z。CPU+410/零槽仍为明确入口数据，完整boot交接待接。

ANE完整initializer经明确LAB AP PAuth真实建立栈帧，停8eb133c GOT读取7c26e40；9个新AP绑定例对照原字及已有QEMU C通过，旧mode/AFPP/primitive检查复用。真实AP硬件上下文、GOT重定位/stackguard与IOKit依赖继续恢复。证据runs/ane-initializer-lab/checks.json。

ANE GOT后继：原R58/R77 parser/loader实际把7c26e40重定位到ab4d000，默认guard读取1340严格缺值；显式LAB early_random返回ABI经真实814fe28..fe34发布guard0123456789ab00ef，同Frame自然计算driver派生地址并进入真实snprintf，写11字节/arm-io/ane后停8036508缺formatter global ab51e58。4个新例复用保存native结果，对照Unicorn/C；旧PAuth/mode/AFPP未重跑。证据runs/ane-initializer-got/checks.json，续跑final/lab-checkpoint.json。

SPTM CPU输入：复用88770实际88de8/88df0分配发布的10页arena PA800184000，经896b8/896bc调用89d5c，实际region转换和89e18生产CPU9c030+e38=B+144000。CPU producer停89e4c缺MPIDR；独立stage的75e14实际读取同字段写Args+0，下一TXM-ro缺失诊断。两阶段58+1188条原字全Frame/RAM/access和C持久状态通过；初始runner诊断文本预期写错，复用已保存原字结果完成C，未重跑。证据runs/sptm-cpu-constructor-input/20261210T093507.860421Z/checks.json。

SPTM CPU完整返回：恢复原89d68实际栈写及PAC上下文，从89e4c只执行14条尾段。显式LAB MPIDR80000000使mask0→1、CPU+2置1，实际RETAB返回896c0；完整Frame/RAM/访问序与原字/C一致。默认缺样本保持原MRS停止。证据runs/sptm-cpu-constructor-tail/20261210T094631.854646Z/checks.json；前1246条未重跑。

ANE formatter：ab51e58绑定公开_doprnt_truncates=FALSE及目标S_ZEROFILL，原loader提供静态初态；真实snprintf完成/arm-io/ane0\0并返回12，initializer停8eb1388缺aba4208 IOKit对象slot。新123条尾段原字/完整Frame/RAM/写序与C通过，旧11字符及GOT/PAuth路径未重放。证据runs/ane-initializer-format/checks.json。

真实ownership链：75cc8先要求bit14；76300需TXM-rx33→5并发布bit14；再75d48/884c8/87b68/87c60将AVAILABLE0→11。当前真实链在73e18必需TXM-rx loader属性查询处停止，3分支新原字/C通过，原ownership4/panic保留。摘要咨询Claude一次后选独立函数级ABI恢复884c8写者及VM组件集成，checkpoint明确component-ABI-experiment和未满足TXM-rx/bit14上游，不补假loader数据，不冒充真实boot交接。证据runs/apfs-page-ownership/checks.json。

## 2026-12-10 kernelcache loader源码迁入

将现用R58 format8成员解析器和R77 StrictImage字节loader原语义迁入research/kernelcache_image.py，ANE GOT入口去掉读取/exec外部Python源码的两项依赖。归一化AST逐节点确认算法/类未变；在不存在的旧源码root下，新入口解析516710个fixup，实际GOT→ab4d000/aba4208和静态formatter初值对齐已保存结果。初次AST替换误改默认常量为自引用，已修正后该入口检查通过；ANE native/旧检查未重跑。证据runs/kernelcache-image-migration/checks.json。

## 2026-12-10 AVAILABLE组件实现、CPU地址视图与AP线程

独立884c8组件ABI调用实际AVAILABLE0→11写者，147页重分类，跳过13个已分配页；40629原字/全Frame/RAM/访问序与独立C一致。新增VAALE1IS按完整XS旧访问等待，diff一次审查无P1/P2。VM同域消费完整重分类RAM后ownership0/last1，真实kmem/security-policy→vm_map_find_space→zalloc，停8088ee4读40，zone/stats0/0，preemption3→4。真实boot仍缺TXM-rx/bit14；该组件不合并到完整启动。证据runs/apfs-available-retype及apfs-available-retype-vm。

CPU caller实际89648生产数组基址，896c4发布TPIDR_EL2，调用87334(1,1,2)；23新词/15条与原字/C一致。后继分配1567原字对齐flat模型与C，实际写pool2 used13→14/kind1/16KiB清零，但其87100页表读取揭示视图缺口：PA8001ac000应由region转换为B+16c000，真实表存在旧linear物理backing索引B+1ac000。真实boot停890b0、TTBR及alias-pointer发布未执行，故flat A5诊断不能当作硬件行为。下一补实际指针发布及明确组件PA-backed view；Claude仅摘要咨询一次，建议独立物理映射oracle钉住leaf见证，不共享执行器翻译callback。证据runs/sptm-cpu-caller/20261210T095417.259880Z及sptm-cpu-stack/20261210T095844.844967Z。

ANE实际gIODTPlane生产者经IODeviceTreeAlloc/makePlane/withCString/findSymbol停AP线程读取，279原字/89写对齐。新增真实AP boot-thread/CPU发布及完整87309b8早期SMR callback，在同Bus恢复原lookup后preemption0→1、SMR读序列0→2，483新原字/224写与Unicorn、完整thread/SMR可读C一致，另1条STLUR语义例通过。下一85c0920读取abf7888，需OSSymbolPool::_hash真实初始化；原AP consumer8eb1388和SMR entered状态保留。证据runs/ane-initializer-registry及ane-initializer-registry-thread；旧279条和旧套件未重跑。

## 2026-12-10 SPTM物理backing接通与VM zone发布

真实890c4及893cc..89488共46指令重发布dense=B+140000/sparse=B+20000；显式组件视图使用单PA backing与独立LAB栈，Unicorn独立按PA页表walk并共享物理页。精确slot为PA8001ae2e8（table8001ac000+22e8），881dc原写者与871d8消费者leaf均00200008001b4603，随后真实清PTE。默认1688条停86ee0；显式LAB冷缓存/无TLB-fill ABI继续109085条，完成65次分配/维护并写10个CPU全部+420/+428/+430。pool2 used13→78、flags17b→37b，完整Frame/PA/独立栈/顺序访问及独立C通过；映射diff一次审查无P1/P2。下一89a8c RETAB缺enclosing88770自然Frame/PAC，真实boot仍停890b0/TTBR未执行；新checkpoint为physical.bin+stack.bin，不按旧flat加载。证据runs/sptm-mapped-view/20261210T101358.497415Z。

VM实际vm_map_init/zone_create_ext创建zone15/16，zone16最终自发布ab61b40，stats=ac169b8，元素80B/chunk1页204元素/reserve32。原8088ee4 fault已缓存空参数，保持原Frame/preemption4；新分叉保留的80d6b34入口，由实际LDP重读发布结果，真实cacheless slow allocation→zone_expand设置VMPRIV/24B活跃context、释放锁并恢复preemption3，进入81383c4 early_random。两段原字及独立C持久RAM/顺序写/context通过，1310新词，旧retype/VM检查复用。无空闲元素/物理free0，原页仍held；random flag0，下一接真实初始化。证据runs/apfs-map-entry-zone/checks.json及两份保存checkpoint。


## 2026-12-10 原SPTM返回帧、VFS关联与两路allocator

原88770的12项保存字完好；旧89a8c诊断是staged路径少恢复70B SP，非保存区覆盖。按原写者证据仅恢复架构SP/返回现场，8条epilogue及5条caller真实返回74f90→6b7bc。后继45条SPRR/GXF指令生产CONFIG=fb、UPERM=2010002030100000、ABORT=B+72844、ENTER=B+6b838，到6b8ac GENTER。首个MSR是SPRR_CONFIG_EL1，固定m1n1已对上；寄存器storage、冷缓存/PAC仍显式LAB component ABI，TTBR块未执行。新Frame/PA/stack/操作及C通过，旧65次分配/13条返回不重跑。证据runs/sptm-mapped-return/20261210T102337.233365Z及sptm-gxf-control/20261210T103735.307332Z。Claude摘要咨询一次建议有界GENTER世界服务；具体语义依固定源码。

VM early_random实际ccdigest_init/cc_memcpy/DIT生产112B context/原32B IV并清64B seedbuf，到8701d58读Args+b8。b8是random_seed_length，6c起randseed；真实arm_init copy188B及814f714发布slot。两新增路径原字/C通过；缺输入诊断未作成功loader。证据runs/apfs-zone-early-random/checks.json。

ANE实际OSSymbol metaclass/typed sizeclasses及kalloc.16已接；同ANE Bus真实zone_init永久调用块/zone_create_ext初始化38 reserved defaults和zone1 self/stats。恢复原allocator进入expand、生产SHA256 context，到8701d54缺SPTMArgs slot。1022新原字/385写/完整Frame/RAM/SIMD/C/QEMU PAC通过；preemption最后1/SMR2。hash/plane等待后继分配。证据runs/ane-initializer-registry-pool及ane-initializer-registry-permanent/checks.json。

insmntque完整261词已在保留map，本次增加调用生产者/独立C/跨对象状态，新增地址数0。普通/迭代插入及同对象摘除4例一致，PAC身份ABI明确；APFS同Bus消费真实81a0448产生的签名关联到a739968，3新增路径一致。完整mount/storage/decoded inode仍为有限输入。一次diff审查无P1/P2，旧套件未重跑。证据runs/vfs-mount-association/{checks,readable-checks,integration-checks}.json。


## 2026-12-10 完整DRBG、受保护入口及真实root-mount行为

独立LAB64B entropy及一次CNTVCTSS样本经实际arm_init copy/PE_get_random_seed、SHA256/HMAC-DRBG，真实RETAB返回808571c/X0=da4119483fbf320d，ready1/reseed_counter2。PA-backed loader路径150条、seed/hash6861条、DRBG103426条新原字与全Frame/RAM/顺序访问一致，可读C独立digest/key/V/random一致；旧路径不重跑。真实seed长度writer736d0，loader DT缺S+410004；LAB Args独立、不冒充loader。证据runs/apfs-zone-random-seed/checks.json。

SPTM GENTER源现场已经guarded，固定m1n1相应分支保存异常bank，不更换MMU/SP/PAC key。实际TPIDR_GL2写CPU，后继guarded权限视图、维护、SPSel/MOV SP/PAN/RET及counter函数累计6+22+56新条完成。宿主BHL locked不能误认硬件SPRR锁；AGT EL1/EL12保存到独立shadow，未提供硬件位效果。真实75300校验读取既存58818=0，发CTRR-C begin invalid到947d4；TTBR仍未发布。Frame/PA/stack/C通过，一次world/SP/PAC diff审查无P1/P2。证据runs/sptm-{genter,guarded-permissions,counter-setup}。

完整root函数及7直接callee纳入572词/新增487地址。真正入口停零mount_zone的8027628；独立post-allocation ABI实际生产defaultIO/锁/三队列/vfstable/flags204081，停zone4 MAC label allocator8089564。相同mount供insmntque消费并连真实pageout；与先前有限mount相比，MNT_RDONLY触发cluster_pageout_ext EROFS30和UPL清理。恢复原始已确认caller PAC元数据后，真实错误尾段完成swap槽回滚并到waitq panic873166c，preemption4/mount ref1保留。新原字/C/同对象及3个新profile段+唯一rollback段通过；原root创建/旧ERANGE34/PAC producer不重跑。证据runs/vfs-root-alloc及root_alloc.md。

F盘写满导致本轮zone_va新checkpoint保存失败；原材料/有效结果保留。确认WSL VHD实际在G（物理余量约717MiB），/tmp虚拟954GiB不能当物理余量；新生成输出统一C:/Users/Color_Fox/apple-research-generated/20261210（当时C余14GiB）。WSL和Docker配置不变。

为保留F盘代码写入余量，冻结runs/ane-server-boot的29个生成文件迁至C新root同名目录；逐文件内容一致，原路径junction在WSL下29文件可读。释放后F约107MiB。原固件/用户材料及其余输入未移动。


## 2026-12-10 zone VA及ANE自身DRBG续跑

VM从已过early_random返回现场续跑，不重放seed；真实VA选择14页/4guard/mask2421，再执行zone_set_map_sizes及zone_init→kmem_suballoc→vm_map_create_options。真实early owner已注册，zone15库存空而递归扩容，最终802dc30对空submap mutex地址a读取失败；counter2→8，preemption3/VMPRIV/held页保留。250852新原字/full Frame/RAM/访问序及独立C通过。ANE独立Bus复用算法词，真实Args发布/seed消费清除/SHA256/五次DRBG及allocator续跑到80859e0缺zone_submaps[0]；277092新原字/17255顺序写及独立C通过，counter6/preemption1/SMR2。正式结果为C输出root的apfs-zone-va及ane-initializer-registry-seed/checks.json，F旧路径由junction保留。下一实验：真实vm_map_steal_memory/zone_early_mem_init早期库存生产者。


## 2026-12-10 ERET返回模式与来源

从已过60bf0现场读取SPSR13c5，追到request check.py:56的显式LAB输入；真实save/restore保持该值。固定m1n1将SPTM虚拟EL1h分派到CL4，当前缺其MMU/keys/SP/fetch；新增ERET实现严格停且不改现场。独立虚拟EL2t/h样例保留SPTM/mmu_el20，按原ERET字的独立架构hook及C对齐完整Frame/RAM/SP/PSTATE和epoch；Unicorn本身无GXF。缺架构输入也保留现场。原请求检查未重跑，新输出仅checks和16KiB级编译缓存，没有复制RAM。下一步是实际异常saved-mode/世界上下文生产者。证据research/sptm_request_lifecycle/ERET.md及C输出sptm-eret/checks.json。


## 2026-12-10 CTRR/CTXR真实范围来源

真实producer76524由74ef8调用；765a4首次发布58818。六组begin/end实际读取CL4-rx、SPTM-rx、TXM-ro/rx/bx、BootKC-rs/rx/bx的base/length，end为base+length-1。沿真实74db0→72858→726a0缺CL4-rx诊断到947d4，1107新原字/全Frame/PA/栈及独立C一致；producer未进入、12字段未写，75300消费Frame保留。输出745KiB级，引用旧物理镜像而非复制，保存唯一64KiB栈。证据research/sptm_startup_memory/ctrr_range.md及C输出sptm-ctrr-range/checks.json。固定m1n1 load_macos_sptm的真实布局/发布及CTRR公式已阅读，下一检查目标ExclaveBundle与MachO段能否支持其显式LAB loader输入。

ERET一次diff审查发现P2：共享_stack要求双bank对齐，错误拒绝EL1h返回时未选中的unaligned SP_EL0。已把校验收窄到live源绑定和实际选中目标SP，完整uint64库存仍校验；唯一新增inactive-SP回归以SP0=B+c6003、SP1对齐运行真实字架构hook/全Frame/RAM/C通过。旧已过检查未重跑。


## 2026-12-10 ANE程序surface/DMA地址生产链

实际AP205程序地址直接来自IODMACommand genIOVMSegments，经OutputHost32/64格式和8ea7f3c尾段发布IOVM地址/command，未把它称为物理PA。自身Bus完整8ea7b0c入口执行stackguard/TPIDR/kdebug cold路径至8ea7b98缺driver+e118；实际holder factory、IOSurface lookup和surface-ID caller分别保留metaclass/root锁/driver+ca资源边界。getter/Host32/64/两种地址发布共9新例原字/全Frame/RAM/顺序写/QEMU C PAC与独立C通过；前4例已过后只续检其余5例。1128词map、ISA新增0；一份checkpoint/trace及摘要约6.43MiB。下一追+e118真实publisher，prepared DMA/IOVM及ANEH仍缺，controller+244/+245均0。证据research/ane_sender/program_surface.md及C输出ane-program-load/checks.json。


## 2026-12-10 早期库存、源算法loader与目录恢复

真实静态三页库存使zone15/16/17得到78/204/512元素，kmem_suballoc实际创建map ac2afc0/holes ac318a0；有限父map17000 min=max0导致vm_map_enter返回1→KMS_NOFAIL panic872d078，新增6803条/四段C通过。后续已定位17000是io_caller/acquisition fixture的opaque输入，真实kmem_init才会生产kernel_map范围。

固定m1n1 loader从目标MachO/Exclave v3/真实TrustCache生成21项零复制LAB描述符，实际72924发布新DT，74db0查12属性并完整76524写12字段/12 shadow寄存器、维护后认证返回74efc；753b8六组校验至75634缺ACC_CTRR_C_EL1。19197条新输入原字/物理/栈/独立C一致。未知RTBuddySeg仍使完整loader描述符流未完成，真实boot890b0/TTBR缺口保留。

约14:35Z原F项目和P资料目录消失。已停止目标执行，询问用户新位置；C结果仍在。以远端33385d3克隆为基底，从本线程及三个Sol线程精确工具补丁恢复38份模块文件和ERET/共享执行器改动，再顺序重放主线文档编辑。未重跑已过实验，未重建旧F目录；新C源码仓库保全当前工作，旧固件/物理基底的路径仍待找回。


## 2026-12-10 目标输入、旧底座与文献恢复

恢复目标是接回保留实现所需的精确二进制和执行底座。按21G101/j717ap BuildManifest从Apple CDN读取指定ZIP成员，传输39908880B，恢复七类输入；kernel137个已有字逐项匹配，SPTM/TXM/ANE UUID与既有记录一致。公开XNU10063.141.1完整源码也已重取。

原R26 LAB输入按原构造重新生成851968B，命中既有摘要78559a313ef0aeda74f6d012b40b0c3bd7266165f5f7cf4f7736334e59df54a5。SPTM源码链与TXM共享ABI重新接通；R77的136函数/22896词、source-receipt、map.c/map.h/map.so命中历史pin。丢失的旧R26稀疏PC索引仍缺，APFS恢复显式采用保留下来的38472词累计底座，逐词绑定新target后原builder编译成功。TXM四组3700词映射构建/加载通过，原parser/bounds/prepare导入链恢复。旧业务案例没有作为本次恢复检查重新执行。

4MiB SPTM物理基底经24段原目标生产路径重建，保留新Frame/栈及生产凭据；旧loader没有基底摘要/overlay前像，后继从新基底重新生产，避免把旧overlay套在未证同一的内存上。

文献原站资料21份10.8MB、旧项目文档5份已追回，索引明确18.4论文/Mac资料与17.6.1目标的范围。已恢复源纳入Git并保留原始行尾pin；104份保留checkpoint和输入压缩为5874104B，保存至recovery-data。当前缺口继续以STATE.md为准。

恢复结果补充：21份社区原文已保存为仓库4,288,952字节压缩包。新SPTM物理基底上重新执行DT发布、12组范围发布/校验，停B+75634等待ACC_CTRR_C_EL1；新55B overlay绑定新基底，Frame/stack/DT/bank可零目标指令恢复，相对base引用已接。新生产的9个checkpoint文件单独备份，未重跑原业务用例。


## 2026-12-10 继续真实生产者与跨组件入口

假设：ANE driver+e118由initializeANESoCConfig按目标DT的ane-type发布，VM/ANE缺失submap来自尚未接入的kmem启动生产者，SPTM/TXM边界各自需要明确架构来源。本轮仅执行新增producer/入口并保存新停点；ANE预期目标DT 0x100选择T8132分支并产生variant，若真实写者或外部服务缺失则保留该边界，不提前把临时零值交给DMA。并行实现VM map生产、SPTM控制来源和TXM异常入口。

ANE结果：同一driver/Bus的完整配置入口实际清零后在8eb194c缺IORegistry provider；真实DT ane-type0x100经明确OSData返回/无aneType覆盖ABI，实际selector写variant c0及T8132配置，3段63条原字对照通过。保持配置未完成与原DMA暂停。另从新现场实际执行IOMallocTypeVarImpl wrapper及kalloc_ext前缀，16条原字对照通过，停8026c88缺type-view flags@7c2f008。集成中修复fetch并集误修改单map成员集造成的无进展handoff；使用独立dict后两个map实际交接成功。旧业务用例均未重跑。

新增可读C的T8132配置前缀已离线比较：11次字段写入、所有顺序读写字节、完整持久RAM和96B typed请求一致，重新执行目标指令0。缺失type view确认为site.H11ANEThermalSensorEntry；Fileset启动路径872ef9c置KT_PROCESSED，再由872d97c读取活态数据堆，当前尚未执行该启动游标。

VM结果：真实kmem_init分配/发布kernel_map及目标自身范围，原caller执行ADRP/LDR重读，1997条新原字通过；独立C匹配发布及资源停点的全持久RAM。map首个NOACCESS entry已链接、写锁持有，initializer尚未返回；实际80d7b88因kernel_pmap.pmap_pt_attr=0读4c停止，下一接pmap_bootstrap真实写者。

SPTM结果：固定m1n1的显式LAB控制bank使真实95词通过ACC/控制尾部并返回74fac；后继完成768b4 CTXR、CPU+1=1，55条完成原字及最终故障与独立C一致，停74fbc缺旧ABI的X20真实上游生产。原生控制/890b0及TTBR边界保留。TXM结果：新LAB SVC/真实向量与派发前缀通过，停619d0缺pre-TXM保存历史；实际保存段从60ab8到60af8读取首个缺失源寄存器，环境写入0，精确锁定五源bank及586e8发布来源。

## 2026-12-10 各自状态上的启动依赖

本轮验证早期VM生产者能否在ANE自身状态中执行，以及SPTM/TXM所缺字段能否追到真实写者。ANE保留自身线程/PAC/SMR与暂停分配器，复用代码后实际完成365条静态页生产指令，再执行405条vm_map_init指令至CPU拓扑缺口；770条新原字的全Frame、自身RAM和顺序写对照通过。实际最大CPU编号写者定位815b984，尚未接其PE BootArgs/DT与SPTM调用。证据research/ane_sender/initializer_registry_vm.md及Q/ane-initializer-registry-vm/continued/checks.json。

VM真实Args/root前缀及pmap共454条新指令/独立C通过，8141b58实际发布native_pt_attr，停814ca60缺mem_size，pmap未返回。SPTM新组件先执行736f8真实ADRP，再经新75300调用保存/恢复X20，122763条新输入原字通过并进入实际IO范围检查；当前DT范围800000000+200000000与4MiB LAB managed RAM冲突，736fc..74fa0仍未接。TXM同启动Bus新pre-TXM调用完成23条、实际保存CPU+960的SPRR，停MDSCR；另2045条真实入口publisher前缀揭示loader把TXM_entry/TXM_virt下划线原样序列化，目标需要连字符，修复在进行。原生启动、历史失败现场及未知输入均保留。

补充结果：loader属性名按固定m1n1的 _→-、--→_ 规则统一序列化，修正TXM/CL4/BootKC/SPTM等字段。新300012B DT经实际BootArgs复制/发布11019条、同Bus TXM publisher后继1996条原字通过；查询成功后停87314，LAB TXM-ro810000000缺区域及物理backing，586e8仍0。IO属性88条的固定源解析器/独立C一致，真实PCIe范围解释了旧4MiB LAB冲突。Claude就该新证据咨询一次，采纳继续追region真实输入和保持物理缺口停止的建议；其中把LAB TXM-ro称作原生真实值的推断不采纳。旧现场和原始DT保持可恢复。

## 2026-12-10 ANE provider类型发布实验

假设：8eb3144的类型引用由GOT和AppleARMPlatform文件内常量两级重定位产生，857da14执行OSMetaClass继承链检查，8eb3158才发布provider。输入为ANE自身Bus和明确函数调用ABI；独立对象vptr后缀ABI仅验证原构造器的真实签名/写入，不作为完整provider构造完成。预期空provider写0并走实际失败分支；缺对象停在真实读取；明确vptr后缀与原getMetaClass应选择AppleARMIODevice并发布给driver。若需要未提供运行期对象/继承链，则保留停点；不把冷BSS作为已构造对象。

## 2026-12-10 目标iBoot的BootArgs来源

假设：21G101/j717ap的iBoot提供可分析的BootArgs及DRAM布局生产者。按已保存BuildManifest只读取该ZIP成员，先区分IM4P载荷是否可作为代码分析。预期若有明文入口/字符串则定位调用与字段写者；若有加密容器且无法得到明文，记录该材料边界，保留当前物理输入停点，不据容器大小/熵推定RAM布局。

## 2026-12-10 typed view与AVD地址段方法

typed假设：完整类型表启动入口可在ANE自身Bus生产H11ANEThermalSensorEntry flags，随后进入真实heap/zone依赖；ExpansionData也指向同类启动状态。只从真正入口执行，遇未生产全局停下，不孤立补store。AVD假设：IOGeneralMemoryDescriptor实现可通过meta名/getMetaClass/vtable+98绑定8662e10，再在明确对象ABI下执行源段迭代及默认DMA边界；实际AVD对象类型仍由认证后虚调决定。新有限输入只对照新增方法，不重跑既有selector。

新增结果：ANE provider空/缺对象/vptr后缀分别执行17/12/43条原字并通过Frame、非栈RAM、顺序读写及C；后缀输入只有8B，停止于完整init之前。真正实例constructor入口88b0980执行32条后缺instanceCount；独立meta入口88b08bc执行29条生产大小/继承/计数后缺ExpansionData flags7ae47c8，两条原字/C通过且尚未拼接。GXF显式AP非guarded入口仅续9条，形成selector14 pending请求，停a8c8cdc；原字immediate=0，1420是固定m1n1 HVC dispatch base，描述标签已更正，执行语义未改。

iBoot来源结果：21G101/j717ap成员经Apple CDN范围读取及ZIP CRC取得，ibot/iBoot-10151.140.19载荷1808288B，两个DER KBAG的kind1/2及16B IV/32B wrapped-key结构与保留The Apple Wiki原文一致。当前NEEDS_DECRYPTED_BOOT_IMAGE，没有定位出明文BootArgs生产者，物理内存输入边界保持。此次没有执行iBoot机器码。

## 2026-12-10 T8132通知地址与设备树范围

假设：实际DT生产的ane-type100及目标SoC配置c0，能在同一ANE配置Bus中驱动IPC_initEndPoint原选择窗口，产出的通知地址落在原DT经arm-io/ranges转换的ANE主资源中。使用明确的receiver→driver链接/endpoint目的存储局部ABI，保留原DMA及配置分配Frame；不执行MMIO，不把receiver视为已完整构造。只执行这条新配置输入，原e0/200案例不重跑；原字全Frame/RAM与独立C顺序读写应一致。

结果与更正：T8132通知窗口23条新增原字和独立C通过，地址501660000位于原DT翻译后的ANE主资源500000000..502000000、偏移1660000；没有MMIO执行。AVD新增184词方法的5组输入通过，默认DMA再执行36条到8663254缺gSystem@ab3f2c0，缓存gIOSystemMapper是另一字段。VFS c4000确定来自预置zone100 magazine，真实新分配caller/启动链759条后停永久区metadata，分配历史仍缺。

调度结论更正：ANE typed晚入kalloc_init时，原永久区z_expander7a7ca0的thread=ac15d88就是当前线程；原ticket空闲，新请求取ticket后等待既存expander。884条保持原字/C检查结果但归EXCLUDED_SCHEDULE_DIAGNOSTIC，不能据此断言原生缺turnstile。新入口零指令返回NEEDS_PRE_EXPANSION_STARTUP_STATE，Frame/RAM不变，旧诊断仅只读恢复；该准入检查通过，884未重跑。下一从扩展前真祖先重建先后顺序。

## 2026-12-10 冷启动次序、永久区与mapper发布

新ANE冷Bus按实际CPU/thread→PE→KMEM/FIRST执行646条，原字/C通过，停8732114读取尚未生产的sane_size；没有继承晚期expander。VFS新永久区构造与独立扩展ABI执行83727条原字，五段C通过；真实zcram写者的前置依赖收敛到zone_submaps[0]，元数据与页库存未填。AVD明确property-return两例及真实平台查询150条通过，分别停descriptor+90、sMapperLock和自身thread/SMR，不择false绕过原生policy。

## 2026-12-10 实机21G93与发布固件绑定

实验验证配对USB的实际构建号、目标镜像身份和运行态硬件资源；对照规则是先读实机身份，再按真实构建取得发布固件，并逐层区分kernel成员、fileset KC、monitor UUID。BootArgs/DRAM字段只有实际读取到才接入物理启动，不由内存计数或aperture填值。

实机是iPad16,3/J717AP/T8132、17.6.1/21G93。已读9组目标IORegistry和6份既存panic/Jetsam的内核/内存字段；ANE主资源、arm-io ranges、MCC reg及通知偏移与归档相同。90项离线绑定通过，再用新取得21G93 KC补6项外UUID身份检查。21G93外UUID5b7731ea与实机panic一致，内kernel54435f5f与21G101相同；SPTM/TXM UUID同目标。21G93的KC/iBoot/TrustCache实际不同，其他五类组件Manifest/ZIP身份相同。292个KC成员全部可执行节10743345词一致，当前35份receipt的51880去重AP机器词一致；无旧oracle重跑，数据/fixup另接后继。

当前普通Windows权限的内核TUN失败，已改用已安装的用户态RSD，DVT可用。第一次sysmon空process配置收不到System；修为服务器已公布pid采样后取得System快照。第三方完整stackshot解码器在未知项处截断，改按公开kcdata_item/迭代格式读取完整TLV并跳过task载荷，完整缓冲结束符存在；kernel page16384、空boot_args字符串和Darwin版本与第三方平面解析的三个早期标量一致。physMemSize476807恰等used+free计数，原单位未给，不用作物理BootArgs。原生memory-map通过普通诊断不可读，sysdiagnose接收器已就绪，保留实际等待进程。

数据后继：516710个format8字段raw及auth/key/addrdiv/diversity/target/next全部相同；runtime节差800B，APFS差异仅10B日期时间，AppleImage4真实kmod_info.size少1；Prelink2028585B和header194B差异与完整KC差量闭合。后续21G93使用新KC/Prelink，算法/GOT/PAC代码保持有效。MCC19项二进制属性与原始DT一致，其配置不能提供安装容量；公开arm_init真正读取/chosen的dram-base、dram-size。接收器据此增加chosen两项有界筛选，新字段及原四组流测试通过；旧等待helper因筛选代码改变被明确替换，新helper继续等待同一次用户手势，未把观察超时当作进程退出。

## 2026-12-10 SEP AP收发与VFS子映射

本轮沿目标实际调用推进：SEP发送控制器220词、16组有限方法ABI执行832条原指令，识别flags bit1保留内嵌endpoint、实际状态8/9及pending写入。继承transport身份由Prelink/metaclass/构造器/format8绑定到AppleA7IOP::postMailbox@884ec10；208词新图中5组输入执行88条，ready停真实vptr，Nub create停typed allocation。接收取包后窗口/完整endpoint lookup/队列push共117词，22组输入执行368条，实际产生锁存、状态4及队列写入/回绕/满队列分支；真实pop、锁获取、endpoint注册及provider构造均待接入。

新失败CAS案例发现Unicorn MEM_WRITE回调写回旧值，而完整Frame/RAM不变。该精确比较失败回调原样单列，按有效读写检查；成功CAS写入保留。Claude一次咨询支持这一边界，原子C接口改为明确CAS8回调。一次diff审查发现ctypes吞异常的真实缺陷，三个新SEP包装修复，8项C-only检查通过，未为此重跑原机器字。证据Q/sep-ap-{send,receive,callbacks}/及research/sep_ap/README.md。

VFS新同Bus子映射3811条原字/三分叉C通过：旧有限父map空范围真实失败并到panic；独立kmem_init生产kernel_map后缺pmap属性，较早pmap生产片段最后仍停mem_size读取。没有将分叉的部分输出当成initializer返回或跨Bus拼接。证据P/runs/vfs-zone-submap/。

单次只读历史kernel流25.016秒收371条、白名单0匹配，结束为NO_NEW_BOOT_INPUT。sysdiagnose等待900秒后正常退出，目录仍缺、未打开归档；这两条采集不自动重试。随后直接读取固定m1n1提交的SEP源代码，实际执行未修改的完整utils.py/Register64与原SEPMessage类定义；对16发送输入、5个目标产包及22接收输入做43次原类解码/回编，并通过27项范围检查。TYPE读取、目标endpoint改写、队列写入及日志/debug参数吻合，零目标指令重跑，尚未执行社区硬件入口。123份源文件/LICENSE及新证据已封入community-sep-codec恢复包。

## 2026-12-10 社区SEP协议状态与目标运输连接

假设：固定m1n1的原始SEP收发/endpoint发现方法可在明确的软件ASC环境上直接运行，消费既有目标产包并保存队列/名称映射状态；目标AP的fd处理器和+598 popMailbox实现能进一步绑定两边的语义。预期原方法以实际ASC寄存器定义产生正确读写顺序，fd/TYPE0使用DATA大端FourCC和PARAM编号，普通消息按endpoint保持FIFO；目标对象/硬件值缺失时保留实际停止请求。若目标发现/注册规则不同，分开实现并记录差异，不把社区Mac行为当成M4 iPad原生状态。仅检查新增状态与连接，既有机器码/codec结果直接复用。

结果：原始SEP/ASCRegs方法的8组新状态检查通过，队列、名称表和中途端口状态可恢复。目标ASCWrapV6读取控制+8114、数据+8830/+8838，写入+8800/+8808，与原ASCRegs字段一致；映射指针实际取transport+100。+598/+5b8接收链274词、13个有限输入路径通过；+638发送与锁/workloop新绑定52词、26条原指令通过。根的新连接使用这批已核对的目标map，16次叶调用、3组检查通过，五个既有目标产包及五个新输入消息的完整端口序列与原社区方法相同，所得端点协议状态一致。软件FIFO副作用单列，原生provider/映射没有生产；旧原字案例未重跑。

发现链457词、8路径494条新原字/C通过。AppleSEPDiscovery callback94f6884将TYPE0广告写入对象+a9的10B行、计数+a90；TYPE1生产active/version后进入真实typed allocation，严格停8581240。目标检查重名/端点冲突，重复走日志、冲突assertion；原社区方法直接更新字典并保留旧别名。全局32项AP对象表的写者9501b28另属endpoint init，尚未发布。下一接superclass、typed heap、锁及provider映射生命周期；不把广告收到当成对象注册完成。当前工作直接复用社区实现并补目标版本差异，继续通向跨组件状态还原。

## 2026-12-10 SEP真实依赖与单Bus运输调用

假设：完整postMailbox在同一明确方法入口ABI上可实际调用中断/锁、ASC写叶、trace及状态读取，再恢复锁和DAIF；其对象/vtable/映射前置输入与原生构造历史分别记录。三个并行实验继续真实中断锁、映射生命周期和endpoint superclass；随后ASC继承构造接生产vptr。预期目标执行与独立C产生相同的消息双字、计数、锁/preemption/DAIF及顺序访问。缺失control寄存器、CPU或trace服务时必须保留真实Frame与已发生的store；竞争锁/新构造缺依赖不得返回成功。新增整链上下文不重跑既有叶函数案例，不拼接旧LAB RAM/keys。Claude一次方案咨询支持单Bus收敛；闭源provider/endpoint仍以目标固件为依据。

结果：中断/锁62个新词、110条原字/C通过，真实同Bus锁/解锁完整返回；六层ASC构造159词/211条原字/C通过，真实PACDA生产vptr，分配wrapper和静态metaclass仍停实际instanceCount/ExpansionData缺项。映射262词/61条通过，实际atAddress0写入不当成有效映射；端点superclass/typed前缀160词/61条通过，未生产action flags和typed zone处严格停。

主线新增24词并连接已有map，3组完整postMailbox上下文571条原字/C通过：写消息后正常解锁返回；缺control保留已发已解锁；活跃trace停真实CAS且仍持锁。第一次组合暴露XPACD语义尚未接入，按明确48位软件profile补上；原字oracle的AUTDA回写及MMIO页面映射也已修正。原有通过的组件案例没有重跑。

新单Bus从Z_WAITOK_ZERO原始存储ABI执行84条构造，再进入94条实际发送链；vptr未预填，真实认证+590后postMailbox返回offline，随后停951ae44错误处理。普通端点5在state2实际进入状态错误日志，调用参数改为该状态支持的保留端点fe。已通过构造阶段保存后直接恢复继续发送；完整Frame/RAM/有序访问及可读C通过。最终停止现场零目标指令恢复通过，整个provider start/heap/原生映射仍未完成。

## 2026-12-11 SEP失败后的panic buffer生命周期

假设：当前951ae44是manager对AppleSEPPanicBuffer的状态检查，manager+f8由9518f38接收9523938构造结果；panic buffer通过共享内存channel同步后才读状态字节。直接恢复现有sender继续执行，不补manager+f8；另外用明确的空指针/非空channel方法ABI核对空返回、真实backing getter和typed构造边界。预期已有现场停缺manager+f8，非空输入沿真实format8到IOSlaveMemory backing/descriptor，不由冷对象或软件FIFO推断panic内存；构造必须停真实typed allocator。只执行这些新路径，已通过阶段不重跑。

第一阶段结果：163个新目标词，5个新输入95条原字/C通过；原现场6条后严格停951ae5c，读取未生产的manager+f8。独立channel分别停IOSlaveMemory backing和descriptor vptr；构造实际请求view7d013d8/size28后停typed allocator，未生产panic buffer。

下一假设：共享memory的descriptor +148实际绑定8651914，与公开IOBufferMemoryDescriptor::getBytesNoCopy的physical64/_ranges分支一致；以新有限descriptor ABI分别走两分支，继续状态31/32判断和真实sync索引槽。保持先前5份PASS，不把新ABI填回原sender。

第二阶段结果：10个新目标词，3条新增路径208条原字/C通过。physical64/状态31返回0，ranges/状态32进入9536014，真实有效同步索引读完条目后停9523044缺channel vptr。两阶段共303条原字；原sender仍缺manager+f8，其现场未接入有限descriptor ABI。

## 2026-12-11 共用typed view与映射锁

并行的fixed view实验从独立pre-ingestion ABI执行真实DLUT生成及四个view parser，生产2048B表与KT_PROCESSED/size-class index；337789条原字/C通过，主要指令为DLUT循环。zone/stats真实写者已绑定但库存仍缺。同Bus接ASC MetaClass后实际消费flags8064并形成flags8004分配参数，新增42条原字/C通过，停802711c缺view.zone；四个parser/DLUT未重跑。

映射实验从真实makeMapping推进到gIOMemoryLock，132条新原字/C通过；锁initializer继续到IOLockGroup。再追IOLibInit写者85ec004，新增46条/C通过，实际typed分配停802760c缺KT_LCK_GRP view7ad6f20的zone/stats；独立组方法ABI写清零58B/refcount1后停真实strlen，锁组未发布。

同Bus第五panic-buffer声明实际解析73条，生产flags8061/size-index02000028/count5；保留pending MetaClass完整Frame、独立栈及完整IB/DA profile。root曾误认两栈重叠，实际旧SP727f00与MetaClass SP747e90原已分离；旧输入有效，按SUPERSEDED_EXPLICIT_STACK_ABI保全。新显式SP723f00案例保留，不重跑先前DLUT/四parser/meta。后续需要真实zone/stats生产，再恢复pending allocation。

## 2026-12-11 ANE variable view的data-only生产分支

假设：H11ANEThermalSensorEntry@7c2efc0的编译期flags6c必须经VAR=2分支处理；同一新typed Bus的真实parser应写flags806c，并以data heap index0调用872d97c，固定view的scratch count保持5。只加入该view的首次声明flags，heap/stats/zone未填；保留pending MetaClass Frame、740000栈及完整PAC profile。预期停872d9e4读取未生产data-heap header79d74b0，而不是把VAR加入fixed列表或返回分配成功。DLUT、前5parser和MetaClass不重跑。

结果：67个新目标词，79条新原字/C通过；真实flags806c、VAR2、data heap0及scratch count5符合，严格停872d9e4读取2B kh_zstart。热传感器view尚未链接，原ANE分配现场保留。Q/ane-typed-variable/checkpoint.json.gz保留pending MetaClass Frame/栈及完整IB/DA profile。

下一实验：Claude一次取舍咨询支持把已绑定镜像初值作为新组件的显式入口声明，并保留设备committed policy未知。另开初始data-heap/默认kt方法ABI：index0 header与view.stats初始NULL来自真实镜像，kt_options=0只作为该有限default-policy输入；zone/物理页/真实heap stats仍缺。预期真实VAR赋值写heap_start0、链入data-heap list并返回，scratch count仍5；其后独立96B tagged allocation入口应消费flags806c/已生产heap_start并选KHEAP_DATA，严格停首次缺失heap字段。此ABI与原缺header现场分开，原ANE allocator不注入这些输入。

结果：独立默认策略入口114条新原指令实际完成flags806c、heap_start0和data-heap视图链入，保存已通过生产阶段后，后继96B consumer再执行24条，真实选择KHEAP_DATA_BUFFERS@7ad5e60，停8026cc0读未生产的kh_zstart@7ad5e76。新绑定28词，两个阶段完整Frame/RAM/顺序访问及独立C通过。设备实际策略保持未知，分配尚未完成。Q/ane-typed-variable-data/保留PASS与两份完整现场。

## 2026-12-11 fixed排序、预算策略与锁组名字

fixed实验从同Bus五个真实parser产物继续：有限helper的两路径39条原字/C通过，停永久分配器TPIDR_EL1；另以真实scratch/count进入qsort和iterator，三路径630条通过，实际生产skip list0..5、五个大小类频率各1。完整BootKC遍历未执行。create_zones_fixed先停缺stack guard；保留此现场后，新明确软件canary ABI再执行24条，通过并停872e094读kt_fixed_zones@79d1a22。真实TUNABLES/FIRST记录及callback8730e98已定位，下一沿其PE_state.bootArgs依赖生产policy，不将镜像默认值记作原生策略。

锁组实验从已有raw-group方法的strlen入口续接78条原字/C通过，真实复制IOKit\0并保留refcount1；停802b620读startup_phase@7a92e04。全局compact-ID表/锁及真实IOLibInit分配仍缺。所有旧parser、DLUT、排序已通过前段和mapping输入均未重跑；现场分别保存于Q/sep-typed-zones{,-sort,-budget}/及Q/sep-lock-group-finish/。

## 2026-12-11 社区代码接入及真实typed策略生产

主线假设：同五view集合的create_zones可以在明确初始声明／空命令行的独立组件顺序中，先由PE_init_platform实际发布BootArgs指针，再调用两个真实TUNABLE回调确认策略，最后由真实distribute/redistribute预算计算生产helper参数。公开XNU原bootargs.c与预算算法用作独立参考；AArch64的UDIV零除结果0需要在host C移植时明确保存。预期预算数组一致并进入实际永久分配，首停仍为自身thread输入；没有完整BootKC或设备committed policy时不宣称原生启动完成。保留此前缺policy的现场，不将其填成成功。并行两路接入eiln/ane与eiln/avd原码，另一路推进完整BootKC声明摄入；不重跑旧通过案例。

主线结果：23条原字由8702eb0发布BootArgs；两回调各43条真实消费空串并返回，保留镜像声明260/0。4116条实际执行distribute、完整29项qsort及redistribute，预算数组与公开C一致；随后69条以真实count1/size16进入永久分配，停8085170缺TPIDR_EL1。合计4294条全Frame/RAM/顺序访问通过。首次宿主断言误把永久分配器当作二参数接口，已按实际三参数zone/name32/alignment0修正，先前四段PASS直接恢复。设备完整PE初始化、committed policy和zone/stats仍未完成。

完整集合结果：292个成员、283个固定类型section、6820个声明；普通fixed6027、data-only734、VM59。独立C与Python的完整声明遍历／分组一致，29类共1728个signature组、2311个额外类型。目标parser对完整首section新输入执行193条／C通过，处理6个声明、实际写5个scratch，停872e698缺KHEAP_DATA_BUFFERS.kh_zstart；其余section保持未执行。

ANE社区结果：固定eiln/ane原ane_submit完整函数及原request/UAPI实际编译运行两次；四个新有限DMA-service ABI输入由目标OutputHost64执行28条原指令，低地址segment接入原C后实际构造BAR/BTSP，在软件enqueue交付边界返回-EINPROGRESS并解锁。目标完整保留高地址100004000，适配器在社区u32 IOVA边界停止；零task大小由原函数返回-EINVAL。原生TM/任务格式/AP205仍待目标绑定，旧AP/固件Bus未注入。

AVD社区结果：固定eiln/avd原AVDEmulator已实际调用，目标0x198及0x1a0两份reset分别执行15672/18993条，共34665条；真实清BSS、产MainbootFwVn并停WFI。124次硬件写请求保留，读取未知寄存器即停。10组新增检查PASS，旧reset未为guard检查重跑；0x1a1与0x1a0是同一固件。目标IRQ4向量是默认WFI，上游固定0x619d入口不适用；最终revision、mailbox/共享内存及真实IRQ投递仍待各自生产者。

## 2026-12-11 同策略Bus线程生产与社区IRQ续接

假设：恢复typed-policy原分配Frame后，在同一Bus执行已有明确边界的CPU初始化、thread template复制和machine_set_current_thread，可以由目标MSR真实发布TPIDR_EL1，使永久分配器越过原MRS停点并更新自身抢占计数。预期下一输入是zone1 ticket或页库存；若线程/CPU字段与既有可读C不一致或原字全Frame不一致则排除此接法。只复用旧代码及目标静态声明，不复制其他Bus RAM，不补永久区ticket或head。并行继续AVD真实IRQ及AP队列写者、ANE原生task/DMA，以及data-heap上游；旧已通过输入不重跑。

主线结果：三CPU/thread阶段58+3+391条与原字全部Frame/RAM/访问及既有可读C一致；三条真实MSR发布本Bus架构bank。原分配器续6条成功消费TPIDR_EL1并更新抢占0→1，停8085184的LDADDA读取未生产zone1 ticket@ab61080。四段合计458条PASS，检查点保留。首次绑定缺UXTH扩展，按现成通用修正补齐；独立Unicorn初次缺故障地址的宿主映射，添加仅供读钩子拒绝访问的映射后继续最后一段，已通过三阶段直接恢复，未重跑。

并行结果：完整parser自身Bus的kalloc_init新增731条原字/C通过，生产22项size及kalloc.16名字，停自身TPIDR；真正kh_zstart写者为首zone callback的8026980。AVD从旧WFI续24条Thumb和18条AP原字，12项检查通过，IRQ1/2停未发布共享队列头、IRQ5返回Thread/WFI，AP命令槽进入真实复制helper边界。ANE新增246条原字通过，同源DMA配置消费后缺driver+360；有限原生事件经真实NID查找、TYPE1a分派并写槽状态，qid3/slot1与社区固定qid4分别保留。三路均未重跑旧通过输入；后续分别接永久zone生产、AP复制/队列及mapper关联发布。

后续结果：永久构造628条真实写reserved defaults/ticket，但输入是原allocator已进入抢占1的现场，保留为依赖诊断。咨询Claude一次后采用同生命周期抢占0祖先另开顺序分支；以真实zone_init record为明确callback上下文，17条实际由8730cdc生产phase6，停日志logged字段，原allocator和构造均未重入。未把诊断RAM或任意BSS零带入。AVD复制/helper与同Bus initializer新增92条、7项检查通过，停源packet；ANE定位真实mapper服务调用/发布者，单gate读取探针严格缺driver+11c，完成指令0，配置分配仍先于该flag写者。这些结果保留各自ABI与未完成边界。

锁组排序静态结果：目标8054290/94实际以upto15调用dispatcher，8054314调用PE_init_iokit，后经8702db8→85ef4d0到IOLibInit，PE返回后8054318/1c才调用EARLY_BOOT16；CFG支配关系检查通过，客体指令0。由此确定原生锁组调用须消费SYSCTL完成阶段，保留原缺phase现场，不补静态初值0或直接赋15。静态绑定保全于recovery-data/20261211-iokit-startup-context.tar.gz。

## 2026-12-11 完整startup游标与首个日志生命周期

假设：完整2782-record表经真实排序自然进入首callback的log后，可以在明确cold-first-log生命周期使用logged/kd_early_done/index的C静态初值，执行目标checked strlcpy和early trace生产实际record。预期先严格停CNTVCTSS，debugid已写、timestamp/index尚未发布；可选的有限软件counter输入将按真实指令完成该日志并返回dispatcher，独立C核对持久状态与有序访问。软件counter始终单列，不能当作实机时间。原ZALLOC片段和628依赖诊断均不回填；排序/CPU/thread旧输入不重跑。并行推进真实游标、AVD源packet生产者及ANE预留/descriptor/事件同Bus链。

后续实验假设：首callback 8730e98消费真实spec及同Bus BootArgs空命令行后自然返回，由8730cf8实际推进cursor；须等待首日志返回祖先，不越过日志。ANE的77704由manager+1fe8真实索引池取出零基索引并加1，76f14发布descriptor+420，再由槽/事件链消费；pool/锁/线程或backing缺失时保留真实停点。AVD从已生产ABORT packet后的provider读取继续定位真实provider类型与构造/发布链，依赖不足时停实际读，不填vptr或硬件状态。三路均只执行新增行为。

首日志结果：新增映射补齐真实strnlen与memset，已保存29条前缀独立对照后直接恢复，续98条进入early trace；28条真实写debugid并严格停CNTVCTSS，index仍0、timestamp缺失。明确单次软件counter=100000再执行25条，真实产记录、index1、logged1并返回8730ce8；合计180条完整Frame/RAM/顺序访问与Unicorn一致，独立可读C一致。counter不是实机时间；排序/CPU/thread与首分派未重跑，callback及游标推进由下一链完成。

AVD provider的具体假设：revision198路由8965fd8→8965ffc选择8919120，返回后8966164发布driver+b0，再经89669a0→899f36c→89d90c4传入receiver+5a8。执行真实构造/发布producer后，已保存helper应越过89602dc，在缺失mapped-base/更早typed或SMR处保存原Frame。

启动DT实验假设：当前startup Bus继承原publish-command-line阶段的PE发布状态及其未覆盖栈，可以恢复该同祖先PE Frame继续8702eb4；若BootArgs+60的真实DT地址缺失，保持原DT callback与PE两个Frame，明确最早缺失输入，不补0或搬用ANE旧Bus RAM。目标内联SecureDTInit的代码/公开C可作为独立显式参数组件实现，固件DT模板组件结果与原生PE continuation分别保存。AVD映射实验沿8964740的map+78 getter与真实IOMemoryMap状态，未知VA不以DT PA替代。

结果：同完整startup表Bus自然执行3个普通tunable并推进cursor到ac6f2a0，48+226=274条新增原字/C/Unicorn通过；第四callback停8700a94缺DTInitialized。root恢复同祖先PE Frame与未覆盖栈，首次读BootArgs.deviceTreeP@4d0060即严格缺8B，尝试1/退休0，两个Frame及RAM均保留；43词后继已绑定。未接固件模板分支。Claude一次咨询采纳同祖先PE为主线、静态模板与运行态分离；Unicorn缺失read hook会改目的寄存器，独立对照因此止于该未退休指令边界，原target现场直接恢复。

AVD provider结果：revision198绑定CAvdWrapCtrlCatnip；36条新增原字通过，真实constructor生产vptr及模式字段，旧helper准确续进8919414方法，停891941c读provider+10的mapped-base。真实typed分配另停runtime flags，构造参数与原发布尚缺；新组件未提供未知X1或硬件backing。

ANE NID结果：新增2954条原字/Unicorn通过，真实初始化容量63的池、ready63→62/outstanding0→1，77704分配NID1并由76f14写新descriptor，原槽发布与事件在同一Bus消费它并命中qid3/slot0；NID输入字节0，原1062条未重跑。完整方法仍停76f20缺object+1ff8 command backing，初始化及槽生产Frame分别保留6e984/76d70；有限heap/resource/thread/descriptor/clock ABI继续单列。

ANE command实验假设：从6e984初始化Frame继续，现有heap余量应能供真实command backing分配，由原STR发布object+1ff8，再恢复76f20让NID1选择对应单元并执行关联；若尺寸或parsed metadata未提供，则保留真实缺失边界，不补command/ANEH/IOVA。

AVD映射结果：37条新原指令通过，实际map构造写PAC vptr，原caller认证到IOMemoryMap::getVirtualAddress865debc，停865dec0缺fAddress@540028。service→descriptor→makeMapping→getter→provider绑定保留，原provider的+10与SP+48仍缺，未把PA替代VA。启动上游只读定位确认本目标SPTM路径814f6d8..6ec原样复制完整入口BootArgs到79d89e8，+60/+68没有在arm_init中做PA→VA转换；当前4d0000是组件ABI，不能冒充原生BootArgs复制结果。另一arm_vm路径的PE_slide_devicetree也不补本交接输入。

ANE command结果：同保留Bus新增128条原字/Unicorn通过，新输入RAM0B；7096B空闲块无法满足45704B所需块，原allocator真实返回NULL后停9f328读取d9cb0 guard。object+1ff8仍缺，76f20原Frame保留；runtime heap真实初始化发布者9f408及静态4KiB库存d8900..d9900已定位，下一步追真实guard/lock/库存来源。

后续实验假设：AVD的IODeviceMemory属性及动态range类型由真实arrayFromList/withRange/发布链生产，按目标vptr和公开源码连接，缺IORegistry或typed字段则停真实读。kernel_task由目标task_init相关路径发布，先确定真实writer和启动时序，再在同Bus消费zone/kernel_map依赖；其他分支的成功对象不迁移。root同时绑定ANE runtime heap的真实初始化体/库存加入方法，等待guard来源判定后从原9f328 Frame继续，不能补任意canary或放大已有7096B库存。

guard来源结果：真实启动93510→memcpy从STKG patchbay da884长度/da888数据复制到d9cb0，937fc为8B写者。镜像aff是可写模板初值，AP加载后值尚缺；root在同保留Bus执行该真实producer前2条并通过Unicorn，93518严格停da884，RAM新增0B，原allocator/NID/slot Frame保留。模板未写入活态，runtime heap仍未发布。下一步沿AP/loader的STKG填充追溯。并行TXM实验假设为：60b14所读MDSCR可沿同域MRS/MSR及GENTER上下文保存/恢复追到真实producer或CPU入口输入，未提供者保持未知，不给默认0。

AP来源新证据与下一实验：目标RTBuddy a698318以STKG查OSData，只通过read_random@8138a3c填payload并在a6983ec随机清零1字节；a67b3ac..3dc把header后的data/length交给OSData，a697adc实际写回patchbay，记录tag/length保持原值。因此可在保留guard producer的93518 Frame上接入已绑定固件记录的4B长度8，payload仍缺；预期真实memcpy随后严格停da888的数据读取，不生产默认aff guard。runtime allocator与原submit继续暂停，随机数仍需真实AP PRNG来源。

AP header续接结果：目标21G93 RTBuddy/内核原字已保全，长度8作为保持不变的4B格式字段接入；新增14条通过，原memcpy在937f8读da888的8B随机payload停止，SP下方实际写16B FP/LR，guard未发布。初次宿主断言漏计memcpy栈写，修正后从已保存target结果继续独立检查；target没有重跑。

并行结果：AVD实际IODeviceMemory创建/发布链及动态物理工厂182条通过，native属性仍缺parent/registry；新明确fresh-allocation ABI完整init及length消费者191条通过，公开C与原字176B对象一致。kernel_task真实动态proc/task发布者8059160已绑定，独立函数6条停DT footprint policy；没有借用其他Bus kernel_map/zone。SPTM/TXM MDSCR全段静态检索确认5读9写/0访问，现有写者依赖入口或先前保存，保持CPU输入缺失，原23条不重跑。

下一实验假设：固定m1n1 DART原页表遍历与转换可形成供现有AP segment/mapper消费的完整地址值接口；目标DT配置与软件页表分别标记，真实页表缺失时保留native入口。并行在已完成fresh-Physical对象上执行实际segment消费者，及从真实DT/default/override链生产task footprint。Claude一次取舍咨询采纳完整上游函数对接现有消费点；功能分支参数与原生启动状态分开。

完整功能结果：固定m1n1 DART原walker/ioread已接TargetSegment值接口，11项新输入通过。新增enable状态变化案例复现缓存mask过期，修复为resume重读8个显式ENABLE_STREAMS，关闭/启用/JSON恢复均通过且保留4页cache；旧11项未重跑。目标DT身份与21G93相同，live寄存器/页表仍缺。AVD fresh对象新增594条原字/C通过返回完整/偏移/末尾/越界物理段，并由真实DT caller计算offset/length进入subrange工厂，停866c024缺kt_size。

DT策略结果：完整真实callback在同AVD Bus的新模板DT函数ABI上执行，84968条新原字及公开XNU原C/独立C通过；写出kern.max_task_pmem=5120MiB，callback尚待BootArgs覆盖。task诊断消费同Bus临时写值，实际产5368709120B后缺max_mem；未作为原生最终policy。

完整guard producer结果：AP实际handler/getter/lookup在有限OSData服务及plain-pointer PAC ABI上执行126条，两个entropy缺失点逐次保存/恢复；明确synthetic 8B+1B输入生成payload6d42b8e19300a54f，完整header/payload与9次服务调用顺序均同可读C。仅8B通过显式writeback值接口交给ANE功能分支，8条新原字实际memcpy发布guard并返回；原native strict及allocator/NID/slot均保留，堆库存未改。

路线回看：本批已用完整DART转换、physical descriptor/segment、真实DT策略callback及AP→固件guard函数连接推动现有消费者；下一步仍以它们等待的真实producer闭合功能。ANE启动heap静态303词绑定83c8→2c644→8430→93db8，其中93df4固定512KiB经9f2ac进入runtime heap，其余空间属另一heap。下一实验沿明确功能分支执行真实库存注册与原command分配，native输入/原7096B块保持；并行补AVD完整subrange和目标DART寄存器编码。

## 2026-12-11 AVD/DART 实机属性补采

假设：先前采集只保留avd拓扑而漏查其属性，已有配对USB diagnostics_relay可一次读取avd/dart-ane/dart-avd/AppleT8110DART/IODARTMapper的IODeviceMemory与DART配置，给descriptor/subrange和寄存器映射提供原生资源依据。只查询这五项硬件属性，过滤设备标识；旧MCC/stackshot/sysdiagnose不重跑。预期取得物理range或明确无结果，服务/USB不在则保存终止状态并继续离线实现，不重复接入。

ANE配置后半段假设：原T8132配置Frame停在96B分配入口，可在保留原allocator/DMA/config strict状态的独立功能分支，按已绑定Z_ZERO契约提供fresh storage返回ABI，再由真实8eb2200后继生产完整表及字段；OSString返回独立有限handle ABI，随后真实strlcpy与条件分派应写+11c=1并停在真实driver vptr/IORegistry方法依赖。不得预填该开关、mapper或配置表内容，不把服务ABI当原生allocator返回。全Frame/RAM/原字对照只覆盖新输入及后继，旧63/16条与gate探针不重跑。

实机补采结果：USB身份为iPhone17,2/t8140/27.2.1/24B156，和T8132目标不同，属性查询前终止，queries=[]。不重试，已有目标固件路线继续。

并行实现结果：目标DART完成5方法与页移位/TTBR消费者共14项新增检查，753次原字访问、92次存储，跨页PA同固定m1n1；context到实际TCR写链未闭合。AVD fresh subrange1073条与后续OSArray生产295条通过原字/独立C，实际collection含child且引用计数正确，停gIODeviceMemoryKey。ANE软件region/synthetic guard分支3898条通过真实512KiB runtime注册、原allocator分配45704B、backing发布及原NID消费，停76f54缺manager queue字节；native BootArgs/entropy仍缺。结果按Q相对路径保存在新dart-native-ane-runtime-avd-publication恢复包，旧通过输入未重跑。

现场序列化假设：target_task.pack_overlay在已完成config首段的2MiB连续RAM上逐字节拼接dict内hex字符串，造成平方开销。改用bytearray按区间一次编码；只读取已通过24条原字的真实初末RAM，要求新编码与旧保存逐区间完全一致，delta应用后恢复完整末RAM，不重跑目标指令。

ANE配置新增C覆盖：169条原字/Unicorn及原changed-byte C已通过；原进程在最终RAM序列化处被SIGINT终止，恢复过程中另修复缓存Frame丢失host error/detail。现在仅以已保存初末RAM检查96B完整表和0xe128B表示窗口（含未变字段），缺失字节CC只在C比较buffer中使用、不提供target读；新coverage补齐旧changed-only未覆盖区域，目标169条不重跑。

本批结果：ANE配置169条原字/Unicorn通过，真实产sensor表、+11c=1、AppleH16CamIn，停driver vptr；从已保存两个stage完成恢复，目标未重跑。C新增完整窗口覆盖及大RAM序列化一致性通过。ANE队列新增428条产8个ff状态并进入真实singleton factory。DART新增10项/201次原字访问，真实ops class3/request9已定位，SPTM软件方法原STR产TCR9/TTBR900001并由完整读取方法消费；kernel→SPTM私有结构仍缺。AVD symbol218条后，fresh registry1194条完整完成DT属性写入/读取/同值替换/再次读取，原DT caller到85f4470；原生receiver/VM生命周期保留。五目录现场存入config-dart-monitor-ane-queue-registry恢复包。

2026-12-11后继结果：DART context_handoff新增19项/359次原字访问/57存储，真实AP页范围生产者和两端initializer闭合bit3；原SPTM allocator/backing发布child/root后同Bus产生TCR9/TTBR900001。request9参数更正为instance/单bit ERROR清除mask；segment读取补齐gate，停点推进到真实a8c8cdc GENTER。旧SID/count样例仅保留其历史寄存器输出，运行期约束不满足，未重跑旧检查。

ANE singleton新增2085条原字/C/Unicorn对照，实际生产guard、类池清零及配置5085b8；有限mutex队列耗尽产生-1，配置翻译停AT S1E1R，singleton未发布。AVD registry consumer新增739条原字/C，实际从属性/OSArray取到child并进入map，停kernel_task；保留map返回后仍需真实driver X19的恢复契约。各新实验假设已分别保存在对应Q目录experiment*.json，旧通过路径重跑数0。

ANE fresh H11ANEIn ctor新增5路径497条原字/C/Unicorn通过，真正产生vptr/refcount/字段零写并返回；counter服务ABI为已有计数1→2，cold0分支则实际缺parent。同Bus提前配置停+1f0初始化生产者，正确调用顺序固定为ctor→init/provider/registry→config。原字确认config尾vslot210→85f69a0为IORegistryEntry::setName(H11ANE,NULL)。匹配工厂861f9f4另已完整绑定为IOService::nameMatching，实际全函数、IONameMatch key发布、字典读写及替换引用新增922条通过；旧OSString语义已改正，旧stage标签只作恢复兼容。两组件各自key与主ANE不同，后继改为新输入下统一profile重新构造，不重签旧RAM。

DART ERROR完整函数新增17项975次原字/C：W2与revision允许mask相与之后才单bit校验，80000004可规范为4。保留Frame在真实首次ERROR写入后停7c28c读回；软件W1C分支两次写4、最终80000020并返回，目标丢弃读回值而不轮询。入口先按W0查registry，7c1d0后X0才是context。DIAG_LOCK bit1路径真实停7aa9c，下一独立实验恢复该Frame；旧19/10/14项0重跑。

统一上下文结果：nameMatching在新的主ANE APIA/APIB及pool APDA下重新构造，922条目标原字/独立C通过，真实返回caller8eb228c且SP/X19..X29保持；所有对象vptr均为新constructor原写，旧RAM/旧签名未搬入。driver-init新377条/C/Unicorn按统一profile重构driver/provider，safeMetaCast后8eb3158实际产+1f0，确认其为start的AppleARMIODevice provider入参；完整native init停registry flags，start和initializer停live guard，未将caller函数组件算作完整生命周期。

DIAG_LOCK后继新增6项551次原字/C，实际三次向TLB_OP+80写400并完成DSB/feature检查，队列queued0/inflight1、owner7/调度锁1；写后状态资格失效，7b190严格暂停。BUSY至counter缺项、mode2正常释放owner返回分别保留。修复本组件未完成LDR的Unicorn目的寄存器污染，按旧有效地址恢复最早保存Frame，不重跑124条前缀。

同Bus接入准备：真实2552479B config RAM的UC初始化由逐字节2552479次改为109个连续区间写，682页/完整字节/code先写RAM覆盖语义离线一致；可选memory_snapshot贯通factory/native Frame/缓存/最终checkpoint，默认接口保持。新config_matching以一份压缩base及每阶段delta运行，避免逐阶段复制大Bus。首次实际新上下文在85c1a04暴露已有OSSymbol元类的只读slot7a90b68缺绑定，待接真实alloc函数而不填假slot。

Claude一次方案咨询后采用冷资源池单次初始化/资源守恒的判据；其将ANE地址翻译归入AP VM和把有限库存耗尽解释为未初始化的推断不采纳。目标原字新增确认1cb98将1024写至config+d8，1df00实际读取并经34960→347dc→34478构造mutex池；旧Bus唯一mutex是有限输入，已传播-1的历史保持。新冷资源池单独执行真实构造/队列/发布，不对在用池扩容，也不晚执行93dfc覆盖已有method heap。

新cold池476683条及同Bus class client513条通过原字/C：cfg真实1024计数驱动全池构造和mutex初始化，caller返回；第三次取用由84d14真实发布5088d0，有效mutex取代旧分支-1，但旧现场未改。实际16/25消费者停9bae4缺固件current-thread d9e28，下一步在本Bus接线程生产者和锁生命周期。

新driver registry338069条通过：真实typed parser生产ExpansionData flags8064，zone assignment仍缺；明确allocator/锁域服务后实际完成H11 init的全部调用并返回1，vptr保持，两个dictionary/递归锁/service expansion由目标原写。持久written_ranges修复清trace后provider来源丢失；下一接同Bus真实provider/start，不迁入旧provider RAM。

同Bus metaclass/config已接通：保存的base ctor原802711c Frame经真实allocator epilogue回857d8d4；真实preModLoad发布class-load context，base注册后85c03dc单次写derived vptr，91条/C通过，静态构造仍缺OSSymbol_zone。原7a90b68是pure_virtual，原失败分支保留。新derived alloc真实native zone停点保留，有限fresh分配接回同一virtual caller；factory/新consumer953条及真实caller145条原字/C通过，8eb228c实际写driver+388=a00000，停8eb2ff0缺旧driver vptr。恢复2561734B、原Frame/error/detail及pending native Frames通过，0 guest；旧输入未重跑。


## 2026-12-11 ANE真实资源池、双堆与完整start；AVD完整command槽

假设：原class/region consumer可在同Bus接实际RTKit线程发布、mutex及semaphore池；资源构造完成后再安装真实boot双heap，后续new走目标分配器。另从完整H11 start入口实际构造/init provider以进入initializer；AVD使用有完整Z_ZERO分配历史的新通信对象，补齐96B packet尾16B来源。缺native guard/region/thread/typed/mapped-base时保留原Frame，明确软件ABI；不迁移其他Bus RAM、不重跑已通过父链。

结果：resource_pool_thread新增1184条原字/C通过，真实current writer9b584发布软件RTKit record7c300000，原mutex acquire/recursive/release/reacquire闭合；class/region实际再取两mutex。semaphore_pool真实构造2028项并发布508760，927878条新原字/C通过，原consumer取handle0/1后解锁并返回8570c；mutex余1019、semaphore余2026，外层receiver尚缺。

root method_heap完整执行93db8并返回0，真实50ae20->50ad40及50a408->50a460均发布；明确软件CC region78000000+180000按目标分成512KiB/1MiB，再由实际940b4处理88B/32B并返回7817ff68/7817ff40，allocation-return服务0。1546条新增原字与全Frame/RAM/顺序写、独立C分割算法通过；父semaphore所有原RAM保持。原生d9cb0 guard缺失与method first-use owner缺失各保存Frame；软件guard/冷初值单列。恢复2238744B、原8570c Frame与两heap检查通过，guest0。

driver_start新增1095条原字/C通过：新AppleARMIODevice4b0000由真实ctor及完整IOService init生产对象/双字典/锁，完整H11 start8eb30a4实际调用initializer，原STR写driver490000+1f0，真实snprintf产/arm-io/ane0，停8eb1388缺gIODTPlane。native provider typed allocation7b51b5c及start guard均保存；分配/counter/锁/early_random/logging有限ABI明确。原338069及377父输入未重跑。

AVD command_packet新增324条原字/C通过：目标site.CAvdApCommCatnip大小8e0及Z_ZERO契约下新对象580000，实际ABORT tag41 writer/getter/memcpy写80B，末16B保留新零分配历史；独立C比较完整对象及96B槽。真实sender/helper认证新provider590000，停891941c缺590010 mapped-base。native typed构造、DECODE request、映射和硬件backing仍缺；旧对象/Frame保留，restore guest0。

新增源码和上述五个Q目录的必要原字/Frame/RAM收于recovery-data/20261211-ane-heaps-thread-semaphore-avd-packet.tar.gz；编译产物及固件不重复归档。下一步并行接gIODTPlane真实生产和8570c outer factory receiver。


## 2026-12-11 ANE原生method heap释放与库存复用

假设：已生产的两个method allocation可由真实93b4c的ownership/mutex/free路径回收；先释放中间88B块，再释放32B块应合并前后邻居，随后新88B请求应复用原地址。保留同一软件region/guard/RTKit ABI及8570c原caller，不换库存或迁移RAM；原parent1546条不重跑。

结果：新增1184条原指令PASS。真实delete分别290/389条，实际next/previous unlink各一次；真实new175条返回7817ff68，再delete330条。独立boundary-tag/free-list C逐步比较完整1MiB及context free-head，结果一致；最终可用1048512B，全部method mutex已释放，父级其余已知RAM保持。alloc/free-return服务均0，runtime fallback未进入。新原字UC比较全部Frame/RAM/有序写通过；恢复2304280B及原8570c Frame通过，guest0。

新增research/ane_ap_notify/method_heap_lifetime.py/.c/.md及Q/ane-method-heap-lifetime；必要现场收于同名恢复包。有效指针生命周期已闭合；native region/熵/调度、fallback和争用路径仍未完成。并行factory receiver与driver DeviceTree、AVD DECODE继续。


## 2026-12-11 真实factory/DeviceTree/DECODE与前置冷上下文

factory receiver：实际3d2a0 caller及原分配器产生c8a8对象78173690，4293条新原字/C通过；真实构造产class1/2、regions2..6并消费2mutex/5semaphore，余1017/2021。内对象ctor进入323c4→32e04→bc60，停bc64缺50858c。旧资源Bus曾用323c4 base-return服务，callback却已真实登记；不能给guard0清已有callback或给1冒充生产史。严格Frame保留，整体factory/singleton未完成。

一次Claude事实摘要咨询后选择新前置冷Bus，先建最小软件线程上下文和真实双heap，再让完整base/registry先于callback登记。cold_heap_context新增1308条原字/C通过：实际thread ID/current发布，93db8完整返回0，method余1048512B；结束时50858c、四callback、两个pool全局全部不存在。软件record/finite registry/DAIF80/region/guard仍明确，旧RAM导入0，alloc/base-return服务0；原生entropy缺失Frame保留。恢复1643214B及全部缺省全局检查通过，guest0。完整资源构造已交并行分支。

新顺序揭示原字对照器按首次相同PC停止：9bae8有3次成功读取，第四次才缺method mutex。目标已保存；给原字oracle新增stop_pc_visits，并消除重复PC时Unicorn的隐式end地址提前终止，离线对照新target通过，target未重跑。缺省仍1。

AP DeviceTree：在完整driver start同Bus新增8447条原字/C，通过makePlane/root/新字典/13symbols后由85ef894真实发布gIODTPlane。空live registry的ane0..3四次查询NULL，8eb13bc实际写driver+e148=1，停858321c缺OSArray meta。归档DT未导入活态，native zone/SMR/锁等仍保存严格Frame；13symbol/plane/root/driver完整字节及恢复检查通过。

AVD：新增268条原字/C完成72B软件request实际复制、slot0/tag42、通用DECODE命令580630及整个96B槽。独立transport经真实provider停891941c缺mapped-base；full caller尚缺wrapper+248，未作为原consumer已推进。真实wrapper writer8974cfc来自ctor8974cc8参数X1，正在并行接完整caller链；codec/IOVA与descriptor软件参数边界明确。

新增源码及四个Q目录必要现场归档于recovery-data/20261211-ane-prepool-factory-dt-avd-decode.tar.gz；旧输入重跑0。


## 2026-12-11 完整原生资源构造、driver initializer与AVD真实caller

假设：新prepool Bus可让base/registry先于callback，随后全池走真实分配；其factory可跨过旧guard历史缺口。并行同AP driver Bus完成collection初始化、同AVD caller构造wrapper并实际进入transport。全部严格缺失输入保存Frame，已通过父输入不重跑。

结果：resource_pool_native新增1943161条原字/C通过，1024mutex/2028sem全部目标分配/初始化，0allocation/base返回服务，bc78→32e50→33098恰各1次；class consumer返回8570c，余1019/2026，pending config完整64KiB栈保留。factory_native_chain再4749条，实际c8a8分配7815b2d0与独立C完整1MiB状态一致，既有registry/callback保留，停2300c缺owner5087a0。host-only restore1910574B、原Frame及callback通过，guest0。

config_native_chain从同资源祖先1cbc8的新分支续964条/C，真实1cc00发布cfg7817fd18，2b864发布VM root78167b00及geometry8/4000/3fff，停967e8 AT S1E1R X8=38000，translation critical word50a548=1；没有提供PAR值，VM和config未返回。该API可alias同Bus接入，两个分支RAM互不搬运。

AP driver_array新增349条、driver_collections新增3621条原字/C通过，真实static ctor/元类及4OSSet、18OSArray、2OSOrderedSet、20backing、256B/24B对象完成；整个initializer guard/RETAB执行，停8eb316c，X0=490000，下一BL initializeANESoCConfig。继承tracking/allocator/锁域有限ABI，native metadata/zone/policy Frame继续保留。

AVD decode_wrapper新增3535条原字/独立C通过，真实wrapper5c0000/inner5e0000写者执行，原89755dc完整DECODE caller经enqueue/kick/provider至8919448缺mapped-base590010；独立transport调用0。原comm ctor停85ed560 size10000分配，尚未完成；软件request/modulus4/日志及既有分配ABI明确。

源码及六个Q目录必要原字/Frame/RAM收于recovery-data/20261211-ane-native-pools-collections-avd-wrapper.tar.gz。下一并行接同Bus owner→factory、AP SoC config与AVD communication构造；AT/PAR严格保留。


## 2026-12-11 RTKit真实MMU根与AVD通信构造

假设：从固件可执行段定位自身EL1翻译配置生产者，先还原真正root initializer/descriptor fill，而不是给config的AT伪造成功。静态扫描保留全部TTBR/TCR/SCTLR/MAIR/AT/PAR站点；实际966cc调用/9633c填表以全新function memory执行，原生config Bus不改。

结果：mmu_root新增23032条原字/独立C、七输入通过。实际94cd0 caller读取file-backed40位参数，229条产完整32B context50bf20及16初始invalid描述符，root50a560/stride36/basepage0/pages4000000；后续94d70才消费root作TTBR，尚未执行。36位有限表页分配22590条产生完整2048项表；耗尽37条实际到9f270诊断且context尾保持CC。四组填表覆盖0项、attr过滤/stride、全地址位sentinel和物理mask回绕。两份host-only恢复65712/65604B通过，guest0。native config仍停967e8，PAR未供值；下一生产者为94d54/94d68映射链。

AVD communication_init新增1486条原字/独立C/恢复通过：实际85ed560 Z_ZERO契约分配64KiB，89d9168发布；真实tracker构造后正常182条前缀停865323c缺IOBufferMemoryDescriptor metaclass aba3f60，options403/capacitybc000/alignment4000。page_size严格Frame先保存，4000/revision198为另列软件方法输入。明确8次factory分配失败分支执行完整ctor和清理，目标写modulus4并返回，但成功帧资源0；原完整DECODE caller保持8919448待mapped-base。后续继续正常分支真实meta/typed/VM构造，不以失败分支代替。

新增源码及Q/ane-mmu-producer、ane-mmu-root、avd-communication-init必要现场收于recovery-data/20261211-ane-mmu-root-avd-communication.tar.gz；已通过父输入零重跑。


## 2026-12-11 RTKit映射完整函数与owner、AP配置及AVD zone

假设：实际94d54/94d68映射调用可消费已通过root组件，以原表页分配/填表/权限转换完成两个范围；原生SCTLR/AT缺口保留后，本地明确表页backing输入可支撑可执行函数模型，不当作真实boot完成。并行继续同Bus owner和AP/AVD正常生命周期。

MMU结果：新增59577条原字/独立C通过，实际前缀产arena f8000/240页/used0，94cb0 MRS SCTLR严格Frame保留。新调用段ABI接真实外层寄存器生产结果，原94d54/68分别映射53页flags12d及271页flags11b。两次真实95dc4分配f8000/fc000；首次AT在967e8严格停，完整子表已存在且root entry仍0，该RAM/Frame单独保留。随后明确本地已分配已初始化表页identity backing/PAR其余位0的有限软件输入，原native配置Bus不改。原子表发布root=f8403、middle[0]=fc403，完整16+4096描述符与C一致，used2/critical0/DAIF80，停94d6c，TTBR尚未安装。当前/原生SCTLR/原生AT三个epoch host恢复164084/131296/147700B通过，guest0。

原字oracle会在退出时截断其追加的architecture events；新独立旁路记录先比较事件序列，再恢复目标事件列表，修正最初事件对照错误。所有目标执行在对照前已保存，修正仅回放oracle，没有重跑目标。

owner_native_chain新增332775条/C通过，真实1dc3c→341a0构造1024项spin pool并发布508748=7815a2a0；真实1dd0c→37680产owner78142130、30720B wrapper及1..127索引，停94644 CNTPCT。5087a0/TASKTERMINATOR尚未发布，0alloc/base返回服务，factory/config live栈保持。下一保留native时钟Frame，另开明确软件clock输入分支。

AP driver_config_native新增1019条/47阶段/C通过，从真实8eb316c进入initializeANESoCConfig；空provider属性查询NULL，目标实际写初始字段并停870135c缺PE_state.bootArgs。后继采用已确认实机空boot_args内容和真实PE writer接组件容器，DT属性导入后以新完整方法调用读取新输入；不跳回改旧查询结果。

AVD communication_frames143条/C真实构造IOBuffer基类metadata/context/classes，进入zone_create后缺TPIDR；communication_zone再464条/C实际生产CPU/thread并MSR发布ac15d88。原zone前缀真实preemption1，native all_zones_lock缺失Frame保留；明确冷锁分支CAS取锁后停808a37c缺num_zones。下一库存初始化若需同锁，回preemption0祖先安排，不在持锁现场晚初始化。

本批源码及五个Q目录必要现场收于recovery-data/20261211-ane-mmu-mapping-owner-avd-zone.tar.gz。已通过且输入未变的父链未重跑。路线仍是补真实生产者和跨组件函数；早期MMU/物理布局、VM/zone库存与完整启动继续在整体目标内。

## 2026-12-11 ANE早期物理表到递归映射

假设：目标reset的278..688本身生产运行时所需TCR/TTBR及初始递归页表；以明确冷启动CPU/loader/MMIO输入执行原字，可以在独立同Bus内贯通物理建表和虚拟别名，替代先前运行时组件尚缺的生产链。预期：全部32KiB表缓冲、根/中间/叶表地址和代码/数据映射与独立C一致，MMU使能后的每次访存/取指通过实际表walk。严格保留未知CPU/MMIO现场；PARange、数据物理基址及文件初始化值逐项注明软件输入，结果不注入旧native配置Bus。若当前PC在启用后无有效映射，停在取指边界，不能靠链接VA或Unicorn默认物理访问绕过。

结果：早期MMU新增55224条原字/C通过。三个代码基址0、data delta分别0/10000000/24000000、PARange2/5/4的明确cold输入，均由reset228实际跳94920；32KiB初始与最终表、14输出全部与独立C一致。每次使能后的取指/访存走同Bus表，递归linear=fe0000000/rootview=fe1fc3f80；第四输入code10000000/data20000000在使能后10000500取指缺映射，准确严格停止。MPIDR/SCTLR/MMIO/MMFR0未知现场先保存，再接显式软件值；没有给旧config AT结果。原字oracle两次宿主写页映射修正均消费保存target，目标前缀未重跑。16个当前/严格epoch恢复guest0通过。

已执行固定m1n1原TCR和PTE类，14组新解码及10非法输入检查通过；其TG0/T0SZ/IPS/EPD1输出直接核对早期MMU结果。社区没有提供同一ANE CPU的reset实现，AP侧DART和gfx-ASC UAT不充当该代码。0x4b4选择VA0/4000映射运行镜像两页；任意加载地址下恒等的旧口头假设已由原字和第四输入排除。Claude只用于阶段取舍，不采纳其root/middle不得重叠或任意基址恒等的推断。

并行owner软件clock后继221070条/C通过，原37c7c发布5087a0并返回1dd30，TASKTERMINATOR ID1、127索引真实完成；同Bus真实构造credit1024/dispatch64，factory消费后分别余1023/63。真实registry增长2→10并产80B数组，旧有限表7c301000缺原分配header，停9f7bc，未伪造free。host恢复2043586B/guest0。下一补首次表分配历史。

AP新PE/DT配置29550条/202 phases/C通过，公开boot.h及原bootargs.c编译确认+6c空串；真实PE writer发布组件BootArgs指针，完整PE停缺+60。真实SecureDT/chip-revision及OSData setProperty把归档ane-type导入同provider，然后新完整8eb1904方法到8eb3040，产type100/variantc0/96B表和nameMatching字典。原start/config及原栈保留，仍停802dc28；没有将新方法返回当旧调用返回。开发两次修正480条单独标superseded。

AVD新有序空库存函数组件612条/C通过，回preemption0祖先后走原zone_create_find，实际发布38→39/used1，完整690*c0数组一致、解锁/抢占0。停808a664缺startup_phase，正常IOBuffer/通信ctor未返回；此前native持锁live库存缺口独立保留。源码顺序不需先VM submap，未在持锁现场晚初始化。

上述五个Q目录必要现场已保全到recovery-data/20261211-ane-early-mmu-owner-config-avd-inventory.tar.gz。父输入均0重跑；下一仍推进真实生产链与跨组件运行，整体启动/硬件/SEP/SPTM/TXM等范围保持未完成。


## 2026-12-11 首线程表真实分配与scheduler边界

假设由registry_bootstrap/experiment.json先记：从首线程record清零后的有序祖先，在有限两项表注入前，以目标cold pointer/capacity0执行原登记，让真实allocator生产首表及header，再复用代码推进改变输入后的同链后继。结果新增2504532条原字/Unicorn通过，原有限表221070条结果保持。真实首表d98a0/header4a/capacity8、ID0由原9b468登记；明确reserve组件读实际容量8，再走原+8与9b170，产d9818/capacity16、copy/zero/发布并真实释放旧表。不是满表扫描的自然扩容声明。首分配/增长free两次完整4096B及free-list与独立C一致，allocation/free/base服务0。

改变后的资源/owner/factory链真实登记bootstrap/TASKTERMINATOR/worker ID0/1/2，原header缺口已越过。当前进入semaphore wait，9ac24写wait record、9ac2c写state3；真实9ba40 unlink因bootstrap record缺runnable链接，在9ba6c写0严格停。没有补self-link或给wait返回值；完整前序写和两个live调用栈保留。host恢复2043578B/guest0通过。新增CAS XZR oracle解码修正局部使用，普通原字仍由Unicorn执行。下一补bootstrap scheduler原生产顺序。

必要现场及新输入链保存为recovery-data/20261211-ane-registry-bootstrap.tar.gz，祖先未重跑；pool等代码在新RAM输入下的实际执行计入本次新增2504532条。

## 2026-12-11 同一早期MMU后的RTKit运行时入口

假设：原reset已真实生产的TCR/TTBR和递归表，可以由同一Bus上的94920运行时入口直接消费，原生CPU/物理布局未知仍属于父软件输入边界。预期：以该checkpoint零重放接入口，所有取指/访存沿原表walk，执行参数/全局/运行时MMU生产者；未知loader stack/data、BootArgs或硬件读数先严格停，不导入旧config RAM或identity PAR结果。独立C按实际新增生产的字段/表输出比较，父55224条不重跑。

结果：mmu_runtime_boot主链新增120条原指令/Unicorn通过，零重放恢复父MMU，所有取指/访存沿同Bus原表walk。先保存loader stack、未知SP_EL1及原生patchbay缺口；随后明确栈backing和未修补文件patchbay组件输入。SPSel切换时未知SP_EL1保持不透明，仅允许紧随的原MOV SP,X8真实覆盖，再切回原SP_EL0；独立C核对两个bank和已知位，实际产SP_EL1=eba70，当前停95354 MRS MIDR_EL1。主链没有提供MIDR。十组另列CPU分类函数ABI新增251条，完整8B输出与C一致，8例返回原caller、2例到诊断；这些值不回填主链。四epoch恢复98304B/guest0通过。当前runtime组件显式只支持父code/data delta均0，其他父布局仍由早期MMU结果独立保留。

原字oracle新增banked-SP回调；严格STP缺页时C按8B、Unicorn按16B提交访问请求，内部translation-attempt计数改为诊断字段，不作架构相等条件。全部GPR/SIMD/SP/PC/NZCV、完整RAM和已提交有序写仍比较。目标已先保存，oracle修正只消费缓存目标，父输入未重跑。

并行bootstrap_scheduler新增892条主链原字/C通过，从有限表注入前的有序祖先以9b530组件真实入ready，再由原semaphore wait真实摘链、state3与wait record发布；未伪造self-link或wait返回值。334条独立软件分派诊断单独保留。明确selector组件选priority62的TASKTERMINATOR，实际恢复31GPR/32SIMD/6sysregs，严格停92d60 ERET；native IRQ到达及旧bootstrap context-save尚缺。host恢复2109149B/guest0通过，factory/config调用栈仍活跃。

AP driver_start_context新增3309条/86阶段原字/C通过；真实CPU0/thread writer和MSR发布上下文，原registry锁完成1独占/6共享/7释放，完整CPU/thread/lock与C一致。原live config实际RETAB返回原start的8eb3170；getDeviceMemory(0)在缺provider资源时真实返回NULL，原失败清理续至a169024，缺IOSurface metadata adf6390。完整PE仍缺BootArgs+60；原start尚未返回，原失败调用不回溯改成成功。

AVD communication_zone_phase新增401条/C通过：明确SYSCTL完成尾ABI由8730d08真实写phase15，实际发布IOBuffer zone38及派生vptr，static ctor返回。原正常factory进入真实allocator/expander，严格缺early_random所读guard。随后的communication_zone_entropy新增193803条原字/C通过，以明确首次熵函数ABI提供64B软件seed与唯一nonce，目标实际Args复制/发布、PE熵消费擦除、SHA256/HMAC-DRBG和814fe34 guard写者全部执行，再恢复原消费者。真实两次random选择3数据页/1guard/mask4/VA10000，最终严格停80859e0缺zone_submaps[2]@79d3b50。完整231548B恢复通过；native guard/counter缺口及原活动expander保留，成功frame资源0。软件seed/nonce不是设备采样，原生完整启动顺序仍待接通。

本批五目录现场存入recovery-data/20261211-ane-runtime-scheduler-ap-context-avd-zone.tar.gz：376文件、21508315B原始内容、9728122B压缩包；排除生成so/o/pyc，保留原有资料。已通过且输入未变的祖先均未重跑。整体启动、设备映射、页库存与硬件行为仍属于未完成目标。

同Bus ERET后继：bootstrap_eret复用项目原WorkerState.eret架构实现，独立C确认从原上下文返回9c254/SP78138000/EL1t，随后664条新增原字/Unicorn通过。TASKTERMINATOR实际完成TLS key0并等待50aa20，真实wait record78137f50、state3、ready count2→1/mask2000及完整64个head/节点与C一致；当前9b764 SVC #0严格缺VBAR_EL1，尚未投递。恢复2109173B/guest0通过，原config/factory栈和native ERET/SVC Frame保留；selector上游真实IRQ及旧bootstrap context-save仍缺。现场另存recovery-data/20261211-ane-bootstrap-eret.tar.gz，下一由本镜像实际writer生产VBAR，不能跨Bus复制寄存器。

## 2026-12-11 RTKit运行时消费非零数据物理布局

假设：早期MMU已实际产生的非零data-delta页表可直接支撑同Bus94920运行时，只需将新栈backing与文件patchbay声明放在真实walk产出的PA，而非将VA当PA。预期：恢复两个既有非零父现场、零guest前缀重放，原runtime和CPU分类函数通过原字对照；新独立C三层walk核对栈/patchbay/输出地址，零偏移物理alias保持未初始化，完整父表不变。MIDR原生未知Frame保留，软件CPU分类不回填主链；原已通过零偏移输入不重跑。

结果：data delta10000000/PARange5与24000000/PARange4各运行时120条、CPU函数251条，共742条新增原字/Unicorn通过。raw栈backing及文件patchbay范围由各自实际页表翻译到PA，CPU输出读取也走实际翻译；未翻译物理别名保持缺失。独立C以父32KiB表为输入核对每组11个实际地址，整表不变。主链均停95354 MRS MIDR_EL1，未提供本机MIDR；原已通过父前缀重放0。两组共8epoch host恢复通过，当前各98312B、guest0，source/checkpoint保留code/data布局。

必要现场存入recovery-data/20261211-ane-runtime-relocated.tar.gz，124文件/692773B原始/222497B压缩；旧零偏移输入和父MMU原字均未重跑。

## 2026-12-11 同Bus SVC调度与AP start完整物理资源

假设及每次新增输入在各Q目录experiment.json先记。bootstrap_svc新增758条原字/Unicorn及1次SVC架构/C通过：在分离栈的明确初始化块ABI中运行949fc→94a04，VBAR92800由原ADR/MSR实际生产；恢复原9b764后真实SVC产ESR56000000/ELR9b768/SPSR80000084，FAR保持未知。真实vector保存TASKTERMINATOR全部348B context，scheduler选原priority13 worker d89d0，实际恢复context78076d08后停92d60 ERET。C核对完整context、64个head/3个node及全部worker寄存器，恢复2174709B/guest0通过。此前selector/native初始化与原IRQ缺口仍保留，不将组件块写者视为完整启动。

driver_start_resources新增15578条/289阶段/3913原字绑定及独立C通过。真实五个IOSurface类metadata、listener/锁/thread_call生产后，原失败start由8eb42f8自然返回false，原先NULL查询不回溯改值。复用AVD DT解析/物理descriptor生产代码与独立C，以当前Bus原方法创建全部6项ANE DT资源、withCapacity6/setObject、真实registry属性发布；未搬AVD对象或RAM。首PA500000000/size2000000，数组1834000、index0真实返回descriptor182e000。改变provider输入后另起完整start，实际到map865e3b8读取缺kernel_task@7ad2790；driver+298 store8eb37fc未执行，没有VA结果。原allocator/typed/registration函数ABI及完整PE缺BootArgs+60保持。原有输入guest0，目标先保存、独立C消费保存结果。

两目录必要现场收于recovery-data/20261211-ane-svc-driver-resources.tar.gz，382文件/37932018B原始/26799326B压缩。下一继续同Bus真实worker入口与kernel_task最短生产依赖。

## 2026-12-11 SPTM完整metadata释放函数与kernel_task最短依赖

新增SPTM helper 8c4f0..8c570完整32词。各输入假设先记于Q/sptm-request-continuation/，14新输入共238条原字通过解释器/Unicorn完整Frame、稀疏RAM与有序读写对照，独立C核对真实metadata状态转换：共享6→4、2→0，mask所选独占STLRH清零，kind25/26/54旁路；0→fffe、3→1的异常输入先保留原子副作用再停94a84。缺控制字8c538 Frame在仅补缺失两字节后续8词，经真实RETAB返回。同步release契约、PAC key与内存布局均是明确函数ABI，原native boot/world现场不变，旧案例未重跑；下一连接同RAM真实获取→释放生命周期。

AP map当前kernel_task依赖只做离线最短定位，guest新增0。8059160实际发布kernel_task之前需要footprint policy、max_mem、proc_task_zone与真实分配，80591fc才由kernel_map发布task+28的带PAC map。当前Bus这些字段均缺、无可执行完整native启动祖先，保留865e3b8 map/descriptor/start Frame，停止扩大。现有producer绑定来自research/typed_heap/kernel_task_producer.py，不重扫内核。

上述SPTM执行现场与AP依赖证据收于recovery-data/20261211-sptm-release-ane-vm-dependency.tar.gz，32文件/521344B原始/51023B压缩。SPTM源码在research/sptm_request_continuation/，AP最短依赖说明在driver_start_vm.md。

## 2026-12-11 DART BUSY的真实计时与WFE等待

假设：保留的pre-command BUSY分支可在显式时钟/事件函数ABI下执行目标截止时间计算及等待循环；有限counter样本消费后必须重新缺输入，WFE也必须实际消费明确事件，不能当NOP或自动提供TLB完成。预期：零重放恢复7b1b8严格counter现场，原字生成deadline，经缺frequency/缺event/缺下个counter边界，执行一次不足deadline及一次抵达deadline的真实路径；独立C核对计时/标志，完整RAM不变，原postwrite MMIO分支保持未知。

结果：新增30条已退休原字/C通过。实际父Frame X13=10^9/X14=0/X15=100/X9=1，原caller是100ns的一次poll；首软件时钟方案按2400tick预检被C拒绝，guest执行0，保存其experiment后另用新output提供0/1/2counter和24MHz显式软件频率。原字算deadline2，经过缺frequency、缺WFE事件状态、缺后续counter、未到deadline重新等待四个严格边界；两次明确local event分别消费清0后，原尾部RETAB真实返回7acbc，X0=1。没有TLB命令写入，原postwrite缺readback现场不变。独立C核对截止时间/比较NZCV/poll返回，完整RAM83871B未改；三个epoch恢复counter cursor/event flag/pending与完整RAM，guest0通过。

并行同Bus worker新增4348条/C：真实trampoline/owner slot查到manager，startup signal唤醒bootstrap，worker gate wait后原SVC/vector保存全部348B context；实际scheduler读取旧有限bootstrap+48为0，在94878停，factory未返回。更早真实首线程工厂新1404条/24stage由原allocator分配B0 record d9830与348B context d94e0，9b29c实际写+48；当前9b3a0 CurrentEL未知。首System Thread entry sentinel1的初始context不充当运行中factory快照，旧worker Bus/有序首次selector前Frame/两live栈保留。

同MMU CPU caller从已完成分类器的真实95204返回现场新129条/C通过，显式MIDR610f0300/MPIDR10000与保存ABI匹配，零重放分类器/父链；实际caller返回94a10，原runtime产BSS4b8180/53f50，再停首STNP缺backing。随后按实际walk的22物理片段登记343888B CC backing，新10条真实清首64B，停93588 DC ZVA缺几何/允许执行profile；剩余343824B仍CC。独立C完整核对BSS/物理RAM/stack/寄存器，父页表不变，原native MIDR严格现场不动。

SPTM新7类/326条完成同RAM主区间acquire8c2c8→release8c4f0，真实4→6→4、0→2→0、独占0→2→1→0，竞争保留2→4后诊断。新实际93c60内部caller三类/253条真实外围区间查询第二记录并调用获取/释放，getter外围路径不加引用，kind25保持4，kind8保留真实4→2；当前93e0c DSB ISHST缺完成域。三类caller与七类配对的完整Frame/RAM/有序操作和独立C通过，已通过父案例0重跑；完整入口前驱和native world仍缺。

上述8目录必要现场收于recovery-data/20261211-ane-context-runtime-sptm-caller-dart-wait.tar.gz，204文件/11228228B原始/1216450B压缩，含DART预检0guest记录。下一沿真实首线程采用/异常保存、原BSS DC ZVA、request屏障/TLBI继续，完整native启动不作为本批完成声明。

SPTM同caller屏障后继新增2条原字/C通过：以现有CompletionMemory/OrderedArch完成93e0c DSB ISHST，覆盖已恢复的12次write和1次atomic，不把屏障当NOP。实际93e14首次读594e0 metadata数组base缺8B，严格保留Frame，外围kind8控制字2不变。完整RAM、13条完成库存及read fault host恢复通过，原caller/配对/屏障前缀均未重跑；映射/TLBI尚未执行，下一追真实base writer。现场收于recovery-data/20261211-sptm-request-barrier.tar.gz。


## 2026-12-11 DART poll返回接回原scheduler

假设：7acbc的poll返回1进入实际scheduler失败分支，释放a4a锁并返回0；外层7ab34按原逻辑重试，重新取同一BUSY状态并在已消费完的counter样本处严格停下。预期：不补任何硬件/CPU输入，保留owner及队列状态，完整RAM/Frame/顺序store与独立C一致；目标运行先保存，再对照检查，父30条前缀重放0。

结果：DART新90条原字/C通过，先10条真实scheduler释放a4a锁、返回0，再80条原外层重试/重新取锁/再次读同一pre-command BUSY；7b1b8严格缺已耗尽的counter样本，owner7/queued1/inflight0保留。全部31GPR/SP/PC/NZCV、完整83871B RAM、16顺序store及两个epoch host恢复通过。Unicorn的64位store事件以有符号整数展示，checker按store宽度归一后读取已缓存target，未重放guest；新CPU/MMIO输入0，原postwrite缺状态现场保留。

并行ANE首System Thread采用新3373条原字/Unicorn通过，实际factory返回7c34/D9830，产D94E0 context、registry D9450/cap8/ID0、current/TPIDRRO、ready count1/mask2，独立C完整context/record/64heads通过。显式CurrentEL4/SPSel1 profile，原未知Frame保留；再到7c40严格缺外层configuration receiver。新MMU runtime以显式DCZID4/EL1 allow执行43042条原字含10744次DC ZVA，原字完成完整343888B BSS清零，Unicorn全架构/RAM及独立C通过；原表保持，下一93560缺f8000..4b8000 runtime arena backing。两条主线父前缀重放0。

SPTM只读定位出真实metadata链：88af8早期发布594e0，89428在MMU切换后更新VA alias；887ec/887f8从BootArgs.physBase/memSize产生5bb40/48，metadata按firstAvail/pool2预留而不是87334返回对象。现活动request没有同Bus88770启动祖先，缺BootArgs四字段/workspace/地区表/pool2库存，保留93e14不晚插初始化；新增guest0/C0/RAM改写0。

本批4目录必要现场保存在recovery-data/20261211-ane-adopt-bss-dart-scheduler.tar.gz，140文件/5026048B原始/676568B压缩，排除so/o/pyc；完整启动及跨组件硬件路径继续未完成。


## 2026-12-11 原runtime arena与configuration生产者

假设/预期见两条执行前保存的Q/ane-mmu-runtime-arena/experiment.json与Q/ane-bootstrap-configuration/experiment.json：runtime原caller和Mach-O共同确定arena原始backing，原memset应清零后继续；外层原常量caller应真实分配/构造configuration，保留缺AT输入而不补对象。

结果：runtime新245773条含61438次真实DC ZVA，按240个原PTE可写页补CC raw backing，实际清全部3932160B arena；完整Unicorn架构/RAM/顺序写及独立C全arena/480个页端点通过。页表、stack、BSS未改变，现95978读d9d70 cache guard缺数据。只读局部分析发现其真正writer94af8位于94ac0 CLIDR输入之后，当前guard使用image初值；Mach-O __data relocation0且无dyld fixup，后续明确cold image子分支可按本机页表物化初始四字节，原未知Frame保留。Claude就该来源取舍咨询一次，同意以本Bus/pristine/no-fixup为边界，禁止覆盖运行值及跨Bus。

另一有序System Thread Bus上，实际4278常量caller新2027条经8734/940b4的runtime fallback真实分配2a8B对象D9080，7bc0保存receiver并完整进入1cb34/base构造，发布5085b8；VM对象D8f70发布508718。独立C完整heap4096B/config680B与Unicorn通过，原7c40/factory/stack保留；现967e8 AT S1E1R X8=38000未知，等待本Bus真实MMU/PAR，不能借runtime Bus的页表。两个父guest前缀重放0。

现场收于recovery-data/20261211-ane-runtime-arena-configuration.tar.gz：93文件/3413815B原始/390772B压缩。下一优先让从reset开始的runtime自然产生heap/configuration与首线程，复用上述原字实现而不迁移状态。


## 2026-12-11 同reset主线的DATA与非零缓存几何初始化

执行前假设与输入分别在Q/ane-mmu-runtime-data/experiment.json、Q/ane-mmu-runtime-cache/experiment.json保存：cold/file-image初值使真正guard返回，原copy应生产DATA；随后以明确非零CLIDR及banked CCSIDR运行真实几何初始化，缺bank/CTR仍严格停止，保留原native未知现场。

结果：DATA新1014条(11+28+975)实际返回cache guard并由95a0→936d0 memcpy生产3936B DATA，首写缺backing严格Frame保留后新增3932B CC storage，已有4B image初值保留。三阶段Unicorn全架构/RAM/写序列与独立C全DATA/RAM/Frame通过，原245773条父前缀未重放。

新cache阶段164条(114+50)：显式CLIDR09000004、CCSIDR bank0=fe01a，由原CSSELR写选择bank0；先在95904真实缺bank，再以明确bank继续两次原MRS，生成sets128/ways4/line64，LoC/LoUU1及完整92B缓存几何表，现94ba8严格缺CTR。非零SIMD路径所需8B AND及2S DUP/MOVI/USHL/ADD由局部emitter实现，预编译不支持阶段guest0；Unicorn对比原字的全GPR/SIMD/SP/PC/NZCV/完整RAM/顺序写通过。独立C核对完整结构、原memset最后FP/LR保存位及全RAM；C栈预期修正消费已缓存target/oracle，未重放。host恢复和不同CCSIDR selector缺失/分档检查通过，原CLIDR未知Frame保留。

现场收于recovery-data/20261211-ane-data-cache-geometry.tar.gz：38文件/6633067B原始/292960B压缩。下一在明确CTR输入下让该reset主线沿其原MMU bank自然进入heap/configuration，不把独立constructor Bus的对象或页表移入。


## 2026-12-11 同Bus AT S1E1R/PAR有界实现

执行前假设在Q/ane-mmu-at/experiment.json保存；新input.json和70次target.json API结果先于独立C检查保存。采用Arm原始ASL/PAR/MAIR定义及固定m1n1 DABORT_DFSC，提供translate_s1e1r(bus,arch,va)与精确967e8 adapter。实际MSR bank优先，仅读取传入Bus自己的物理descriptor；缺字节不得解释成有效translation fault，未知reg/未支持regime严格停止。

结果：67个新软件输入和3个adapter调用/C全部通过，guest执行0/父案例重放0。已知invalid L1/2/3产80b/d/f，AF0/HA0产817；成功PA/Attr/SH以及NS UNKNOWN/实现选择按显式ClassicEL1NS输入产生，Device/NC和SCTLR.C0规则来自Arm原文；缺descriptor单字节/未知reg保持MissingInput且不发布新PAR。支持16KiB/T0SZ24/IPS40低VA三级page，block/stage2/MMUoff及扩展features未实现路径严格拒绝。原configuration 967e8等待其自身MMU祖先，完整旧Frame未动。

现场和一手来源收于recovery-data/20261211-ane-same-bus-at-par.tar.gz：17文件/6928907B原始/775280B压缩。该API准备供reset runtime自然进入AT时使用，不移植其他Bus对象、页表或PA返回值。


## 2026-12-11 同reset运行时缓存收尾与VM节点库存

执行前假设见Q/ane-mmu-runtime-cache-tail/experiment.json：明确CTR应让原scalar/cache代码算最小行与容量，再沿本机已有MMU上下文进入运行时库存；新的架构输入和维护指令保持严格停止。

结果：90390条新原字（33+77+90280），父cache前缀重放0、新RAM输入0。明确non-native CTR80040004使原两条MUL W产容量32768B、D/I最小行64B；原MMU-on分支发布50bf08 context，root-view VA fe1fc3f80与架构TTBR0 PA f7f80保持区别，全部32KiB表不变。随后原9db6c/9db70真实串8192个40B节点，head508540，50aae0仍为初始化进行中的1。

三个新stage均通过Unicorn全GPR/SIMD/SP/PC/NZCV/完整RAM/写顺序及独立C完整RAM/Frame检查；最终C建模16429条写事务。真实停94754 CurrentEL缺失；同Bus SPSel由50c→9495c→94964实际产0，未从独立首线程Bus导入。下一实验见Q/ane-mmu-runtime-regions/experiment.json，从该Frame新增明确EL/DAIF软件profile继续原区间登记。

本批现场收于recovery-data/20261211-ane-runtime-cache-tail.tar.gz：20文件/3660027B原始/224428B压缩。


## 2026-12-11 同reset页区间登记与首个L2 block生产

执行前假设见Q/ane-mmu-runtime-regions/experiment.json和Q/ane-mmu-runtime-map/experiment.json：让同Bus原登记链取其已生产节点并进入真正映射调用，新的EL/DAIF须明确软件输入，锁和未知架构操作不得替换成功。

结果：明确CurrentEL4，SPSel沿本机真实写者0；明确resetDAIF3c0经原DAIFSet3/Clr4产2c0。新增1133条runtime原词（8+878+4+243）/独立C完整RAM/Frame及Unicorn全CPU/RAM/顺序写通过；另5条隔离CPU组件原词核准EL/SPSel/DAIF，不导回运行时。原登记取3个40B节点，freehead5084c8，桶0/1/4分别由算法生产，锁归0。历史a5028绑定缺口和guest0旧dlopen缓存诊断保留；修正build先于restore后从原Frame续4条，已执行前缀未重放。

映射后继新增277条（13+81+183）/Unicorn通过，独立C从首段initial RAM核对完整非stack RAM，UC覆盖全部stack与CPU。原调用95e20→9638c→964c8把PAf43c0的无效项0写为600000f0000445，首32MiB L2 block覆盖VA[f0000000,f2000000)→同PA；整个请求256MiB仍在进行，50a548持锁1。真实停96640/D50883F6 TLBI VAALE1IS，未加RAM、PAR或maintenance成功输入，父重放0。

两模块现场收于recovery-data/20261211-ane-runtime-regions-map.tar.gz：45文件/9393607B原始/573177B压缩。下一实验采用明确封闭单PE/uncached软件观察域实现TLBI请求/旧访问完成/DSB和ISB状态，配合真实L2 block walker；人工旧TLB仅属隔离组件，不回填原机器。


## 2026-12-11 同reset block walker、AT与TLBI完成链

执行前假设在Q/ane-mmu-runtime-tlbi/experiment.json保存：明确封闭EL1NS单PE/uncached软件域下，原VAALE1IS请求须在DSB后完成，完整mapper应继续使用自身页表和arena；人工缓存条目仅用于隔离组件，不导入主线。Arm原始寄存器描述已保存在该目录sources/。

结果：新增mmu_block普通权限walker的34输入/C通过；AT新增L2 block路径28调用/C通过，旧67输入未重放。普通read/write/fetch与AT Read的PAN语义分别处理。实际新block的执行访问产生L2 permission/FSC14；主Memory将这类已知fault与不支持模式转换为既有Native只捕KeyError的严格接口，不让异常逃出ctypes回调。

TLBI域隔离组件27个VAALE案例、4个VMALL案例通过C，区分最终L2/L3 leaf与中间walkcache、IS成员、全ASID、在途旧访问和屏障范围。另一个实际反例发现退休ID被新访问复用会误阻塞旧请求；现pending引用期间拒绝复用、完成后允许，新2案例/28次完整状态比较通过，旧31案例未重放。各输入和Python target先于C保存。

同reset实际后继新增47715条（1+23740+6+26+6+23936）/Unicorn全CPU/stack/RAM/写序列与domain通过；独立C从首段initial RAM及真实Frame建模完整资源表caller、剩余block/page、两次95dc4表页分配、4096项初始化和发布，核对完整非stack RAM与4124条有序写。所有阶段只恢复先前Frame，没有父277或更早前缀重放、新RAM0。原AT实际查询自身arena页后发布下级表，f8000/fc000由真实allocator产生；50bf18=2，50aae0=2，50a548锁归0。

资源映射具体范围见mmu_runtime_tlbi.md：完成首256MiB和其余四项；15个VAALE与2个VMALL全由原DSB SY完成。当前95eb4是下一原清映射函数的绑定入口，heap/config尚在后继。原native缺profile的Frame及历史code/AT边界均保留，UC不被称为硬件TLB缓存探测器。

四目录现场收于recovery-data/20261211-ane-block-walk-tlbi.tar.gz：62文件/7728423B原始/586605B压缩；下一实验在Q/ane-mmu-runtime-unmap/保存，只消费本机页表和原调用栈。

## 2026-12-11 同reset清映射、首heap登记与AT严格回调

执行前假设在Q/ane-mmu-runtime-unmap/experiment.json：从原95eb4清映射函数继续真实caller，以本机页表、调用栈和初始化数据进入heap/config；新RAM与架构输入均0。结果新增416个不同绑定原字、实际770条，5段Unicorn全CPU/SIMD/RAM/写序列与独立C完整非stack RAM/26次写通过。原VA0项483→2，新增第18次TLBI由原DSB SY完成；原unmap返回后自然4278→8734→allocator，9f408发布50ae20=50ad40，99f98登记(d8900,1000)。当前936a8是STR而非读取，9a0e4请求清32B尾哨兵，首8B严格缺d98e0 backing；地址与范围来自9f388/9f390实际ADR和Mach-O _rtk_heap，未填成功值。

另修通用AT安装器UnsupportedRegime转既有KeyError-only C回调。初始HPD0输入先使取指walker拒绝，已保存结果作为fetch guard直接消费；改为两个新负输入：保持取指输入、令AT操作数X8越界，以及直接通过Native原CFUNCTYPE回调隔离缺MAIR。实际AT尝试1次/原closure直接调用1次，两者均strict、原PAR/架构Frame/RAM保持，原AT无退休；Native.run只改error/detail诊断字段。完整target先于比较落盘，JSON形状修正消费缓存，旧HPD0及67/28输入未重跑。证据mmu_at_adapter*与Q/ane-mmu-at-adapter/checks.json。

下一实验在Q/ane-mmu-runtime-heap/experiment.json预先记录：仅为目标声明且本机原表可写的4096B _rtk_heap提供明确CC软件存储，真实原指令生产哨兵/空闲链/首配置分配；该输入不冒充设备loader观测，原未知Frame保留。

本批unmap与AT adapter已保存恢复包recovery-data/20261211-ane-unmap-at-adapter.tar.gz，35文件/86141206B原始/2929475B压缩，排除so/o/pyc，原未知Frame与失败输入一并保留。

## 2026-12-11 同reset首个heap区间完成与真实配置分配

执行前假设见Q/ane-mmu-runtime-heap/experiment.json。按目标Mach-O _rtk_heap的d8900/1000/fileoffdc900和本机可写原表，提供4096B明确CC软件backing；新增零字节0，未转移外部对象或Frame。原936a8四次STR完成32B哨兵，原99f98注册尾/9a17c合并与插链、9f300首用返回、9a3c4 malloc均实际执行，配置请求2a8由祖先栈取回；高端split真实产d9638，锁50ac70归0，返回7b84/error0。补三个实际codegap只接保存Frame，父前缀重放0。

四段新增402条（66+39+287+10），Unicorn完整CPU/SIMD/RAM/提交写序列和架构domain通过；独立C从初始GPR/栈及RAM预测全部非stack RAM与23条写，未读取target final作输出。实际free headerd31/footerd30，allocatedheader2b2，首extent数1/总长1000，18次TLBI状态沿用。第三段最初只因host walk计数断言失败，之前的架构/RAM/提交写比较已通过；现保留双方1387/1388，从已保存trace核算原失败CAS分类hook额外probe1。前两段通过oracle直接复用，后续诊断核算guest/C重跑0。

结果PASS_SAME_RESET_HEAP_REGISTRATION_AND_CONFIGURATION_ALLOCATION，原生缺backing父Frame保留；下一实验从同Bus7b84消费本机新配置指针继续构造，不能换成旧独立configuration组件的d9080。

本批现场保存recovery-data/20261211-ane-runtime-heap.tar.gz，26文件/14305796B原始/412609B压缩；代码和既有现场保留，生成so/o/pyc排除。

## 2026-12-11 当前bank的SVC/ERET桥与实际线程分界

静态定位以7c14划分配置/VM与首线程：7c30在7b84构造器内部调用9b200，不能等整个构造器8794返回再接首线程。本机SPSel0在9b6fc→94754进入EL1t/DAIF检查，与旧独立组件SPSel1绕过路径不同；后续真实counter或诊断分支由当前Bus决定。

mmu_runtime_traps.py只复用既有EL1State/WorkerState函数语义，将values/inputs映射到当前bank，在Frame副本与本地bank写集合上先完成检查再提交。明确路由profile独立于MMU/TLBI profile；未知VBAR/SP/返回寄存器及FP bank不补值。新增missing-VBAR host guard保持完整800B Frame、bank/input/events/domain及容器身份，guest0；旧758/664例未重跑。实际SVC/ERET目标字验证仍待该same-reset线程路径到达。README组件总览同步当前边界，详细事实仍以STATE为准。

## 2026-12-11 第二extent登记尾的独立C连接

假设在Q/ane-mmu-runtime-extent/experiment.json：相同边界标签/合并/插链算法应消费当前Bus新高VA extent并链接旧低地址free list。输入为配置模块真实保存的936a8 Frame，新增软件存储已由配置实验按原Normal映射提供；本检查不加RAM、不执行guest。

C复用既有generic heap算法，从本Bus已生产的extent记录找到base2000510000/length80000，预测32B末哨兵清零、header/footer与相邻标记、双向链和累计长度。检查器直接消费新stage原accesses，并在caller9f2e8的原字fetch处截断；14次非stack写及对应完整非stack RAM相同，freehead仍d8900，返回stop9f2e8。范围排除外层解锁与后续method heap。PASS_SAME_RESET_SECOND_EXTENT_REGISTRATION，guest0/父重放0/新输入0；配置前段已通过结果沿用。

## 2026-12-11 同reset callback注册接真实C堆与锁

假设和确切输入见Q/ane-mmu-runtime-callbacks/input.json、heap-input.json：955bc注册函数应读取本Bus真实class4 head-slot，实际分配16B节点并加锁追加。先实现类型过滤及955f4..9563c注册核心，消费保存子调用记录验证两次直接写；此后新增mmu_runtime_callbacks_heap.c桥，复用已实现的allocate/take_lock/drop_lock，替换所有分配结果和子调用写回放。

完整连接从同一初始RAM的heap50ad40自行算出节点d9368，写callback94b8/next0并发布head50ac58。18次有序非stack写（168B）与6348464B完整非stack RAM匹配保存原执行；分配receipt、callee写回放、新RAM、新guest、Unicorn及父前缀重放均0，旧receipt模式未重跑。结果PASS_INDEPENDENT_C_CALLBACK_HEAP_LIFECYCLE；缺backing、首次heap初始化、锁竞争和未知fatal路径保留strict。恢复包20261211-ane-runtime-callbacks.tar.gz含12文件/2369928B原始/204652B压缩，包含两份原target及所需source，排除生成so/o/pyc。

## 2026-12-11 同reset配置/VM、扩展heap与首外设边界

假设和预先保存输入见Q/ane-mmu-runtime-configuration/experiment.json及各admission文件：由实际d9638 receiver继续1cb34/base/VM构造，再沿原83c8 wrapper到首线程前7c14。最终26段新增88117条原指令、3052个新增绑定词通过Unicorn完整CPU/SIMD/RAM/提交写比较；旧PASS段缓存复用、父前缀重放0。真实VM分配d9528；独立C共8项，覆盖680B配置字段、首VM分配、AT、完整新heap递归映射表/页库存及隔离AIDR分支，其他CPU/栈/对象字段由原字Unicorn核对。

原DATA未patch top700000、linker end50c0d0经过真实对齐/VM生产PA510000..700000，对应VA2000510000..2000700000。依两次实际heap caller分别给80000/170000范围明确CC Normal存储，共2031616B；零输入0，未当成实机容量。新递归映射真实初始化4096项/分配两页表、126次维护由原DSB完成。四个真实读取的无重定位__const槽各8B，共32B冷文件输入，只接文件槽本身。

9e2ac原MRS AIDR_EL1未知Frame保留；经一次Claude摘要咨询，新增无默认的--aidr参数，当前已声明non-native CPU/MMU分支显式选0，真实两次读/掩码写da416=da4f6=0。隔离输入0/4/8另执行18条原标量词及6次明确bank MRS，C核对每例完整4KiB RAM；未向主Bus移入另一分支。实际现场后续不再读AIDR，任何下游状态继承此软件profile归属。

最终PC99e68/error1/VA2e0000040，PA501600040，SPea810/LR99db8；原表AttrIdx1/MAIR00为Device。该外设read/modify/write先读的硬件值缺失，7c14尚未到，首线程预备实现未作为本次已执行结果。下一实验Q/ane-runtime-device-register/并行对照目标99d70算法、已有社区寄存器及DT；DT确认地址位于ane,t8132exclave的第一资源，未提供寄存器初值。配置/extent/初始DT分析恢复包20261211-ane-runtime-configuration-extent.tar.gz含107文件/30946376B原始/2128064B压缩，排除so/o/pyc。

## 2026-12-11 首Device配置叶函数的可执行还原

假设及显式软件输入预先保存在Q/ane-mmu-runtime-device/experiment.json：99e68..99ed0的5次32位RMW应保留原掩码、字段宽度、每次独立read与耗尽严格停点。原字直接说明40位域15:8/bit0/19:16、400 bit10及80c OR60000001；Asahi M1 ASC原文固定commit3c033daae1e87ab6effc865653bc8a654d1b8fdc同时记录三个偏移，支持跨代布局推断，未提供T8132初值。原文和许可/取得receipt已保存Q/ane-runtime-device-register/。

新增C以read/write回调运行全叶函数尾，输入31GPR/当前对象字段，缺输入保留先前写；首W9来源增加一次只读witness。两个完整新ABI各27条原词/5读5写，第三个新ABI16条后缺第4读，在99ea8保留三写；共70条。C与Unicorn原字的31GPR、完整有序读写、完整对象和Device观察shadow两页一致，SP/NZCV保留。有限观察序列独立消费，不从前次写推导设备readback；原target及C结果均在比较前保存。PASS_ORIGINAL_ASC_CONFIGURATION_LEAF，父重放/主runtime执行/设备实测输入0。原native 99e68现场未变，软件观察值未注入它；后继CNTFRQ仍缺。

本批恢复包20261211-ane-runtime-device.tar.gz含11文件/147151B原始/14843B压缩，保存显式输入、原/C执行及固定社区原文/许可；配置native现场仍在上一恢复包。

## 2026-12-11 控制类完整分派与计时器生命周期

预先假设/输入见Q/ane-mmu-runtime-device-dispatch/experiment.json与ane-mmu-runtime-timer/experiment.json。99d70的完整23项表、96ba8基类及返回路径已实现C，新增35个有限输入/927条原字，覆盖全部命令/越界、读回字段→改控制→apply→已初始化基类→apply，同对象状态连续保留。C比较有序非stack读写/invoke参数、返回与完整对象/metadata/output/Device观察shadow；9cd18保持外部映射调用，显式软件alias案例未充作native成功。

timer类新增12组/50调用/2018条原字，涵盖94630/99950初始化与command、94644 counter offset、99a9c设时、双向换算及纯虚方法严格边界。48MHz/有限samples连续生产offset1890，counter130返回2020，再以32768Hz完成单位换算；正负溢出、零除数、mode、IRQ mask恢复与counter/frequency缺失均实际执行。C比较全部非stack RAM/有序写、X0/DAIF与硬件输入消费；原counter/IRQ操作复用旧SwitchState语义而非旧状态。mapper、active accounting及panic仍外调；主runtime及旧例重放0。

## 2026-12-11 MMU Device通道与原Native缺输入守卫

已有8个设备目录/24文件和P/notes的26文件没有PA501600040或本地bank40/400/80c寄存器转储；目标资料仅含静态资源映射和panic摘要，不重复采集。新host假设见Q/ane-mmu-runtime-io*/experiment.json。给独立恢复Bus的Device PA明确加普通缓存poison，旧read确实返回它，复现Normal/Device未区分缺陷。

新增mmu_runtime_io按当前原PTE/MAIR路由Device到显式port，Normal/取指走原路径；配置恢复默认安装、快照保存port状态，恢复非空状态必须有factory。先host绑定检查，再连接配置恢复/快照，有限读耗尽、写不改RAM、状态消费位置、无factory严格失败均通过。最后从保留Frame通过实际Native回调尝试99e68一次，普通缓存仍有冲突poison却严格缺Device，退休0；完整800B Frame、全部RAM及架构保持。结果PASS_NATIVE_DEVICE_ROUTER_MISSING_INPUT_GUARD，原启动前缀/持久化主checkpoint未变。

## 2026-12-11 Device故障后续接而不重发前序写

原C叶函数新增按18个访存故障点/RET恢复的API，复用同一算法，GPR可原地复用。预先假设Q/ane-mmu-runtime-device-resume/experiment.json，直接恢复已通过第三例99ea8的原/C各自GPR和RAM，前三次写不重放。新增9条至99ecc，在最后写缺接收处保留新第4写；再2条完成最后写并返回99db8。31GPR、有序剩余访存与全部对象/Device观察shadow相同；完整前缀及主runtime执行0。共享C改动后只用保存原结果比较旧叶函数和dispatcher的C输出，原字0次重跑。结果PASS_DEVICE_FAULT_CONTINUATION。

本批control/timer/Device路由与故障续接现场保存为recovery-data/20261211-ane-control-timer-io.tar.gz，177文件/1269114B原始/187611B压缩，保留新输入、原执行与C结果，排除生成so/o/pyc；相对Q解压。原native缺Device现场仍由configuration恢复包保存。

## 2026-12-11 Device真实C映射器及完整控制调用链

预先假设见Q/ane-mmu-runtime-device-mapper/experiment.json与ane-mmu-runtime-device-chain/experiment.json；输入使用已保存configuration原执行，未重跑guest。首次由原区域描述符拆分34页、分配并初始化2048项页表、生成34叶并完成35个TLBI；2097条原非栈store按STP拆分后对应2100次C写。复用路径自行查询实际PTE/policy，引用508550从1到2并发布返回VA，6写匹配。两条路径各6348464B完整非栈RAM、DAIF/PAR/domain和架构动作均相同，结果PASS_CACHED_DEVICE_MAPPER_FIRST_AND_REUSE。

完整控制C组合从当前99d70 command1输入经真实9cd18 mapper复用映射，不提供alias返回或callee写。dispatcher自己发布96be0 VA与96bec flag，再进apply；7条有序非栈写、6348464B完整非栈RAM、bank/domain及动作匹配原428条缓存执行，严格停99e68缺Device VA2e0000040/PA501600040/4B。结果PASS_CACHED_DEVICE_DISPATCH_REAL_MAPPER_CHAIN；新guest/UC/父重放/Device输入0。内部mapper失败保留准确PC/地址/宽度。描述符耗尽、竞争、跨leaf区间和整L2维护仍有明确边界。

恢复包recovery-data/20261211-ane-device-mapper-chain.tar.gz含12文件/22599249B原始/631664B压缩，保存mapper两份input-target与C结果、整链input-target/C结果及检查；配置原source/stages仍保存在此前configuration恢复包，相对Q解压。

下一实验在Q/ane-mmu-runtime-peripherals/experiment.json预先记录：原未知Device现场不变，由明确CLI声明5个各自独立的软件read32值，写只进有限sink，再续同Bus原caller到实际下一缺项。经一次Claude摘要咨询采用明确软件分支；两执行器各自从相同initial port恢复、独立消费与比较完整事务/位置，避免共享可变游标。频率直到实际MRS缺失后再另行声明，不推断硬件初值。

## 2026-12-11 Timer真实IRQ accounting接通

假设和新函数输入在Q/ane-mmu-runtime-timer-accounting/experiment.json；原字/C新增11组、23调用、3068词通过。946ac的a52d0真实写start、增加count，再执行phase；94700的a57ec重读active/start，以unsigned差累计total，按原顺序发布indicator1、total、start0、indicator0，再接实际phase0。timer使用真实算法完成两个连续区间，total1915→2905、count7→8，DAIF恢复；回绕得到total12/count0。

缺累计字段时准确停a4b90并保留indicator1/start100，counter耗尽保留活动区间；trace关闭/抑制/phase相同实际返回，需要事件则在a4b40→a4880保留严格传输依赖，退出事件前累计20/清start已提交。独立ABI为明确单PE串行对象/有限clock输入，原生active对象和clock仍未知。共享timer C变更后旧50份target仅比较C，旧guest/主runtime均0。结果PASS_ACTIVE_TIMER_ACCOUNTING；恢复包20261211-ane-timer-accounting.tar.gz含122文件/121813B原始/67060B压缩，相对Q解压。

## 2026-12-11 同reset有限外围输入与原初始化调用链

预先假设和输入在Q/ane-mmu-runtime-peripherals/experiment.json；明确CLI五读值a5a50000/13579bde/2468ace0/1/80000002，分别匹配实际40/40/40/400/80c。五次写只进入有限sink；独立C叶消费同一实际初始Frame/对象和独立port，完整事务匹配，普通RAM未改。原caller实际到9739c。新增窗口第一次续跑因先restore再覆盖同路径map.so而命中dlopen旧handle，停同PC/退休0；原Frame/RAM/arch/port完整保留作host诊断，已改先build再restore。后继保留通过rows，避免runner写TARGET_STORED时丢失既有PASS。此诊断不计固件原字。

真实控制器接本机mapper/堆分配130/4/1/40，产d9140/d9120/d9100/d90b8，初始化19个descriptor和FF掩码。原97b0c缺写现场保留后，明确CLI接受原函数37次write-only事务，Device新read0，返回原caller再到94638 CNTFRQ缺失；明确48MHz软件输入后继续实际94358 timer、97784 IRQ回调登记和hash节点生产。最终3097条新原字/十stage中九个有效续接完整Unicorn CPU/SIMD/SP/NZCV/RAM/有序写/bank/domain/port通过，父前缀Native重放0、新RAM0。所有Device事务按PC/VA/PA/width/MAIR核对，两执行器各自从相同initial port独立恢复，不共享游标。

当前97acc/error1缺VA2e0001018→PA501601018的独立read32，47个事务已提交；之前的1018写入不充当readback。7c14未到。原99e68未知Device与94638未知频率Frame都保留，整个后继明确继承non-native输入归属。恢复包20261211-ane-peripheral-continuation.tar.gz含41文件/12331046B原始/960329B压缩，相对Q解压。

## 2026-12-11 控制器构造与编程的真实C连接

Q/ane-mmu-runtime-irq-controller/experiment.json先保存同reset9739c输入，再以真实C mapper及边界标签heap/mutex计算所有分配、字段和buffer；100原非栈store/135规范C写、6348464B完整非栈RAM、bank/domain/Device状态均匹配，严格停97b0c。新37写输入后从保留Frame续C，不重放constructor，按live SP+18读取返回地址，W0=0真实返回9e4f4；全部37写、47事务、完整非栈RAM/架构一致。后继caller到94638前无额外非栈store/arch动作，检查器明确此scope才使用该最终RAM对照。

结果PASS_IRQ_CONTROLLER_CONSTRUCTION_AND_PROGRAMMING，guest/Unicorn/旧例/分配返回服务/callee写回放均0；恢复包20261211-ane-irq-controller.tar.gz含11文件/42440872B原始/1043249B压缩。原未知硬件Frame与未支持命令/竞争路径均按原边界保留。

## 2026-12-11 架构timer、真实IRQ登记与enable整链

Q/ane-mmu-runtime-arch-timer/experiment.json和irq-registration对应experiment先保存新输入。架构timer C从真实94358 receiverDA328读取明确48MHz，真实command3d写+2c/+30，发CNTP_CTL=0与Domain.dsb(sy)，在94498携[D9F70,70000,94600,DA328]进入97784；两次字段写/6348464B非栈RAM/全部事件及调用ABI匹配缓存。另7个新函数ABI/392原词比较单/双IRQ首调用、非整数MHz与缺freq/事件/backing，正常target先保存、再比较C；主guest0。恢复包20261211-ane-arch-timer.tar.gz含20文件/92762B原始/28331B压缩。

97784 C实际解码/归一化IRQ、两次hash lookup，真实heap产16/16/32B分配d9098/d9078/d9050，在bucketd9240插入[key70000,payloadd9098,next0,prevlinkd9240]，返回9449c/W0=0。62原store/69规范C写、6348464B非栈RAM/DAIF/domain/port匹配。登记return-boundary检查的修正只消费已保存C结果，未重跑C或guest。

完整94358 C caller通过定义参数mask F/7接真实登记与976b8 enable；64原store/71规范C写、全部6348464B非栈RAM、bank/domain及7架构事件均匹配四段保存原执行。外层pending-callee status5保留内部read status1，严格PC97acc/VA2e0001018/PA501601018/4B/MAIR00；47事务不变，新增Device供值/写0。结果PASS_IRQ_REGISTRATION_AND_ARCH_TIMER_CHAIN；分配/lookup返回服务、callee写回放、guest/UC/父重放均0。

## 2026-12-11 CNTP控制写值与独立状态读取分界

新架构timer绑定包含94544的CNTP_CTL MRS，而通用bank会将此前CNTP_CTL=0写值用作整寄存器readback。Q/ane-mmu-runtime-timer-read-guard/experiment.json预先声明host实验；在当前same-reset快照复现旧read返回0，再恢复相同bank。结合目标读点及QEMU v9.0.0 target/arm/helper.c的gt_ctl_write只更新低2控制位这一原实现，外围Architecture新增独立读取接口边界；保留已发出MSR记录，MRS准确抛缺输入，不伪造ISTATUS。

host guard保持完整architecture和Device状态、访存0/guest0/父重放0，通过PASS_CNTP_CONTROL_WRITE_IS_NOT_READBACK；旧3097词和已通过C链未重跑。恢复包20261211-ane-irq-registration-timer-chain.tar.gz含14文件/55973575B原始/1484573B压缩，保全登记/完整链input-target、C结果与该host guard，相对Q解压。

## 2026-12-11 同reset IRQ enable独立读值续接

假设：在保留97acc未知读现场后，显式声明独立软件read32=2及随后97ae8的write sink，可完成当前IRQ enable并推进真实timer caller至7c14或下一个严格依赖。该2不从先前1018写值推导。预期新增两个有序Device事务、沿用同Bus堆/对象/架构；若新硬件输入缺失则保存原PC/完整Frame，不补默认值。先保存admission及target，再用独立port运行新段Unicorn和C；旧段不重跑。

结果：同reset新增6个stage、2797条原字通过完整Unicorn CPU/SIMD/SP/NZCV/RAM/有序写/架构bank/domain与独立Device port对照，累计5894词/16stage（含旧0退休绑定诊断）。IRQ enable独立read2后真实返回，clock mux发布DA008=D9D08/DA010=DA328；原mapper把邮箱PA501604000/4000映为VA2e0004000。再明确准入A56E4的单次write11至PA501604100后，真实IRQ登记和分配继续，当前97acc缺新VA2e0000a94→PA501600a94/4B/MAIR00。总端口50事务=6独立read+44write sink；首线程7c14未到，原未知Frame及软件归属均保留。

新C：保留97acc现场续接8词，31GPR/SP/PC/NZCV、IO和6348464B非栈RAM一致，port47→49；fresh read0/2对应返回1/0。clock mux完整八command及时间包装器新增21组ABI/1607词，并接真实timer C，实际两次字段写/完整非栈RAM通过。邮箱command1→98124→真实mapper→IRQ登记/enable完成145原store/159规范C写、两次登记和六次真实heap分配，全部非栈RAM/bank/domain/端口一致，严格停同PA501600a94，callee结果服务/写回放/新guest均0。98480和未走分支已有C实现，尚待后续实际路径验证。

新增三条SIMD绑定首次build在执行前拒绝SHL/CMLT/BSL；补生产codegen后49新例/51原字与Unicorn全部32向量寄存器一致，覆盖别名、符号边界、SHL0/1/31和高64位清零。旧cache/父主线未重跑。首线程C的准备改动只通过静态编译，尚未获得本机7c14目标，不计入已恢复运行链。

恢复包recovery-data/20261211-ane-mailbox-clock-runtime.tar.gz包含125文件/60871986B原始/2498751B压缩，相对Q解压；保留新stage、完整输入/Frame/RAM/架构/端口、C结果和检查结果，排除so/o/pyc。

## 2026-12-11 邮箱IRQ后半初始化续接

假设：在保留当前97acc/PA501600a94未知读现场后，独立声明单次软件read32=0及随后97ae8写sink，可以沿原caller继续余下IRQ登记与同步对象初始化。该0不是先前write/read的推导值，不自动覆盖下一次同地址读取。预期仅增加该次read/write两个事务，真实堆与caller继续，下一未知输入严格保存；每段target先存后比较完整Unicorn状态及独立C，旧前缀不重放。

结果：在实际四个缺读处分别声明0，并接第二邮箱的一次实际mask写后，同reset两个邮箱真实返回9e534和9e544，后继cache controller96c14完成6MiB映射、调谐遍历与回调节点生产。本批新增23290条原指令、12个stage，累计29184条/28stage（保留旧零退休绑定诊断）；完整Unicorn GPR/SIMD/SP/PC/NZCV、全部RAM、有序写、架构bank/domain及独立Device port通过。端口59事务为10个独立读和49个write sink。当前96ec4/error3/D53FF4C0，实际MRS X0,S3_7_C15_C4_6缺值，7c14尚未到达。原未知Device/频率/寄存器现场继续保留。

真实C续接：9a97c信号/post以明确单PE串行profile执行CAS0→1、返回20001；8个新ABI/184原词含竞争严格边界通过，且接上本机DA420/DA500。A3BCC/A3C68/9F4E8回调向量使用真实heap/realloc/copy/free，本机192B/cap12/count1与全部非栈RAM通过；22次新注册2801原词覆盖cap12→22→32、搬移及原地扩容。第二邮箱完整C从stage18自己的初始RAM执行第一信号和实际caller参数生产，再完成两个mapper、三IRQ登记、九heap分配及最终信号；255原store/295规范C写、6348464B完整非栈RAM、14架构动作、bank/domain与port54→59一致，返回9e544/W0=0。新guest/UC/父重放/分配返回服务/callee写回放均0。结果见Q/ane-mmu-runtime-{sync,callback-vector,mailbox-controller,mailbox-lifecycle}/。

另接9ccb0真实deadline生产者与command4，按当前DA248队列、head+10、原vtable+30进行转换，执行真实锁/IRQ记账及恢复。新增19ABI/1664原词通过，旧21ABI和主线guest不重跑；缺counter、输出、锁等保留真实故障PC。结果PASS_CLOCK_DEADLINE_PRODUCER_AND_MUX。

## 2026-12-11 电源计数与调谐声明的冷文件支线

预先缺输入停点为96c64读ECDB0和97284读ECDDC。一次Claude摘要咨询采用“同一来源/映射谓词成立时准入完整记录或section”，保留bootloader/runtime/hardware写者归属，避免逐4B试值。目标证明：ECDB0属于S_REGULAR _rtk_power，文件偏移F0DB0、原值00000000；ECDDC属于S_REGULAR _rtk_tunables ECDD8..ED478/1696B，文件偏移F0DDC、版本FFFFFFFF。两区无重定位，Mach-O无动态fixup命令，同一原16KiB Normal leaf内PA=data_delta+VA，当前Bus没有覆盖写。明确CLI仅增加4B计数字和1696B完整调谐section的只读文件视图，mutable RAM新增0，Frame/arch不变；admission先于原指令执行保存。原生预启动patch值仍缺，旧未知现场保留。版本FFFFFFFF经真实unsigned比较跳过，不改写成0；93440/94330后续计数写者不晚插为初始化。

缓存控制器完整C只用stage24初始RAM及这两个已声明文件范围，执行真实384页mapper、两次97218遍历、955BC/A0224回调和两次真实16/40B堆分配。451规范有序非栈写、6348464B完整非栈RAM、401架构动作、完整架构值和翻译域通过；严格停96ec4/status3/width8/private MRS，无默认寄存器值。五entry公共callback初始化为已实现准备路径，本次实际对象先前已经初始化；Device RMW调谐分支待单独输入。本次C一次，新guest/Unicorn0，结果Q/ane-mmu-runtime-cache-controller/command1-to-private-mrs/checks.json。

本批恢复包recovery-data/20261211-ane-mailbox-tuning-runtime.tar.gz含299文件/139557152B原始/5476427B压缩，相对Q解压，保全28stage、所有新准入、函数ABI与C整链输入/目标/结果，排除生成so/o/pyc。旧包不变；尚未取得本机7c14目标的首线程准备文件不计入本批实现。

## 2026-12-11 私有架构输入与缓存控制器后半链

假设：在保留96EC4原未知MRS现场之后，显式声明单次非native S3_7_C15_C4_6读取值13579BDF2468ACE0，可由原getter实际返回并将低32位保存到本机receiver+34，继续到下一个真实依赖。该值只用于这次读取，不是复位值或此前MSR读回。预期原栈/heap/页表/Device 59事务保持、无新RAM，下一未知架构或Device读取严格停；每次新输入和target先保存，再比较完整Unicorn及独立C。不重跑已通过的28stage，后续读必须再次独立声明。

结果：新增7条原字及完整Unicorn状态通过，原码真实存低32位后停970B0/D53DF700，端口仍59事务。下一假设：对该次S3_5_C15_C7_0另行声明非native读取89ABCDEF01234567，原getter返回后应保存receiver+38并续下一getter，任何Device读值仍严格缺失；此次声明不覆盖未来同寄存器读取。

结果：再18条原字和完整Unicorn状态通过，原caller保存+38、执行零返回getter后停96EFC，缺Device VA2E03A8008/8B，59事务保持。下一实验显式声明该次Device64=0123456789ABCDEF；FiniteASC按原request宽度消费一次，预期原getter计算结果并保存+40，再进入variant getter；其新Device输入仍严格缺失。绑定已定位A5910..A5924五条实际helper词，目标函数真实组合offset51838，variant17才变51C18。

结果：新增12条原字和完整Unicorn状态通过，port59→60，当前95440首次fetch缺绑定。仅增加其实际wrapper窗口95440..95460，已有95344..95430分类代码和TEXT内95430..95440四项跳表保持原字；预期真实MIDR/MPIDR分类后到96F84缺独立Device64。已把后续私有MSR设为显式有限write sink；到真实缺写后再声明，不预先接受。

结果：新46条原字和完整Unicorn状态通过，真实分类/地址生产到96F84读VA2E00D9838/8B，等于当前base+51838，port仍60。下一次明确Device64=4000000000100000，其bit20=1、bit46=0；预期原variant getter按实际分类选择bit20、保存+48，再进入真实spin/setter并严格停在未接受的私有MSR。路线仍是接完整同reset初始化和首线程，不以独立ABI替代主链。

结果：新53条原字/完整Unicorn通过，真实getter选bit20并进spin/setter，当前96EB0/D51FF4C8缺写接口，port60→61。下一实验仅接受当前MSR实际X8源值的有限write sink，无新读/无硬件副作用；预期原setter写shadow+34、真实unlock并返回初始化caller，未来MRS仍必须独立观测。

结果：新1429条原字/完整Unicorn通过，缓存控制器真实返回，后续初始化到94644/D53BE028的首次CNTPCT_EL0缺输入。下一实验声明单次非native counter=100000000；它只作为当前MRS观测，后续每次读独立声明。预期原计时算法返回并继续配置caller，其他world/Device/counter缺口严格停；原未知counter现场保留。

结果：新118条原字/完整Unicorn通过，当前9C3FC首次fetch缺绑定。缓存控制器完整C也已独立返回9E564/W0=0，460顺序非栈写/6348464B RAM/407架构动作及61事务一致，scope排除返回后1853条访问，新guest/UC0。下一步只绑定实际9C3FC..9C49C调度初始化窗口；原_rtk_threads地址4B8000/size0，预期原代码真实设置状态/回调后跳过空描述符工厂循环，返回855C，再续原caller。

结果：新35条原字/完整Unicorn通过，空节路径真实返回855C后停A3988缺绑定。已定位该caller生产另一张DA220的72B/项服务表，随后9B200会构造独立stack800的worker；7C14是后续采用当前栈的System Thread入口，不能称所有线程的第一次创建。下一步绑定A3988/A3AFC及其9644/保护区/虚表跳转helper，预期沿原heap和表初始化推进到下一个真实依赖，不导入旧工厂/已运行context。

结果：新21条原字/完整Unicorn通过，当前9684 literal LDR缺D8890/8B原文件视图。下一实验只准入同UUID的__const该8B slot，复用S_REGULAR/零重定位/同原Normal叶/无覆盖写检查，维持明确unpatched文件profile，不增加mutable RAM；预期9644从原slot取得对象后尾调真实command20，未知状态继续严格停。

结果：新22条原字/完整Unicorn通过，原slot接入后进入command20，当前A56A4缺VA2E0000040/4B独立Device读取，port61保持。下一实验新声明read32=2468ACE1，并接收原99E2C的单次mask-write sink；原caller以X2=0清bit0，预期自行写2468ACE0后返回并继续真实72B表分配。此前同地址读/写不作为此次输入，C直接复用已有dispatcher原算法。

结果：新405条原字/完整Unicorn通过，port61→63，原服务表真实分配72B并初始化，当前9B200缺代码。对应C从stage36初始RAM只加原slot及两笔新Device计划，真实realloc产D8B78、DA218=1/DA220=D8B78，6348472B非栈RAM/41规范写/架构/port一致；精确停实际factory args[CDA94,A3D18,DA1D8,0,800,3E]，50AC29仍1。C首次record -1写高32位错误由原MOV W11零扩展纠正，原guest不重跑。下一步只复用bootstrap_adopt既有窗口和新定位helper代码，保持本机SPSel0/保护区/堆/当前调用栈进入独立worker工厂，无旧constructor或bank输入。路线继续接完整同reset状态生产。

结果：worker工厂真实构造并返回A39F0，再到9C150缺代码；新增3620条原字/完整Unicorn CPU/SIMD/RAM/写序列/架构与port63通过，无新硬件输入或RAM。下一步绑定9C150/9BF84及实际priority/ready helper，使用当前工厂自己产生的字段和标准寄存器写，预期真实priority请求3F后续原A3988 caller，未产生的current/context严格缺失，不把构造输出当运行中保存态。

结果：新增233条原字/完整Unicorn通过，priority真实返回A3A04后到9BC20缺代码。worker factory C697规范写/6348464B非栈RAM通过，实际record D8AC0/context2000583C90，constructor未写TPIDRRO；组合service_table真实调用该C后发布50AB00=D8AC0，739规范写/6348472B RAM/port63通过，5个原架构事件的C钩子正在直接接入算法点。下一步绑定9BC20..9BEF0与9BF28..9BF84，排除9BEF0..9BF28的14个s32相对分发表；command9按原表/lookup执行，预期真实设置worker状态后退出保护区并续原配置caller。

结果：新增263条原字/完整Unicorn通过，A3988实际完整返回，当前outer8584→9C350，LR8588。工厂5架构事件已由C算法点真实MRS/IRQ-disable钩子产生，独立scope与组合分别完整bank/inputs/events/domain通过，未输入target事件列表。下一步只绑定9C350..9C39C和真实锁/释放helper，本次X0=100要求线程registry由cap8/tableD8A30实际预留256项；沿原allocator/copy/free生产新表，不能导入旧独立registry保留结果。

结果：新增635条原字/完整Unicorn通过，原扩容已经发布新表并进入旧表D8A30释放，当前9A4BC缺绑定。该址唯一原字30FFFF17即B9A17C，直接复用已绑定boundary-tag release/coalesce，下一步仅增加这一词。完整A3988 C761规范写/6348472B RAM/20实际架构事件及port63已贯通返回8564；后继reserve scope另用42初始RAM，不读取未来新表输出。

结果：新131条原字/完整Unicorn通过，registry reserve已返回8588，当前9B0E8缺绑定。下一实验绑定9B0E8..9B128、9A890..9A950及调度锁helper，原caller W0=800/W1=1要求2048个32B调度记录；已有库存不足时由原allocator每次分配256B、串8记录，直到足够，绝不预填head/count或分配返回。当前路线仍以同Bus真实配置/堆/线程/调度库存生产为主，原生硬件缺项和非native profile保持分开。

结果：新增139557条原字/完整Unicorn通过，累计175789条/45stage，真实配置constructor/caller返回到7C14/error0，port63保持。记录池实际0→2048、真实malloc256共256次；完整池C scope9B0E8→8594的7426规范write/6348464B非栈RAM/1539架构事件及bank/domain/Device通过，无返回服务。registry reserve256 C亦以42初始RAM完成真实分配/复制/30 DC ZVA/旧表free，298写/6348464B RAM/33架构动作通过。下一实验从该真实7C14 checkpoint进入当前栈System Thread/adopt，保持同Bus worker/registry256/记录池/页表/CPU bank，原生SPSel0与当前DAIF不改；预期生产自己的当前线程或到首次9B764 SVC/准确新缺项，不搬旧SPSel1 constructorcontext，目标先保存再比较。

结果：实际7C14后新增632条原字，保存target后完整Unicorn对照通过，当前9B2E8/error1/detailD4120。该LDR X26所需8B为同UUID的__DATA,__const原文件slot，VA D4120/file D8120，内容70aa0d0000000000指向原_rtk_init_stack DAA70；section S_REGULAR/无重定位。下一实验只将该slot按既有Normal叶/无覆盖写谓词显式准入cold-file分支，不增加mutable RAM、不改SPSel0/DAIF200或stack-size0调用参数；预期原adopt按自己的原栈范围生产当前线程，遇到新架构或内存依赖则保存。原native未观测slot和632词现场保留，先存新target再比较，父45stage不重跑。

结果：D4120的8B cold-file准入后新增658条原字，两个adopt stage累计1290条，完整Unicorn对照通过；父45stage重放0。实际9B2E8 literal取得DAA70并沿原栈采用路径推进，当前94644/error3/D53BE028缺一次新的CNTPCT_EL0观测；旧100000000样本已消费，不复用。原未知slot/计数器Frame均保存，独立C正在按该真实prefix接入，未声称已到SVC。

独立C结果：实际7C14输入及D4120显式文件slot运行共享factory/adopt算法，224规范有序非栈写、6348464B全非栈RAM和10个真实算法点架构动作/完整bank、inputs、events、domain一致。实际thread D8948/context及TPIDRRO 2000572110、DAIF2C0，准确停94644/status103。新guest/UC/旧通过输入重放0。下一实验在该新counter缺失点独立声明一次非native CNTPCT=100000100，使用此前明确48MHz频率；旧100000000样本不复用。预期本机当前线程accounting执行真实时间换算，继续首SVC或下一精确缺项。只增加一次独立观测，RAM/CPU bank/分配返回不补值，原未知counter现场保留，target先存再对照。

结果：新独立CNTPCT=100000100被原94644实际消费，随后新增205条原指令/完整Unicorn CPU、SIMD、栈、RAM、有序写、架构及Device对照通过，adopt累计1495词。当前再次94644/error3/D53BE028，等待另一次独立counter观测；没有把本次值保留为后续读的默认值。本批先将这段实际clock/accounting路径接入C，原未知停点保留，暂不追加下一样本。纯输入续接直接使用同windows既有map.so，未重新编译或重跑通过的stage。

新增C已通过：runtime_thread_accounting_resume94644直接消费该Bus的真实initial Frame/live栈/RAM及一次独立counter，复用原timer/active-accounting实现。6条有序非栈写、6348464B完整非栈RAM、3个成功架构动作和完整bank/inputs/events/domain一致；timestamp100000100、counter position1→2、DAIF280，下一读取准确status103。第一次读取来自A4BA8(event1)的A4CEC调用，LR A4CF0；下一读取来自factory9B5DC释放scheduler锁时946C4的IRQ记账结束，946FC调用/LR94700。C先存后比较，constructor/父链/guest/UC/返回服务/写回放均0。本批保持下一counter未知，结果Q/ane-mmu-runtime-thread/accounting-resume/checks.json。

## 2026-12-11 社区DART8110访问权限与快照隔离

新增AccessSession复用固定m1n1原walker实际叶PTE，按T8110/DART2原码检查RDPROT/WRPROT及跨页首次拒绝，部分subpage语义无原码依据时保持unknown。12次新access/resume与原位掩码独立C对照通过，旧11项重跑0、native Bus写0。一次性权限diff审查发现真实别名问题：pending时保存的ranges/leaves仍与活动会话共享，后续resume会把旧range4096改为20480，使旧cursor与前缀冲突。下一实验仅修报告/snapshot深拷贝并保留旧pending/checkpoint，分别继续原会话和从旧checkpoint独立恢复；预期旧对象完整序列化字节不变，两条路径的顺序/首次拒绝/已检查前缀一致。不重跑原12调用或旧11项，输入/复现/修后结果保存Q/dart-community-access/snapshot-retention。

DART修复结果：修前保留快照恢复错误输出45056B；_report/snapshot/restore深拷贝后，新单一回归的原会话与恢复分支各24576B、叶顺序/结果一致，旧pending/checkpoint全程序列化字节不变。只新增一次access和两次resume，旧12调用/11项执行0；原生Bus写0。结果保存在snapshot-retention/{before-fix,after-fix}/checks.json。

本批恢复包recovery-data/20261211-ane-scheduler-thread-runtime.tar.gz含387文件/248719080B原始/10514184B压缩，相对Q解压。保全外围45stage、当前栈adopt1495词/三stage及所有新增C输入/结果、DART原码依据/权限与快照修前修后；旧包保留，so/o/pyc排除。配置/邮箱/cache/service真实返回，worker/registry256/记录池2048及current/TPIDRRO由同Bus产生；当前94644/LR94700缺下一独立counter，整体系统未完成。

## 2026-12-11 当前栈线程IRQ记账结束与首SVC

假设：在同Bus保留94644/LR94700/DAIF280现场后，独立声明一次非native CNTPCT=100000200，可以由原timer/accounting end消费本次值，完成scheduler锁释放并继续当前栈adopt到首9B764 SVC或下一真实缺项。前一100000100已消耗，不重复提供；频率仍为既有明确48MHz软件输入。预期只追加一次观测，原current D8948/context2000572110、worker/registry256/记录池2048及全部MMU/Device状态沿用本机实际产物，新target先存再做新增原词/独立C对照，父45stage/已通过adopt段不重放。

## 2026-12-11 DART权限到ANE segment消费桥

假设：复用现有OutputHost64的16B段和固定m1n1原walker后，AccessSession可将只有完整允许的r/w范围交付现有ANE TargetSegment消费者，拒绝/缺项/未知路径保持首停点和前缀。新接口保留原IOVA/长度/段字节/来源，PA仅为独立翻译结果；快照恢复不得重复已通过页。先保存新增输入，验证allow/deny/缺字节恢复及高IOVA保持；必要时现有formatter只运行一个新有限软件ABI，不改旧结果、不写native Bus。结果保存Q/dart-ane-segment-access，旧12权限/retention/11翻译不重跑。

结果：100000200消费后新增84条原指令/完整Unicorn通过，adopt累计1579词；94644的下一调用来自LR946A8/SPea7d0，即原9B6DC禁IRQ时的accounting start。下一个实验显式声明有限独立counter观测100000300、100000400、100000500、100000600，四个值逐项绑定原94644/D53BE028；不由前样本生成、不默认延续，耗尽或不同请求严格停。该有限trace与Device有限port采用相同输入原则，避免每次锁切换单独重启工具。预期原禁/恢复IRQ及调度请求推进到首9B764 SVC或新缺项，未消费项保留在同Bus输入中。原native未知现场保留，先存admission/target，再仅检查新增stage；原45stage和已通过adopt不重放。

有限counter结果：只消费100000300(position3→4,len7)，原94644/LR946A8后的122条原指令通过完整Unicorn对照，实际到9B764/error0首SVC，adopt累计1701词。新request续接C通过6条有序非栈写/6348464B RAM/5实际架构动作及完整bank/inputs/events/domain；CurrentEL/SPSel真实读4/0，DAIF280，未消费的100000400/500/600原样保留。此前IRQ-end C亦通过4写/5架构动作，累计+100及start清零。

下一实验：用当前9B764的本机VBAR92800、SP_EL1 EBA70、SP_EL0当前EA7F0和TPIDRRO2000572110，调用已有mmu_runtime_traps的明确EL1t no-routing SVC规则，再执行本机原vector至首严格缺项/ERET。先保存SVC前后与vector target，再以原指令/独立C对照。新增RAM/寄存器值0，不导入旧WorkerState；FPSR/FPCR仍缺，若原vector读到则准确保留此前context写，不补0。新的exception routing ABI独立标为软件profile。

SVC实际结果：既有同Bus架构桥投递到92800/SP EBA70，产生ELR9B768/SPSR80000284/ESR56000000，FAR未知保持。原vector第一条SUB后SP EB728，首STP在92804缺EB728 backing；1条新原指令/完整Unicorn通过。独立C的SVC转换、完整停止Frame、6414000B全部RAM及架构通过，无成功context写。该未知栈现场保留。

下一实验：同UUID Mach-O明确_rtk_irq_stack=EAA70..EBA70/4096B，当前SP_EL1来自本机94960写SP及94964 outgoing-SP原事件。仅在同原writable Normal leaf、无先前Bus字节/写者且segment可写时，显式准入该完整栈区的CC原始storage；不填0/文件内容/CPU bank，不增加其它页。预期从原92804 Frame继续真实context保存至首缺bank/ERET，保留原SVC/首缺栈target，新target先保存后做原词及新C比较。资料不足的FPSR/FPCR继续严格缺失。

原栈续接结果：新增35条原指令/完整Unicorn通过，原vector共36词；独立C从真实92804 Frame继续，37有序写/6418096B全部RAM/完整停止Frame及架构通过，真实context2000572110前280B GPR/SP/ELR/SPSR/CPACR已保存，严格92C20缺FPSR，FPCR尚未读。

下一实验：保留该原native FP未知现场后，显式声明软件FPSR=11、FPCR=01000000（两者独立初始架构状态，非默认0/非设备观测），仅接原92C20/92C24读取，不从constructor或SIMD内容推导。预期原码完成本机0x348 context保存，先在真实92C70保存边界，再同Frame继续原selector/恢复链至92D60 ERET或首新缺项；原未消费3个counter观测继续按有限ledger消费。新增RAM0、不导入旧线程/CPU bank，所有target先存后做新增原词/独立C比较，旧scope不重放。

软件FP分支实际结果：原92C20继续至92C70，再由同Frame执行原selector/context restore至92D60/error0 ERET。新增718条原指令/完整Unicorn通过，vector/schedule累计754词，旧36词只消费缓存。原selector从本机ready/current取得worker context2000583C90，实际恢复ELR9C254/SPSR4/SP_EL0 2000583C80、CPACR300000、FPSR/FPCR0，DAIF2C0，SP EBA70；两个独立counter100000400/500被消费，100000600仍保留。完整context及selector新C正在对照；原native FPSR缺口仍保留。

下一实验：在原92D60已保存Frame上，用既有mmu_runtime_traps.eret规则及此前明确EL1t no-routing ABI执行真实ERET架构交付。输入全来自原selector/context restore产生的bank，新增RAM/寄存器值0；先保存before/after，不运行新worker代码。预期PC9C254/SP2000583C80、SPSel0/DAIF0，全部GPR/SIMD和RAM保持；以新独立C转换比较，不回放旧SVC/selector/context。

最终结果：完整context新C通过20原词/66有序写/新增528B，整个840B对象（此前280B和末32B保留区）及6418096B RAM一致。实际selector/context restore独立C通过167规范非栈读beat/32写/6348464B非栈RAM/26架构动作，完整31GPR/32SIMD/SP/PC/NZCV和bank/inputs/events/domain一致；真实current D8948→worker D8AC0/context2000583C90。counter只消费100000400/500，position4→6，100000600保留。

ERET及独立C结果：原92D60真实交付PC9C254/SP2000583C80/NZCV0/SPSel0/DAIF0，全部GPR/SIMD/bank/inputs/domain/6418096B RAM/Device一致，FAR未知保留。worker指令尚未执行，新增RAM/寄存器输入0；完整SVC链754原词已有Unicorn对照，5个C scope均通过，汇总checks状态PASS_SAME_RESET_FIRST_CONTEXT_SWITCH。原生FP缺失现场与显式软件FP分支分开保留。

DART段交付结果：4次新segment访问/1次恢复、3允许交付/3阻止，原formatter一个新ABI共7原词通过。高IOVA10001fff000/6000及完整16B descriptor和来源原样送至现有TargetSegment，再到原eiln/ane prepare的u32边界；approved页恢复重放0、旧权限/快照/翻译调用0、native Bus写和实际DMA0。新增权限diff一次审查无真实缺陷。

新增恢复包recovery-data/20261211-ane-first-svc-dart-segment.tar.gz含101文件/25711608B原始/2502184B压缩，相对Q解压；先保留0ff30c8及更早包作为父依赖。本包增量保存adopt两段及有限counter输入、新IRQ/request C、全部首SVC/FP/context/selector/ERET现场及C、DART段交付；生成so/o/pyc排除，旧包未覆盖。

下一实验：从实际ERET后9C254 worker入口，使用同Bus当前Frame、2000583C80栈、2000583C90 context和剩余一次counter观测执行原worker。预期其真实startup signal/等待或下一缺项；不导入旧独立worker RAM/CPU bank，不重跑已通过adopt/SVC/selector，先保存新增target再比较。完整启动和硬件状态仍待继续还原。

## 2026-12-12 同reset服务表worker首次执行

实际9C254 ERET后原worker新增159词/完整Unicorn通过，X0=DA1D8/X1=A3D18经trampoline直接进入本机服务表worker；command7中消耗最后一次100000600后，现94644/LR94700/SP2000583B40缺下一counter。原生硬件采样未知，不套旧23C84握手，也不补其状态。

下一实验：在该实际缺counter现场，明确提供八次独立软件观测100000700、100000800、100000900、100001000、100001100、100001200、100001300、100001400，逐项仅绑定94644/D53BE028，耗尽严格停；沿既有48MHz软件profile执行真实command7返回与A3D18循环。预期进入本机empty pending状态转换/等待或新代码依赖，不插入工作项或旧worker RAM。新增target先存，原前缀与旧检查不重跑。

结果：有限trace仅消费100000700(position7→8/15)，新增94原词/Unicorn通过，worker累计253词；原command7真实返回，现A3FC4入口X0=DA1D8/X1=1/X2=21/X3=1，缺函数绑定。下一实验绑定已静态确认无表数据的完整A3FC4..A42C8及原helper窗口，真实调用返回A3F24先保存独立scope；预期按当前服务状态做转换/通知/优先级处理，新的缺输入继续严格保留，不导入目标写。

转换中间结果：第一callback98530实际old1/new21分支返回；第二callback9EC3C沿真实十record发送到A1ECC，当前DA108=0逐次返回80000007，原A229C/A22C0日志及A0224回调注册执行后已真实返回A4084。中途仅补准确原指令窗口，没有新增RAM/设备/架构输入。下一实验从该实际A4084继续转换剩余vector循环至原A3F24返回点，保持已经改变的heap/vector对象和剩余counter ledger；新target先存，仅检查新增词。

转换尾新结果：lookup A10E4实际DA278=0返回80000008，随后A3F80优先级/保护区尾触发原延迟调度；尚未回A3F24，真实9B764 SVC/error3停。当前worker context2000583C90、SP2000583AF0、DAIF80，counter position13/15；100001300/1400两项尚未消费。

下一实验：复用既有明确EL1t no-routing架构规则投递当前第二SVC，原vector先在92C70保存完整worker context，再执行本机selector至92D60。全部输入沿当前Bus，包括前次已保存的System Thread context2000572110；不导入旧独立bootstrap Frame，不新增RAM/寄存器/clock值。预期高优先级System Thread被选中，或准确新缺项；每阶段先存target，再只比较新增词和新C输入。

第二SVC结果：原vector完整保存worker context，selector触发实际timeslice/deadline arm回调9C49C，404新增原词/完整Unicorn通过后严格缺代码。下一实验绑定9C49C/9CB84及同步timer queue9C850..9CA84纯Text与精确helpers，保留9CA84异步IRQ入口未执行；按本机50AC38=2710、DA248空队列/真实DA328 timer对象生产首次enqueue，不填队列/返回值/硬件读值。预期真实设置deadline并继续原selector，或遇到新架构/设备输入严格保存。

Timeslice队列原词续接已到94644的下一独立counter缺项，已有1300/1400两值消费完，position15/15；原完整context和timer queue此前副作用保留。下一实验在此实际故障点声明16个有限软件counter样本100001500至100003000（逐项CLI列出、只绑定94644/D53BE028，无默认延续），沿本机timer queue/架构timer/selector继续到92D60或首新硬件值缺项。C对照按真实准入点续接，不把这批输入倒写成早期原始bank；未知native clock分支仍保留。

第二次selector和原寄存器恢复实际到92D60；vector/selector四段累计1021原词全部Unicorn通过。原ERET及独立C真实返回System Thread PC9B768/SP EA7F0/NZCV8/SPSel0/DAIF280，完整Frame/bank/6418096B RAM/Device一致，没有从旧独立bootstrap恢复CPU。

下一实验：从该真实9B768现场沿原request锁/状态判断/保护区与factory栈退回工厂调用之后7C34（7C30是BL本身）。只使用当前Bus字节、已生产D8948/context2000572110和剩余有限counter；不插入wait返回值/栈内容，不跳过current+2A非零分支。预期真实返回本线程handle或下一缺项；先存target，再比较新增原词/独立C。

下一原业务已静态定位：7C34..7CA4配置初始化→malloc50→GPIO8874..88A8→通用构造2205C..2210C，7CA0写config+140，下一自然边界7CA4。所需父构造/registry/heap原字已有可复用；32734..3273C为默认callback真实代码。SIMD常量B0150..B0170、GPIO字符串B46CE..B46D3和D41B0/D4850/D4E80/D4EB8 vtable是数据，禁止混入代码窗口；若实际读到缺字节，再按同UUID/原mapping/文件或真实writer依据准入。该GPIO阶段尚未运行。

本批最终结果：服务worker4549原词、第二SVC/selector1021原词、System Thread返回148原词，共5718新增原词全部Unicorn通过；另执行一次SVC/一次ERET架构交付。独立C已覆盖真实worker入口/command7、A3FC4整链、10record/12空channel失败/6日志/真实heap节点D8908、8830条件分支、第二context/deadline队列/完整寄存器恢复/ERET，以及9B768→7C34返回。三个服务状态字段均21，worker priority0、request1触发真实中途抢占，原转换函数未伪造A3F24返回。

第二selector新完整C：200有序读/45写、6348464B非栈RAM、38架构动作及完整Frame/bank/inputs/domain一致；真实position15准入16软件counter，初始bank未倒灌未来值。原ERET与C恢复9B768/SP EA7F0/DAIF280；随后新return C53数据访问(37读16写)/4架构动作、全部6418096B RAM/完整Frame一致，实际7C34/X0D8948/SP EA8E0/DAIF200，counter18/31，余13。所有原target在检查前保存，已通过旧case均缓存复用。异步9CA84 IRQ、不同速率9E098和return非普通状态/trace路径保持精确严格边界，完整native启动及硬件输入仍待后续。

恢复包recovery-data/20261212-ane-service-worker-preemption.tar.gz含138文件/69970247B原文件/5170575B压缩，相对Q解压；保存本批全部worker/转换/records/boot callback、第二SVC/deadline/ERET和System Thread返回target/输入准入/原词对照/C输入输出，依赖2d048b3及更早父包。旧包保留，so/o/pyc不入包，构建源随包保留。下一游标7C34，继续GPIO构造与config+140真实发布，不宣称整体完成。

## 2026-12-12 同reset GPIO与CEnvironment资源池

GPIO实际7C34→7CA4新增695原词，完整Unicorn通过；一次整体C复用真实method heap、对象父构造/registry/name setter，89有序非栈读、77写、6348464B非栈RAM及架构/Device一致。真实三次分配产GPIO20006BA6F8并发布config D9638+140，counter保持18/31；无新RAM/寄存器输入或旧祖先重放。

下一实验已从该7CA4现场调用真实CEnvironment1DC20，依照当前配置构造Queue/Mailbox/Resource/Semaphore/Signal/Timer/Task池，成功边界7CAC；只复用旧组件代码窗口和算法，不迁入独立冷池RAM。假设与判据在Q/ane-mmu-runtime-environment/experiment.json，target先保存后比较。

首1000000原词预算现场保存在actual-CEnvironment.json.gz，9A330/error8不是缺输入；Queue/Mailbox/Resource已真实发布，counter18→20/31。原Unicorn首次比较的完整Frame/SIMD/RAM一致，写序列首差异定位9A99C失败CAS的QEMU同值write-hook；原比较器仅处理9BAF8。现在按已绑定CAS原字解码宽度/base/compare并只过滤失败的非提交hook，仍执行原CAS，不改目标写或成功条件。该新前缀修复后重新比较，旧通过scope不重跑；预算续跑保持同Frame/RAM，不回放祖先或增加输入。

该预算前缀修复后完整PASS，过滤4148次非提交CAS hook，4521839次真实翻译尝试与原Unicorn相同。后续累计1752379原词/七段通过，真实构造并发布六池，在Task厂函数创建TASKTERMINATOR时准确停9B764/SVC。一次整体C首跑通过179411非栈读/100185写、3274次实际分配、6348464B非栈RAM及全部架构/Device。377E8处D88A8的8B指针slot按同UUID/无重定位/Normal页的明确unpatched cold-file配置晚准入；31次原有限counter耗尽后，原94644才追加1024项明确软件观测，C初bank不倒灌未来输入，末114/1055。

一次扩展代码的失败绑定先restore/dlopen旧同路径库，编译后仍持旧句柄；该0退休尝试的原文件保留在source.runtime_environment_binding_attempts，排除出有效guest链。恢复最后有效原target后，代码扩展改为先build再首次dlopen，预算/输入续接复用同库。没有重放已通过CPU/RAM状态或删除失败证据。

实际Task厂函数抢占SVC/vector/selector新增978原词及完整SVC/context/selector/ERET C通过，选中thread200056A9A8/context200056A658，ERET到9C254/SP2000686000/X0=50AA08/X1=9DD6C，counter114→118。随后TASKTERMINATOR新增664原词和完整C首跑通过：TLS key0、真实栈上逃逸wait record2000685F50={50AA20,0}、ready摘链和等待SVC均产生；164读/141写/13架构动作、完整Frame/SIMD及6418096B全RAM一致。

Task等待引发的第二次SVC/vector/selector新增981原词及完整新C再通过，context保存103写/2读，selector195非栈读/44写/38架构动作，真实选回D8948/context2000572110。ERET实际到9B768/SP EA710/DAIF280，counter121→125；所有旧SVC/selector案例只读缓存。

从该真实恢复Frame继续，原Task/Environment后半新增1031原词自然返回7CAC，独立C首跑通过116非栈读/75写/11组实际保存栈读取及6348464B非栈RAM、架构/counter/Device和X0/SP/PC/X19..30；两次分配、真实once/注册、TaskPool200068F948与PrintLock200069B2D8发布，W0=20001/SP EA8E0，counter126/1055。私有临时GPR/SIMD/NZCV由原Unicorn完整Frame对照覆盖，C采用文档中的函数ABI。

下一实际ISRManager7CAC→7CC8新增8901原词及一次整体C首跑通过：4实际分配产对象2000684720/库存2000679AA0，初始化4组/128类/768节点并发布5085D8及config+108；283有序非栈读/2595写、6348464B及完整架构/Device一致。本批含GPIO共1765629新增原词，另有两次SVC/两次ERET架构交付；无普通RAM输入、父链重放、分配返回或callee写回放。

恢复包recovery-data/20261212-ane-environment-pools.tar.gz含178文件/71708686B原文件/9228213B压缩，相对Q解压，依赖6f563a2及更早父包；保存GPIO、Environment前后半、两次调度、Task worker和ISR全部原target/准入/原词/新C输入输出及必要构建源。0退休错误绑定证据也保留，so/o/pyc排除；全部旧包和资料保留。

下一实验从真实7CC8继续IPIManager到7CE8：940B4分配50，89D8→28340→323C4，原name B4718、vtable D41F8/D4AB0作数据，config[1B8]选择两组字段后发布5085E0/config+110。已确认纯Text窗口7CC8..7CE8、89D8..8A30、28340..28368，尚未执行。目标仍含后续启动/驱动/硬件及未知native输入，整体未完成。

## 2026-12-12 同reset IPI／RTOS timer与共享通道握手

IPIManager实际7CC8→7CE8新增979原词及整体C通过，3真实分配产2000679A48，config[1B8]=0选择+48=C000/+4C=8000，发布5085E0/config+110。C132有序读/82规范写、6348464B完整非栈RAM及全部架构/Device一致。8A28原STP W9,W8的两个C半写按原PC/地址/字节合并；比较修复复用首次C缓存，没有重跑C。

RTOSTimer实际7CE8→7D5C新增2100原词及整体C首跑通过，6真实分配，config+128=1实际走GPTimer0分支。5087B8发布RTOSTimer2000679930；config+120指向D93A8并发布GPTimer02000679818。285有序读/171写、6348464B完整非栈RAM及全部架构/Device一致；counter130→136，剩919。旧timer50ABI和祖先均未重跑。

下一实验在Q/ane-mmu-runtime-channel-handshake/experiment.json于执行前写明：从本机7D5C按W21=1/config+1B8=0的原分支进入RealChannelTableTarget72F4，发布50BE48..80回调并通过GPIO对象发起握手；预期80CC真实返回或首个精确硬件缺项。原native硬件未知Frame独立保留，不把主机响应或共享地址作CLI输入。

实际四段累计212新增原词、完整Unicorn对比通过。先73B0缺D41E0，再8954缺GPIO写接口，再745C缺D41D8，最终88F4/error1缺GPIO7@PA50188003C的独立读值。两个8B槽按同UUID/__const/S_REGULAR/无重定位/当前Normal映射及无本机覆盖写的明确unpatched cold-file配置，在真实故障点分别准入；间接LDR仅准许绑定原词F9401908@73B0与F9401508@745C。8954真实故障处声明七个有限软件输出接收器，接收原代码对index0,1,2,3,4,5,7的写入8/10440/100/F00000/0/100090/08042006。没有index6写，没有任何读回值或AP成功应答；counter保持136，父重放0。原始target、cold准入和端口前后计划均已保存。整体新C首跑通过43有序非栈读/15写、6348464B完整非栈RAM及全部架构/domain/Device；Device position63→70，两次cold及一次端口计划只在各原故障点准入，未倒灌首输入。

独立GPIO getter88D8/setter8938已实现：18个新明确函数ABI、202条新原词与C全部通过，含9个有效调用、5个越界、4个缺输入；按对象+40读取真实范围，按+48路由32位Device访问。越界准确停892C/898C的291A4调用，缺设备读/写保留88F4/8954；目标Unicorn缺读的未退休LDR寄存器覆盖仅按其指令前值生成单独receipt，复用18份已有C输出对照，未改原target。

已定位同目标AP的握手真实写者ANE_Init@8ECBFA8：8EA1D4C从driver+400分配174h并按40h对齐为180h，8ECCA08..ADC填块；8ECCB78 DSB ST后8ECCB7C..BB4分拆共享设备地址到GPIO0/1并写GPIO7=F7FBDFF9。AP库存+400/+418/+420/+428/+438及VM/IOVM仍待自身producer。一次Claude方案咨询后继续实现这些真实producer；保持当前88F4缺值现场，后续双端连接消费实际producer输出。

本批已通过的IPI/RTOS/GPIO IO/握手前缀原target及C输入输出保存在recovery-data/20261212-ane-ipi-timers-handshake.tar.gz：123文件/25503474B原文件/3263115B压缩，相对Q解压，依赖699b125及更早包；so/o/pyc排除，旧包与资料保留。

AP握手producer有界实现已交付11个新独立ABI/544条有效原词及C对比通过：offset精确匹配、17F→180对齐、跳过busy/短块、空链和零请求均覆盖；constructor与分裂节点的真实typed请求准确停85ECCDC。writer前缀严格停85CBE00日志入口，8ECCA9C以后另列明确interior ABI，实际执行100h memcpy、保留尾8B、DSB ST和GPIO0/1/7三次写；log成功服务0，不声称跨过日志调用。最初两份含log-return sink的诊断目标保留且EXCLUDED，不计入11输入和544词。全部输入为独立软件函数ABI，没有修改当前固件Bus、原AP boot或其库存。

AP恢复包recovery-data/20261212-ane-ap-handshake-producer.tar.gz保存44文件/106071B原文件/62728B压缩，相对Q解压、依赖699b125及更早包，含排除诊断。driver+438的256B配置表已由当前原AP祖先8EB1308/8EB1578产ca9000；+418/+420/+428经8EA7410资源工厂最终8EA7928发布48B记录（+10设备地址/+18descriptor/+20map/+28CPU VA），依赖原IOSurface+350/mapper+358/库存+368。原start仍在更早865E3B8缺kernel_task，+298未产；下一真正连接需要这些producer，不能把DT物理descriptor当作资源记录。

7478主机描述块消费者后缀已恢复为独立runtime_channel_host_reference/result，保留原前缀API/cache布局。7新独立软件ABI合计1537条退休原指令，7次C均首跑通过：实际GPIO1/0取地址、3B73C cached-range映射、字段输出/非空与长度校验、94A8全局发布、count限幅/重叠标量及SIMD复制、3B860解除映射，正常路径至2C964→34A70实际资源获取边界。另含null IPC、额外区过短、缺header+60、缺第三输出写的真实诊断或fault停点；完整声明非栈RAM、有序访存、有限Device流水及pending参数/返回PC一致。主Native仍88F4；没有从AP writer或当前Bus引入RAM，没有ready应答或mapper返回服务。可选区域、IPC/pool、5700/6CD8和最终caller发布仍待后续。

后缀恢复包recovery-data/20261212-ane-channel-host-consumer.tar.gz含25文件/101138B原文件/51056B压缩，相对Q解压，依赖本批源码及699b125/更早包；target均先于C保存，失败的原字harness取指页尝试保留，旧通过scope未重跑。下一实验实现实际2C920资源/锁与后继IPC映射，按原调用接口连接已有池/mapper算法；Native握手仍需AP真实VM/IOVM及资源记录producer后才消费应答。

## 2026-12-12 资源池／IPC及AP共享资源工厂

继续2C920资源获取与IPC初始化，同时恢复AP完整8EA7410工厂；只运行新增路径。AP记录长度的旧静态表述更正为72B：8EA78E4 MOV W2,#0x48，原先把十六进制48写成十进制48B；字段+10/+18/+20/+28定位不变，原生共享VM/IOVM依赖继续保留。

本批结果：新增六组组件共41个明确函数/内部入口ABI、4536条退休原指令，与独立C通过；旧通过输入重跑0次。所有软件ABI与原native状态分开保存。

1. 原935B4 memset及93544零填充：14ABI/714词，短写、64B边界、重叠尾写、1024B长填充均按原PC与8B存储次序执行。显式软件EL1/DCZID分支执行30次DC ZVA；缺写停936A8，缺ZVA动作停93588，保留之前八次真实store。Unicorn对ZVA的首字节重复hook单独保存receipt，只归并精确连续64字节清零形状，比较修复均复用首次C。host可选区域再接两新ABI/729词：真实映射后清65B至34A70，缺8B backing时准确停936A8。

2. AP资源工厂：完整8EA7410..8EA7B0C控制流和prepare3/IOVM/CPU map/清理/发布已实现，8ABI/180词。两明确interior输入真实复制72B记录，四次PAC使用显式函数ABI，8EA7928发布后准确缺collection vptr；真实IOSurface、wrapper metadata和映射依赖未替换。三个原字harness的缺取指初始分类由原BL/PC/LR生成独立receipt，原target保留。

3. IOMallocTypeImpl85ECCDC及kalloc_type_impl_external8027108前端：9ABI/166词，实际读取view+28/zone/stats、TPIDR_EL1/thread+1A0和signed16 CPU索引；显式zone0按view+2C低24位调用8026C54，zone非0到8088EB0。AP constructor/split通过新driver_handshake_alloc组合API同Bus直连该原typed调用，另4ABI/101词通过，保留外层和内层pending；缺flags/zone均准确暂停，allocator成功服务0。原9/11案例未重跑。

4. IPC：真实34A70资源池/递归锁/2F0B0 deferred VM记录、5700全部八descriptor及6CD8四次真实heap分配，4ABI/2646词通过。未增加输入的保留host Bus严格停34664读pool630050。明确新软件pool/registry/deferred-VM/heap fixture真实返回7984/10020000，再执行1995词至32C7C，递归锁变体也返回。三个遗漏纯代码尾从原保存Frame续接，C复用缓存；早期由父返回前准备的caller诊断保留且EXCLUDED。即时映射3B2C4、启用VM2E08C及后继6BE0构造仍是实际边界。

恢复包recovery-data/20261212-ane-ipc-shared-resources.tar.gz保存六组件169文件/589158B原文件/225881B压缩，相对Q解压，依赖4d10199及更早包，含原target、输入、C结果、构建源和诊断receipt，so/o/pyc排除。旧包和五份无关typed_turnstile文件保留。

下一实验：从IPC软件fixture真实32C7C pending参数恢复原formatter及6BE0对象构建，复用已产descriptor/heap/调用栈，不模拟成功返回。原native仍88F4等待AP真实共享资源及GPIO应答；原AP仍865E3B8缺kernel_task/VM/IOVM，完整启动与硬件目标继续未完成。

## 2026-12-12 共享通道同Bus组合与AP真实allocator／映射依赖

本批25个新ABI/续段、8906条退休原指令与独立C通过；原target均先保存。继续采用软件函数/内部入口ABI，原native88F4和AP865E3B8状态保留。

host7478→cached map/clear65→2C920→7984→八descriptor→32C7C formatter→6BE0 constructor已真正同Bus连接。五新组合输入6447词，其中完整新增链4150词至11898读508760缺资源池global；另四输入覆盖缺pool34664、enabled VM真实2E08C、immediate原literal缺读2CB60与实际3B2C4调用。完整非栈RAM、有序访存、Device、架构/DAIF、真实pending参数及效应计数一致。

连续调用发现并修复两处真实实现错误：7574 CSEL HI应取max(stub,header长度)，原host C写min；2CB60必须先读取B0348/8B，2CB78写实际private SP+20，3B2C4的X3指向该属性且mask15。未提供literal的原新输入停2CB60，明确primary literal新输入到真实3B2C4且四实参一致。三份修前C结果完整保留为EXCLUDED，修后仅重跑受影响的三份新C；原字与旧通过ABI均未重放。比较器r/w拼写修复仅使用缓存。

对象组件另从保存32C7C现场恢复4新ABI/1913词：真实名称格式化、registry登记/节点与calloc三次真实堆分配、96B清零，停11898缺508760。原parent name不足分支严格停9FCC0读620080；已格式化但无registry输入分支停BC64读50858C。新软件parent名称/空registry/hooks及primary const/slot均在输入中明确，不作为原native库存。

AP端allocator依赖3新续段/35词：真实8026C54入口准确缺heap hash7A93B24/2B，8088EB0真实读TPIDR后缺thread preemption；单独显式thread字段分支执行抢占0→1后准确缺zone cache+40。新增driver_handshake_allocator API把AP constructor/split→typed→allocator同Bus直接连接，另2新连续ABI/101词通过，保留三层pending和聚合效应计数；无分配成功服务。

资源工厂／IOVM helper新11ABI/410词：按公开XNU kdebug/IODMACommand源码与目标字恢复8EA7B0C完整映射控制流；实际84197D8读取TPIDR/thread与trace gate，disabled分支返回，enabled停841A554。factory现真实越过trace后缺ACBA178类元数据；post-stock明确ABI真实执行descriptor叶方法使+40由8042→8043，再缺command vptr。其余prepare/gen/retry分支为严格C绑定、尚无本批原执行成功证据；没有产生IOVA。

本批恢复包recovery-data/20261212-ane-connected-channel-allocators.tar.gz含115文件/834423B原文件/298115B压缩，相对Q解压，依赖d364c25及更早包；五组件输入/原target/C/诊断/构建源保留，so/o/pyc排除。旧资料/包及无关typed_turnstile文件保留。

下一实验方案咨询Claude一次（仅事实摘要，无工具/读仓库/写代码）：选择在新的有序实验祖先执行已有ResourcePool producer，再接host→对象consumer。必须同一heap/registry/Bus、508760由真实构造分配/写入、先于consumer及锁/expander活动；禁止搬另一Bus成品或在11898现场晚插初始化。保留当前严格缺global现场，以越过11898的原字/C比较为判据，继续八组及最终caller；native AP/BootArgs硬件输入边界继续独立。

## 2026-12-12 三池真实前驱、对象生命周期与释放

新的有序软件祖先在1DC84进入原1DEDC：先实际构造ResourcePool、取两个mutex并由33098安装registry hooks，再自然返回1DC8C构造SemaphorePool/SignalPool。原词44574条，78次真实分配，6593有序非栈beats/21260B RAM及Device/DAIF/架构与独立C首跑一致。初始三global为0，旧630000等手工mapper池RAM已移除；同一个4000-byte method/runtime heap计算所有分配。早先Sem/Signal独立输入22048词另存，不替代完整三池祖先。

真实producer输出接新7478显式函数ABI，4336新原词到首次11898；从该完整Frame续接533词，实际取得三Semaphore、Signal32→31，基类返回6AE0并写派生vptr/回调/context，严格11BE8缺508710。新增initialized C API从producer最初RAM执行真实三池，再直接在同Bus进入host；49443缓存原词、7516有序beats、全部21260B RAM、15架构动作、Device及严格缺项首跑一致。两个软件函数ABI之间的CPU交接明确声明，不作为连续原生启动；原词前缀重跑0。

508710经实际writer绑定为buffer最小对齐粒度，非页大小。2B86C→3B590→9595C→2B874读取明确unpatched冷DATA D9D7C并真实发布8，3新ABI/28词C通过，未知live DATA分支停95960、缺目标存储分支停2B874。该publication是VM构造内部片段，未冒称VM ctor已返回。后续3C03C callback前驱另2新ABI/34词C通过：7314调用片段实际传X0..X6，八字段含XZR，八写完整发布；partial目标缺50BE60时严格停3C04C并保留五次已提交写。7B24原B93BEC，objects已接真实calloc；61D0非空分支仍保留95974的真实依赖。

93B4C分类/释放/相邻合并新增3ABI/686原词C通过。初始normal返回误判已按9B988→A51D0修成0；scratch暴露共享heap.release_block中的C回调求值顺序未规定，已按9A1C8/9A1F0先读、9A318后读修到共同算法。失败C原样保留EXCLUDED，只重跑受影响C，raw未重放。新count0 host ABI3186词/C完整执行71EC/71F4实际释放和最终GPIO，返回900000/X0=600000；701有序beats/21260B RAM/3架构动作/13 Device一致。该分支不代替八组对象构造成功。

AP新增metaclass身份/生产/消费6ABI/185词C通过：ACBA178为OSValueObject<H11ANESharedMemorySurfaceParms>动态类对象，原PACDA8F088BC/STR8F088C0生成vptr，实际wrapper消费并进入typed allocator；完整base仍依赖ExpansionData zone，实例依赖GetOSValueObjectKTV zone，均严格802711C。source记录S_ZEROFILL/BSS、init/GOT/const/cstring与loader fixup边界，无metaclass base或allocator成功服务。原AP865E3B8及native88F4保留。

下一实验把alignment与callback真实publication作为新的前置函数ABI放在三池之前；只在读写集合不相交时复用已保存原词阶段，C从新的最初Bus真实依次执行，继续row buffer与Task消费者。所有新scope输入/原target先保存，旧已过输入不重跑。


前置alignment接入后，新组合49614保全词/7552 beats/21272B/15架构动作首C通过，推进3C098缺callback表。成功读集证明新增12B输入与旧pool/host已退休成功读无交集，writer私有16B spill均在旧prefix首次读取前由原store覆盖；旧原词阶段未重跑。首次159词suffix遇UC取指/数据scratch页缺映射的harness异常，保留后修严格Bus scratch映射再执行该失败新scope；C只执行一次。

callback组合修正为目标自然顺序alignment→三池→7314/3C03C→host7478，而非把callback安装提前到CEnvironment三池之前。新API缓存原阶段49883词、7610有序beats/21336B/15架构动作、全部Device/DAIF首C一致。callback阶段只应用它自身八个真实store，不复制其target所含旧pool RAM；pool/host成功读集输入独立性证明分别保留。实际7B24→93BEC计算分配并填写buffer对象后，首共享record写3C0EC缺10020808/8B：原函数ABI仅声明10020000起800B descriptor区，payload从10020800起，尚无backing。真实停止现场完整保全，未加入共享映射返回。


最后另列64B首record rawCC软件ABI：只在新最初输入声明未初始化可写存储，保持原3C0EC无backing现场。新增15原词真实执行3C0EC双字段清零与3C0F0 mode=3，进入61D0→95978严格缺D9D70/4B。完整新C从初始Bus实际依次执行alignment/三池/callback/host，49898保全词/7614有序beats/21400B/15架构动作、Device及严格缺项首跑一致。已退休prefix的输入独立性证明保留，旧原词未重跑；没有cache guard、maintenance成功或原生共享映射输入。本批停止新增软件输入，后续回到真实AP/VM共享资源producer与cache状态写入者。

恢复包recovery-data/20261212-ane-channel-producers-lifecycle.tar.gz保存8个组件目录157文件/4282835B原文件/1227712B压缩，相对Q解压，依赖fd5e25d及更早恢复包。包括两个独立pool初始ABI、各分段与完整target、所有新C/初错与修复版本、输入独立性证明和代码窗口；排除so/o/pyc，保留旧资料与五个无关typed_turnstile文件。目标完整启动/硬件/AP/SEP依旧未完成。


## 2026-12-12 live cache、TaskPool options、AP释放与UPL错误完成

本批四个独立方向共30新ABI、2143退休原词与独立C通过；原target先保存，旧通过祖先未重跑。原native88F4、AP865E3B8和VM启动缺口保留。

cache：94AC0真实读CLIDR，94AF8写D9D70，再读选定CCSIDR/CTR生产几何/阈值；5ABI/821词。真实95974行维护及93060 set/way均执行，缺CLIDR/CCSIDR/DC时严格停点。此显式软件profile生产D9D7C=64，而旧有序channel祖先冷DATA生产alignment8，旧消费者缓存不能跨此变化原样复用。没有给旧consumer补guard或payload；原生寄存器值仍未知。见mmu_runtime_channel_cache_state.md。

TaskPool：使用保留同reset environment-return的真实pool200068F948，38268→383A0两新ABI/688词、完整Unicorn与C通过；真实出槽/对齐分配产record2000688150、stack2000682F70/1800，生成三项options并准确停9B224/LR38644。全部6348464B非栈RAM、123有序beats及架构/逃逸栈参数一致；名称保留分支返回0。现有9B200为空options入口，不能直接替代；未发布新线程，也没有迁移TaskPool到有限channel Bus。

AP DeviceMemoryManager：12新ABI/403词/C，孤立释放返回0，offset不存在返回FFFFFFFF，相邻前/后/双向合并真实改链/范围后进入typed-free。explicit zero-zone进入808C2DC，非零zone到808D6F4缺79D69B0；outer typed producer仍8026C78缺7A93B24。缺取指绑定初诊64词单独保留，正确绑定另存；原constructor/split和已通过typed输入未重跑。见driver_shared_allocator.md。

VM/VFS/UPL：唯一panic字符串与LC_FUNCTION_STARTS把cluster_iodone定位818F320..818F9B4；对照公开XNU vfs_cluster.c及vm_pageout.c恢复实际818F780错误完成片段。11新ABI/231原词+C首跑通过：upl+50的context+10被最新错误覆盖，实际区分页入、缓存、ENXIO、swap和物理commit；real buf flags/error/resid写入后到真实buf_biodone。全部声明RAM、有序访存、callee参数/返回PC及严格停点一致；C按片段ABI比较，原target另存完整Frame。未提供成功VM/allocator/buffer callee；success/no-buf caller回边818F53C严格保留。见research/vm_upl_lifetime/error_completion.md。

恢复包recovery-data/20261212-cache-task-upl-producers.tar.gz保存4目录113文件/9268449B原文件/1083348B压缩，相对Q解压，依赖3fd4120及更早包，排除so/o/pyc。保留旧包、原暂停状态及无关typed_turnstile文件。下一实验连接真实9B224 options，或在新cache输入下执行受影响的alignment/consumer；完整目标继续未完成。


## 2026-12-12 option-aware线程、live cache组合与UPL abort页状态

并行恢复真实9B224工厂、cache producer有序前驱、heap hash writer和UPL abort，旧通过前缀不重跑，原native88F4/AP865E3B8及VM启动停点保留。

9B224：从原TaskPool实际options完整Frame消费0A/0B/0D，4383新词+Unicorn/C通过，真实3次分配产thread200056A518、context及registry，返回原caller38644；counter126→128，1139有序非栈beats/6348464B RAM与全部架构状态一致，无新硬件输入/成功返回服务。其他未执行options/失败cleanup严格保留。

cache有序组合：原94AC0生产者→alignment→44574词三池→callbacks→host/objects在同初始Bus C实际执行，437新原词、50107累计保全词/7644有序beats/21536B/21架构动作首次C一致。成功读/栈/Device/架构输入独立性证明允许复用其余前缀。实际guard1/capacity64/line64、alignment64使first-record64走whole-cache，停93068 DMB SY缺明确接收器。没有payload扩容。target-ordered-frame.json.gz更正初始聚合Frame元数据，仅消费已保存结果。

heap hash：真实writer872FAAC位于872F9C4，启动由ZALLOC rankMIDDLE调用，先于它的是rank2 kalloc_init。7新ABI/164词+C覆盖父kh_zstart/permanent TPIDR/空随机cache的严格依赖，以及两组明确post-early_random函数ABI：真实计算C003/4001，发布view链再由同Bus实际kalloc读取，下一8026C7C缺kh_zstart。原生父heap、permanent库存、熵与range配置继续待产，未把raw零hash当作live值。

UPL：cluster_iodone错误写入→实际upl_abort_range入口已同Bus连接，wired/no-DUMP真实尾转commit200，其余到真实delayed-work依赖。另恢复18个内部页入口ABI，执行absent restart/unavailable/error优先级、clustered-needed/free、normal laundry/blocked/reference/queue、busy/waiter与工作入队；到下一页边界或实际811097C/8047C54/缺页库存。总24新ABI/953新原词、累计1048保全词与独立C通过，95条caller前缀以输入独立性复用。比较全部非私有RAM、有序访存、真实callee参数/严格停点和offset/work/count。C不读取raw最终RAM；页/工作区是明确内部ABI，原native库存未回填。

UPL首次比较发现同一缺empty写指令触发两次Unicorn write/unmapped hook，原target和首C保留；只对相同PC/地址/宽度、无退休间隔的重复hook出receipt，修比较后全部缓存复用。尾B的pending PC按实际末条原字绑定，通用helper的LR-4原记录保留。执行器仅新增initial_nzcv/initial_q可选参数，实际suffix恢复原GPR/SP/NZCV/SIMD，未指定时行为不变。成功allocator/VM/wakeup服务为0。


从38644续TaskPool原caller再634退休原词及1次未退休SVC fetch，Unicorn与独立C通过：record2000688150的+48/+50真实写入thread200056A518与registry ID3；priority1→47，旧ready摘除/新队列插入、bitmap/count更新，counter128→133。全部6348464B非栈RAM、123有序beats及架构一致。当前9B764 SVC D4000001严格暂停，尚未semaphore post/返回；下一步接既有SVC/context/selector，原生硬件未知不回填。

本批五方向新增6571退休原词与独立C通过；旧prefix执行0次，未退休SVC另列。恢复包recovery-data/20261212-thread-options-cache-upl-abort.tar.gz保存5目录138文件/13306259B原文件/1699796B压缩，相对Q解压，依赖9bc9b22及更早包，排除so/o/pyc；原target、输入、C与必要失败诊断保留。五份无关typed_turnstile文件未纳入本批。完整系统、原native硬件/AP/SEP目标继续未完成。


## 2026-12-12 缓存维护返回、UPL收尾与delayed-work

有限缓存域复用现有software CLIDR/CCSIDR/CTR与已验证请求契约，逐项按原PC/operand/顺序接收DMB→CLIDR→CSSELR→ISB→CCSIDR→DC CSW(0)→CSSELR→DSB。新59保全原词，50166累计词/7646有序beats/21536B/29架构动作首C一致；旧50107词重跑0。首record维护真实返回并进下一record，3C0EC缺10020848/8B；没有payload扩容或新硬件观察，没有声明物理cache效果。旧缺DMB、完全缺payload与native88F4保持。

UPL尾：19内部ABI/531新退休词与C首跑一致，恢复device/lite完整bitmap字、packed/indexed memq占用与empty/notify/vector、activity递减及真实collapse/unlock/wakeup参数。旧单页组合缺class2-pageable处保留；两组另列明确既有pageability软件ABI，31词前缀各以成功读输入独立性复用，新增79原词/C通过。实际从overwrite页清busy→单页循环结束→packed queue为空→empty=1→activity递减→80E8418；多页原8100048保持严格。总21ABI/610新原词，原始Frame/全部RAM/有序访存/pending保留，无native页库存或成功VM服务。

vm_page_do_delayed_work：从此前真实mask308 work record入实际811097C，缺TPIDR81109B0；另明确post-lock record ABI共19输入/330保全词/328退休词+C，恢复原wire/unwire/free/queue优先级和reference/busy/waiter。七例到8110A10单record边界，activate/唤醒/缺page array等保持真实callee或fault；不声称已取得queue锁。

同Bus连接另由abort_delayed API实际执行页错误策略→工作入队→final-page flush→完整delayed-work callee。复用73caller词、只新增13退休词/一次未退休MRS fetch，C从初始输入实际执行所有前驱，完整非私有RAM/有序访问首C一致，新增输入0，停81109B0/D538D093。最初误选fetch-unmapped的before-Frame（仍在caller BL），失败suffix与正确首C保留；正确callee-frame另名运行新13词，C及caller没有重跑。数据fault则仍用fault前Frame，按停点类别处理。


TaskPool同Bus三轮实际调度：从已存9B764开始，继承原bank/ready/1055有限counter；三次SVC分别保存当前线程、真实selector选择及ERET。新Task在38738初始化六对accounting后实际wait，System Thread恢复并从38994→9A97C真实post；新Task重新入ready47、清wait pointer/mode0，再恢复wait epilogue并尾转原callback11F2C。9个普通段共6260新退休原词/完整Unicorn、6次架构转换及15段独立C通过，counter133→173，新增RAM/硬件观察/成功callee服务/旧前缀重跑均0。TaskPool record2000688150仍指thread200056A518/ID3，semaphore200069C2B8=0、ready count3。System Thread post在ELR9B768被抢占、外层38268未返回7CAC；独立ABI opaque为既有pool，后续callback需要真实channel输入。见research/ane_ap_notify/mmu_runtime_channel_task_schedule.md及Q/ane-channel-task-schedule。首次C把current-ID读取归属为9C194而非真实9C190，原错误诊断保留，修正后复用全部原target。

恢复包recovery-data/20261212-task-schedule-upl-finish.tar.gz保存4目录205文件/28954231B原文件/3530260B压缩，相对Q解压，依赖9d07d40及更早包；包含新输入、原字/target、C、失败诊断和可恢复Bus，排除so/o/pyc。只纳入本批19个实现/文档/检查文件及状态，保留5份无关typed_turnstile。完整系统目标继续未完成。


## 2026-12-12 真实channel worker与UPL collapse/unlock/return

上一轮6d96c15已推送，本轮为progress：继续目标生产者与跨组件可执行连接，保留原生BootArgs/AP/SEP停点。

UPL object collapse：原80E8418入口及明确锁持有内部ABI共31scope/1052fetch/1046退休词，独立C匹配完整非私有RAM与访问/pending。真实父ABI12新退休词停80E8448缺ABE9DB0，counter-only进一步缺kernel_object；明确NULL-shadow才真实返回81004F4。bypass实际更新shadow/offset/copy/refcount，空collapse与pager字段迁移已实现，后者15有序非私有store；resident/压缩器/锁/zone依赖保持strict。原字和C首错寄存器X22=0被错误代为全局基址的诊断保留，仅该C改正，已通过输入和全部原字未重跑。见object_collapse.md。

object unlock：真实802E72C lck_rw_done与一/两次caller解锁7ABI/275新退休词，完整组合C首跑通过。原CC lock先CCCCCCCC→CCCCCCCB再停802E840 TPIDR；明确software shared2→1与exclusive/shared两对象返回810050C。wakeup/WFE/panic真实pending。一次尚未完成的新wakeup suffix因目的取指harness异常重复38词，诊断保留，旧通过例与caller重跑0。见object_unlock.md。

root补UPL收尾810050C..810065C：15明确ABI/197退休原词与C通过，真实CASL mutex、vector empty/循环交付、context owner清零→zfree和0/5返回均已实现；thread/持锁库存作为明确内部ABI输入。Unicorn默认CPU首次LSE异常后给通用original添加可选unicorn_cpu_model（默认不变），新oracle显式MAX。MAX失败CASL会写回原值；初C遗漏该事务，两份失败C保留，修正后只重算两例，另外13例C与全部原字缓存复用。profile0原CAS PC strict，无新native CPU/线程/成功callee服务。见abort_return.md。

root同Bus组合：abort_cleanup从相同初始ABI执行occupancy/activity→真实object unlock(s)→UPL mutex，两个明确software lock输入新增8退休词，旧57/117词不重跑，首次整体C通过。collapse_cleanup进一步从81000F0实际页状态→empty/activity→完整collapse→rwlock→UPL cleanup；原pageability ABI不变时复用101词精确停counter；单列NULL-shadow/counter storage/shared-lock2 ABI以每次旧成功读相同证明复用121词，新增43退休词/C首跑通过。实际collapse返回81004F4、rwlock2→1，末81005B8缺SP+20保存thread。新C不读取原target完成RAM或伪造callee返回，全部非私有RAM/有序访存/strict一致，caller前缀执行0。

恢复包recovery-data/20261212-upl-collapse-unlock-cleanup.tar.gz保存3目录221文件/270150B原文件/148337B压缩，相对Q解压、依赖6d96c15及更早包；保留初始失败与输入/原target/C，排除so/o/pyc。五份无关typed_turnstile保持原样；ANE worker仍由其Agent完成本次新原字oracle后另行归档。

真实channel分支：同reset88F4保存主线不变，在其当前Bus上用明确方法ABI执行940B4 allocation→11840 base ctor→11BA4 optional setter→11D3C tag70/priority20，实际构造channel2000679710、row2000679650和四项pool semaphore字段；SignalPool3751C为容量预约，不是对象指针。真实TaskPool38268传11F2C callback与新channel opaque，9B224/38644/三轮SVC/selector/ERET/wait-post后，worker38088从当前thread200056A518扫描实际record2000688150并读+60取回同对象。14980新原词/18个完整Unicorn scope、23C scope（含6次异常转换）及3900有序非栈访问通过，完整适用RAM/架构/Device一致；没有新增RAM、native硬件值、成功callee或跨Bus输出搬运。严格27D88待ISR登记，实参[2000684720,70,12458,2000679710,0,0]、return11FA0；原88F4/AP/共享payload缺口保留。初始A00CC代码窗缺口保留，只执行新strcmp continuation，旧成功prefix未重跑。见mmu_runtime_channel_worker.md和Q/ane-channel-worker。

恢复包recovery-data/20261212-ane-channel-worker.tar.gz保存1目录104文件/44846740B原文件/5493625B压缩，相对Q解压、依赖982b199及更早包，排除so/o/pyc，含主线暂停Frame、所有新scope和连接字段。当前另一个Agent正从27D88现成Frame恢复登记函数，本提交先保全已通过的worker。


## 2026-12-12 UPL真实context生产者与ANE channel启动方法返回

UPL新增context writer25ABI/1143退休原词，保存实际thread/work并执行UPL mutex CASA；object lock独立6ABI加同Bus连接共7ABI/200新词，page setup10ABI/243词。五组同Bus context→真实lock/setup→collapse→unlock→UPL cleanup组合新增323退休词、旧父词执行0、独立C通过。明确device-UPL postallocator ABI真实执行247词后返回0，thread rwlock count0→1→0、object activity1→0、UPL mutex取放与empty=1均由算法产出；NULL context是明确内部参数，完整入口allocator及native页/zone库存仍缺。另三条早退真返回，allocated context尾保持808D6A0 free依赖。全部新UPL共1909退休词。

原harness在实际RETAB后把真实KC caller误记unknown callee；四份receipt逐一证明81005A8退休、PC等初始SP+C8保存LR且SP恢复+D0，仅规范化比较边界，原target和首C保持、guest重执行0。通用helper仅增加opt-in opaque AUTIBSP，与既有opaque PACIBSP配对，native PAC仍未知。

ANE同reset真实IRQ登记179词，消费本Bus ISRManager free-list返回ID31006；ready/wait430词发布ready并阻塞worker。随后4457新词/九原字scope/六真实异常转换/十五C scope、1815有序访问通过，三轮SVC/context/selector/ERET真实恢复System Thread，发布channel task和priority、消费ready、唤醒worker登记三项multiwait后再阻塞，最终11D3C返回既有方法caller7CAC/W0=0/SP=EA410。counter191→217，无新RAM/硬件/成功callee输入；原88F4/AP共享payload缺口保存。最初selector比较覆盖了既有API私有栈以外范围，诊断保留，仅修比较范围，原字/C均不重跑。ANE本批共5066新退休词。

恢复包recovery-data/20261212-upl-context-lock-return.tar.gz：158文件/331261B原文件/140436B压缩，相对Q解压、依赖5b47327及更早包，保留输入/原target/C/初错/暂停现场，排除so/o/pyc。
恢复包recovery-data/20261212-ane-channel-start-return.tar.gz：89文件/43020256B原文件/5206753B压缩，相对Q解压、依赖5b47327及更早包，保留输入/原target/C/初错/暂停现场，排除so/o/pyc。
五份无关typed_turnstile未纳入本批；整体系统目标继续未完成。


## 2026-12-12 实际插页/查页、多页UPL与context释放

本批为progress。vm_page_lookup810B0B0实现hint邻接、direct/indexed packed pointer、短memq、真实32位hash与bucket lock/AST；23新输入含一页UPL组合1528退休词+C通过。四个新offset ABI另132词，暴露初C误猜XPACI strip：核对Unicorn2.1.4 translate-a64.c5337..5343，默认pauth_active=false时XPACI是identity，现软件CPU接口明确这一前提。两份错误C排除保留，仅各重算受影响新C，全部原target及其他C缓存复用。native/PAuth-active strip仍未支持。最初两次gcc clobbered诊断保留，算法拆到独立helper后C首轮比较通过。

vm_page_insert_internal8107F68正常路径实际写owner/offset→hash桶/页链→memq/hint/resident/外部计数；5新输入539退休词/C首跑一致，两条insert→lookup同Bus真命中，lookup输出未预填。原页backing仍是明确输入，wired/cache/ledger/竞争锁保留真实边界。

UPL新8100048 loop entry保留work count而不重置；两页与三页真实lookup/页状态后collapse/unlock/cleanup返回0，第二页缺失则第一阶段状态保留并fault810B148。三新输入1403退休词/C首跑一致，旧输入不重跑。context free808D6A0确认为typed-free而非plain zone，7AD7D60是view地址；17scope1380退休词/C通过，原父6新词缺view。实际520B上下文按7014838目标类表取576B，明确软件DCZID4/EL1许可后另174词含7次DC ZVA真实清全部576B，经magazine归还与8100588返回saved caller/X0=5。完整10828B RAM/原caller保存栈/架构/有序访问通过，新增padding56B read-proof保留，native slab/zone/CPU来源不回填。

zone_submap_init87321E0→kmem_suballoc80C8E84→map-create80D4ED8前端7scope399退休词/C首跑通过。取zone创建前有序祖先，不晚插到活动expander；原祖先缺early_map_count，明确cold ABI写count/owner后缺kernel_map，明确null-pmap parent到80D4F08缺vm_map_zone。非零pmap保留AUTDA，0/2发布writer内部ABI单列，完整原生map尚未创建。

ANE新登记callback ABI揭示实际基类对象D4460[28]=A0B00/CXXPureVirt→9F270，14新词/full Unicorn+C通过。同UUID8B const slot准入、原缺slot Frame保留，无event/virtual成功服务。派生ctor6BE0→6AAC、callsite6F7C及32B声明表/实际buffer/length依赖已定位；原生88F4/AP资源继续待产，基类start返回不能当作完整具体channel可用。

本批合计5569新退休原词；只运行新输入或受本次代码更改影响的C，原已通过输入保持缓存。完整系统目标仍未完成。
恢复包recovery-data/20261212-vm-pages-context-channel-boundary.tar.gz：8目录215文件/10597104B原文件/1436284B压缩，相对Q、依赖d09b708及更早包，保留失败与原target/C/暂停现场，排除so/o/pyc。独立page_lifecycle整合仍在本轮执行，尚未纳入此包。


同轮page_lifecycle已完成：新同Bus函数调用序列实际object_lock→vm_page_insert_internal两页→object_unlock→UPL postallocator context再取锁→两次真实lookup→页状态/cleanup返回K+818F850、结果0。原五阶段979新原词，独立C比较253有序适用访问、7032B RAM及全部架构事件通过；resident0→1→2、owner/hash/memq/offset均由insert原写者产生，page flags8001→800D→C，线程rwlock计数1→0→1→0，预抢占最终0。UPL保存caller在插页阶段保持，bitmap最终0。物理页backing/UPL/初始空hash是明确软件输入，原生物理页分配与特殊wired/cache/ledger策略仍未产。

第一次新C序列因嵌套ctypes数组序列化失败，未形成可比较输出；诊断保留，递归serializer修正后该新C重算一次，五份原target没有重跑。旧case执行0，meta检查只读保存结果guest/C执行0。
恢复包recovery-data/20261212-vm-page-lifecycle.tar.gz：1目录18文件/213076B原文件/46265B压缩，相对Q、依赖be7c6cb及更早包，排除so/o/pyc。完整系统goal继续active。


## 2026-12-12 实际拆页、队列/对象准备、物理页归还与map-zone生产

本轮为progress。page_remove六新case1145词实际改hash/memq/hint/resident/owner/offset，清空后同Bus lookup NULL；free_prepare_queues三真实入口十六新case1138词覆盖noQ/active/wired-tag/gobbled/realtime/special1/2，原60B跳表作为只读输入。原生库存、laundry/ledger/local队列保留真实停点。

free_prepare_object九新case1244词：实际remove后按原KC常量模板page_init，保留lopage/外部PPN，数组路径不触+30，private转fictitious；wanted清位后真实缺wakeup，常量缺失保持前序副作用。所有新原target先于独立C保存，适用RAM/顺序/架构/停点一致。

vm_page_release四百六十八新词含两页原free队列释放与独立plain-owner unlock，真实head→page0→page1→head，free_count/pages-freed=2。原生缺库存停81073BC。Root再实现并直接C链接810A520完整free_unlocked：四新ABI1579词，完整两页路径1092词/283有序访问/9821B适用RAM通过，两次原调用完整取锁→队列准备→真实802CA00解锁→对象拆页/init→物理free队列→memorystatus并正常返回；不提供成功callee。receiver只复用page_release明确INPUT，未移植完成RAM/页记录/CPU输出。原初外部invoke C证据仍留C/，最终直接链接证据C-linked/；原target全部复用。新增AST mask0x4输入暴露generic unlock tail-B硬编码原caller return，现传实际ret；新117词与C保留810A684，严格停815E44C，旧quiet输入不重跑。

UPL新delayed_queue两ABI1226词：真实UPL产生两条mask308、取锁处理两页/释放，target算available28；缺policy停80F78DC，明确disabled软件policy则实际UPL解锁到808D6A0 typed-context-free。当前native dw_ctx_zone字段仍缺，未提供context-free成功服务。

早期vm_map_zone真实producer六scope1051新有效词/C通过。AB61A80确认为zone_array[15]结构本体，vm_map_init8735094实际写self及stats AC16998，同Bus消费者已用这些值进零库存zone_expand_locked808534C(zone,8004)。原始lock/phase缺失现场保留；首次zone声明/8730D08 upto5 writer是明确功能ABI。构造634词及allocator39词前缀用read-proof复用；完整initializer在ID16 security字段暂停。下一步zone_cram_early来自更早祖先，不向持ticket consumer晚插初始化。

本批七组件合计7851新增退休/有效原词；旧通过scope不重跑，AST修复仅新增触发输入。保存recovery-data/20261212-vm-page-reclamation.tar.gz：7目录210文件/1375427B原文件/461011B压缩，相对Q、依赖8d6c8eb，含全部target/C与原停点，排除so/o/pyc。STATE历史长条目压缩为8d6c8eb事实引用，历史资料/恢复包完整保留。

三个sol继续下一批独立生产者：page_grab、early_map_inventory、delayed_context_view；本次只提交已完成文件，五份原无关typed_turnstile未纳入。整体目标继续active。

## 2026-12-12 早期map真实库存与grab/typed-view生产边界

本批为progress。PMAP_STEAL记录AC711F0对应vm_map_steal_memory873539C；目标使用KC静态早期页，365新词/C真实产map/entry/holes各4000B、metadata/bits基址及buddy free-chain。随后原CPU cram30词停7FC0C48。新增明确DCZID4/EL1许可输入，直接复用context_free.c既有bzero，新zone_cram_early/zcram/bitmap/取放锁1435词/C通过，完整176122B适用RAM、45读/16303写及架构动作一致，真实产78个free/avail元素、78个bitmap位、partial-list、wired/VA/high-water1并返回。原生CPU未知及ID16构造原Frame/栈保留。首新target在zba_mtx缺失停住；新增明确cold C声明分支用read-proof重用1152词前缀，只执行283词新后缀。原target全部保留，旧通过scope执行0。

vm_page_grab_options新增两输入176词/C通过，第二输入明确percpu软件入口，真实从之前两页free队列摘page0、free_count2→1、qstate3→4后停8727000/libSPTM ready；尚未返回页。PC-aware dense/sparse物理查询及DMB接口已经实现，等待同物理域生产者。原apfs-available-retype/sptm-shared-export continued RAM在已恢复文件与91份包中缺失，该搜索已结束；从四份现存rebuilt-sptm-boot-base祖先继续真实重分类，不重建丢失RAM、不移植元数据到旧free Bus。

dw_ctx_zone新增73原词/C，直接链接已有sep_views.c ingester，真实写flags8062、class15/size208、scratch/count。520B上下文选576B类，private-accounting实际writer8026A78/8026AE8已定位；完整BootKC collector先缺data-heap kh_zstart，完整UPL同Bus仍需真实zone/stat生产。

保存recovery-data/20261212-vm-early-map-stock.tar.gz：4目录49文件/1940530B原文件/194033B压缩，相对Q、依赖0853fc4；包含原输入/target/C/失败与暂停现场，排除so/o/pyc。新增独立bzero入口只暴露已有大范围算法，cram新增路径已直接验证，旧context输入未重跑。三个sol继续同域SPTM页生命周期、剩余map构造与实际map分配；五份原无关typed_turnstile及未完成工作留在当前树。整体goal继续active。

## 2026-12-12 四zone构造与原caller连续三cram

本批为progress。原ID16 savedFrame在808A8B8继续，unknown IA新增21词严格停BLRAA 808A974；明确软件IA分支复用该前缀并执行两个真实KC format8 callback，最终实际完成16/17/18的self/stats/geometry/security/ticket及reserve32/512/0，528新增退休词、116有序非private访问/183922B RAM/PAC/MRS与独立C一致。callback指针由原字段读出并按完整block+10 modifier认证。真实KC冷文件early CPU initializer是明确函数输入；native topology与IA仍未知。旧ID15及cram案例不重跑。

root从此实际BL8735148首次cram Frame接原caller连续三cram，4278新增原词/C通过，真实产78map/204entry/512hole元素、3页、762次DC ZVA，138读/48913写/183834B适用RAM及动作/停点一致。early_map_cram只扩展已真实触发的8087710向量全1分支；两STP实际八个64位Bus写，SIMD零padding保持原strict。原caller返回873514C/5164/517C，随后87351A0严格缺stolen_count AB5DBFC，未给计数种0/3。完整Frame/RAM在新checkpoint保留；后续wire_count_initial/bootarg/mask代码已链接但尚待实际输入。明确软件ZVA与cold zba/wired声明在首用前输入，旧cram完成RAM未移植。

计数名字已按公开VM_PAGE_MOVE_STOLEN宏与原producer纠正：AB5DBFC=vm_page_stolen_count，AB81D94=vm_page_wire_count_initial，真正current wire_count=ABA0FB4。实际vm_page_bootstrap87364F4/64FC在pmap_startup返回后按max_mem/free/lopage/secluded生产wired/current与initial；pmap_steal_memory8106478/6484只在真实pmap_enter返回后递增wired/stolen。当前静态早期页祖先没有完整物理启动历史，三页不能倒推出这些总计数，原生最早仍缺BootArgs→814CA60 mem_size。

恢复包recovery-data/20261212-vm-map-construct-cram.tar.gz：2目录30文件/524314B原文件/141980B压缩，相对Q、依赖7ff3823；保留unknown IA、旧停止诊断、所有新原target/C与完整caller现场，排除so/o/pyc。原sol并行推进同域SPTM/AP页生命周期、真正早期计数producer与实际map分配；完整系统goal继续active。

## 2026-12-12 SPTM LAB所有权到AP完整free/grab

本批为progress。四份现存4MiB LAB整域祖先恢复后，真实884C8/87B68新增24453原词重分类82页0→11，82个PTE写及82组维护；独立C从同一最初PA重新执行，完整PA/非private有序store通过。旧导出Args曾先于区域转换，76024新增51原词由真正76098刷新当前dense指针到27140000。AP只读源投影160B，C直接读取其独立producer的PA，不安装原target完成数据。

同域选PA8002B8000（原0→实际11，实际两项refcount0），AP virgin INPUT上真实libsptm_init→page_init片段→object_lock→insert→完整free→object_unlock→grab新增1322原词/C通过，最后返回原PAGE16100000。实际inflight/last-mapping和两次DMB契约均执行；完整适用RAM、1863有序访问字节/14动作一致。新scope首C缺实际SP+40 init spill，下一C发现slow-unlock后读取PC误用fast PC；保留两次失败，修为slow810C71C/fast810C6BC，仅重算受影响新C，原targets与旧cases均复用。三阶段合计25826新原词。

域分类明确：当前仍继承BootArgs完整软件输入及4MiB LAB PA800000000..800400000，撞DT PCIe row1；原生VM映射继续EXCLUDED，checkpoint/source/result均标native_mapping_admissible=false。原生890B0 SPTM-ro、真实TTBR及AP BootArgs/物理分配库存仍缺；完整系统目标继续active。

恢复包recovery-data/20261212-vm-owned-page-lab-roundtrip.tar.gz：62文件/47182639B原文件/1852736B压缩，相对Q、依赖fdcbe06；含四祖先、全部PA/栈、producer/export/AP的原target/C/失败与来源分类，排除so/o/pyc。新owned_page_lifecycle五文件与page_grab条件PC修复一起保全。实际map allocator的独立sol仍在推进。

## 2026-12-12 真实map元素消费与PRNG生产者入口

本批为progress。独立sol在ID15 cramming的同Bus上运行map-create完整入口，原native PRNG缺口保留。六新scope354原词/C通过；明确post-randomizer8089604内部ABI使用真实live caller栈，实际消费bitmap bit1，free78→77、metadata allocated1→209、round-robin1及stats+208，计算元素AC28170；真实解锁/bcmp_zero后返回原80D4F14，再由原map代码写self/min/max/pmap/ref/page-shift/flags。随后该旧Bus缺ID17 self，停8088EE4读NULL+40。与root四zone/三cram新祖先分列，后续从后者开始，不往held consumer搬初始化。

完整allocator先停8138DA8 random-cache ABE44C0，真实上游zone_bootstrap8731784→random_bool_init8138C34新增7词停8138C50 prng_ready@79D83E8。当前不把post-randomizer内部ABI算完整随机前缀成功。冷C cache-disabled/logging/stats声明有目标原字节来源；原故障LDRB清W9造成alias基址丢失，续接只按上一条真正退休ADRP重建X9，零退休诊断保留。C曾误取live LR，改用原SP+78 saved return；原target不重跑。

恢复包recovery-data/20261212-vm-map-element-allocation.tar.gz：52文件/225664B原文件/132148B压缩，相对Q、依赖aec0e17；含六scope输入/原target/C/诊断和完整caller现场，排除so/o/pyc。下一步先做真实PRNG producer并接新四zone祖先；整体goal继续active。

## 2026-12-12 真实object初始化与UPL创建引用前驱

假设：原_vm_object_allocate模板和锁初始化可以直接接已有两页insert/UPL消费者；若创建侧活动引用尚未取得，真实abort将触发activity_in_progress断言。预期四静态对象与普通对象初始化、内部页计数和两次插页由实际写者产生；判据为原字/C的有序访问、适用RAM及精确停点一致。保留原生zone创建、物理页库存及UPL创建前驱边界，不手填activity引用。先续接已保存81006A8现场的实际断言写栈/panic调用，再接已有acquisition生产者；旧通过前缀不重跑。

断言扩展八新原词/C已通过：真实写三项panic栈参数并调用872D078，适用605有序访问/8464B RAM一致。进一步假设：在两页插入的独占锁内执行真实vm_object_upl_request的post-lock片段80F9D18..24，将自然取得活动引用并使abort归还；预期activity0→1→0，或暴露下一个实际依赖。UPL本体分配仍为此前明确ABI，完整创建入口未完成。

结果：真实四静态对象348词与ordinary初始化77词，按KC模板生产packed memq/UPL queue/refcount/flags/锁和size8000；真实flags7C=1C800选择internal counter AB8159C，旧外部counter路径不再套用。新activity片段四词读0/写1，随后unlock60词和UPL525词正常返回818F850/0，activity自然归0。完整八阶段1414原词/C匹配637有序访问、8464B适用RAM和全部架构事件，resident2/锁00420000/group count5。新增589词后缀使用相同Bus，825词已保存前缀复用；原断言现场及三次ABI/storage诊断完整保留。原生object zone、物理页库存、完整UPL分配仍未产。

并行PRNG结果：真实Args复制发布、PE熵读取清除、SHA256/HMAC-DRBG、random_bool_init与两次取位新增152522原词，软件熵01..40/nonce123456789ABC在真正Args入口声明；seed/cache均由真实写者产生。独立C复用既有SHA/HMAC算法，crypto内部按完整函数持久状态边界比较，完整111155B非private RAM一致；KISS两次有序访问与架构均一致，返回E3/8E。原生分支仍停8138CA0缺AB2F6B0 callback，软件IA/CPU/熵范围清楚保留。

并行完整map结果：从原四zone/三cram同Bus声明完整vm_map_create_options函数ABI与独立栈；原152125词PRNG通过全部22785读取的独立性证明复用，C在recipient Bus从熵重算；新增988词完整消费者实际随机取位、bitmap消费、32B短bcmp_zero、holes和map初始化并正常返回。C完整186145B适用RAM、1248B有序访问及全部架构事件通过，返回map AC2BB20/holes AC311E0，map free78→77。新增77词strict消费者及96词缺代码诊断另保留，旧构造/cram/allocator未重跑；原87351A0缺stolen_count不补值。首次C nested数组serializer失败保留，修正后仅重算该新C。

保存三个恢复包20261212-vm-early-map-prng.tar.gz、20261212-vm-early-map-runtime.tar.gz、20261212-vm-object-initialization-lifecycle.tar.gz，分别50/27/67个原文件、923306/564234/900279B，压缩533921/298499/200628B；相对Q、依赖8676733及此前包，runtime另依赖PRNG包。原target/输入/C/失败/Frame全保留，排除so/o/pyc。整体目标继续active。

下一实验假设：真实kmem/submap前驱存在先于物理页提交的VA结构生产路径；预期复用现有map/entry库存并保留原caller计数strict，若首先需要BootArgs/真实pmap则停止该路径并记录确切生产依赖。Claude只根据事实摘要建议尝试zone_submap_init/metadata；其“无需BootArgs”判断尚未执行验证。普通函数ABI map不作为native kernel_map替身。

## 2026-12-12 原生前驱定位与VFS引用实作

kmem/submap的VA-only假设已排除：原caller仍先需两计数，后续zone_set_map_sizes还在87320D8/2108/2114消费BootArgs/sane_size，实际kernel_map由不同pmap/范围/options的8733F00调用及8733F08发布；新原执行0，不移植普通map。SPTM原890B0首次查询实际是SPTM-ro，BootKC-ro在89164；DT物理范围经73FF8..7406C描述符及88770/88618生产转换表。KC能给出静态长度，PA起源仍是同次loader heap_top，不能由VA/fileoff生成原生PA。

旧完整UPL获取依赖两份未追回资产r26-upl-complete/target-spans.json和cases/matrix-2-0-0-False/fixture-a2.json；24份相关恢复包与旧文档索引无该路径，不再重复搜索。本轮改为实作仍是pageout primitive的VFS vnode引用：假设普通live vnode在同Bus实际getwithref→put_from_pager→最后一次IO put→再get可完整取放锁并自然维护I/O引用/hold/thread状态；预期原字与独立C有序访问、RAM及架构一致，或者真实慢路径/回收依赖处停止。初始vnode/thread/CPU为明确函数ABI，不冒充原生vnode分配，不提供FS或锁成功服务。

结果：原get先113词/C通过。真实put强制消费vfs_context_current，已定位thread+3E0实际是独立thread_ro，原startup spec AC15CF8为zone3/threads_ro/60B；真实zone_create_ext的808A800..874产生reciprocal02AAAAAB。按此几何在新的初始函数ABI声明range/metadata/owner，原get对新增storage所有读取不变，通过完整read-proof复用，未向held put塞成功上下文。新增两次put各168词及再get113词，共449新词，四阶段562词；独立C实际算I/O 1→2→1→0→1、hold各次归0、锁/preemption各次归0，74读/30写、18996B非private RAM及架构全匹配，四次实际返回值0。C直接调用既有802CA00算法，成功callee服务0；原生vnode/thread_ro分配、zone3物理库存及inactive/回收/FS路径继续独立。

新增源代码vnode_reference.c/.h与checker，原始输入、四阶段target/C、thread_ro原声明/计算原字、read-proof、返回状态和Frame保全在Q/vfs-vnode-reference。恢复包20261212-vfs-vnode-reference.tar.gz为29成员/140979B原文/33912B压缩；原生前驱静态证据包20261212-vm-early-submap-predecessors.tar.gz为5成员/42799B原文/14161B压缩，两者相对Q、依赖8f7ce52及更早包，VFS源码同本次提交。整体目标继续active。

## 2026-12-12 真实pageout入口与上游生产者

本轮为progress续接。假设：vnode_pageout84FBD4C的内联getalways能真实增加I/O引用，错误退出可通过已实现put归还，invalid UBC可在同Bus进入真实UPL abort入口；普通/文件pager请求应在真实operation注册或FS边界停止。原getalways不同于getwithref，不能用后者替代。预期invalid-size/NOCOMMIT返回2并写EINVAL，I/O引用与锁恢复；abort路径保留实际limit/typed库存依赖；dirty-run实际扫描两页。判据为原字与C有序访问、全部适用RAM（含逃逸VNOP record/empty栈）/架构/返回或精确strict一致。

旧continuous-acquisition/R77注册输出未保全，查找结束；当前新输入明确声明函数ABI的live vnode/thread/context与caller-owned UPL/pageinfo，不把它称作旧caller恢复。另两sol并行实现thread_ro真实初始化和operation vector注册生产者，以真实写者逐步替换软件结构输入；没有allocator/FS成功服务。

操作表生产者已实际产numops63/pageout ordinal47及六张APFS vector。下一实验：在新的pageout初始Bus中仅加入原声明与raw零vector/参数存储，C重算ordinal/registration，真实vnode_create的81A3F7C..FA0发布v_op/type/fsnode，再进入pageout；预期真实派发到A74492C。旧producer CPU ABI与全部读集相同才复用原target读证明，完成向量内容不作为输入。为避VFS entry carrier与UPL重叠，新UPL backing为17400000；两条新pageout调用的实际参数已改变，执行新原字。

pageout结果：5case1059新增原词/C通过，invalid-size289词和invalid-UBC/NOCOMMIT292词真实返回pager2/error22，IO归1、hold/锁/preempt归0；invalid-UBC140词真实入80FFD54后停80FFDEC缺AB35440。default132词/双脏页206词真实产40B VNOP记录（size4000/8000，offset80000）后缺ordinal。C逐case19837B适用RAM（含逃逸记录）、有序访问/架构/返回或strict一致，成功callee服务0。

注册producer结果：ordinal605词计算63项与pageout47，builtin33词停8085140(size504/align7)，APFS postallocator循环6091词由原静态声明实际填6vectors/194显式项/184默认项；共6729原词/C匹配9812B RAM和全部有序访问。主AE14DD8发布vector9300000，slot9300178经真实81D04B0写A74492C，原format8 target/diversity307A等保全；真实allocator/vfstable_add未完成。

新同Bus组合结果：C从recipient初始source/raw存储重新执行ordinal/注册，不安装完成target数据；原6696词在相同GPR/SP/NZCV/SIMD且所有读取相同时用证明复用。实际vnode_create片段各9词从caller参数读取指向尚未预填的storage指针，真实发布v_op/type/fsnode；两新pageout共348词到A74492C，合计366新原词。C全部29737B适用RAM、2945/2954有序访问、架构与pending参数/return_pc匹配。当前vnode仍缺insmntque/mount关联，真实APFS入口将继续暴露该生产依赖。

thread_ro并行结果：39新原词真实产模板owner/task及发布t_tro；RO元素仍是raw CC。随后从更早同Bus软件空commandline声明完整执行stack_init8052C14及真实参数解析73词，writer产stack_size4000/masks；39词按读证明复用，新增36词验证后进入pmap_ro_zone_memcpy，实际停87269A4缺7AD6468/libsptm_state。全部新增原/C匹配；不填initialized或把未复制RO对象交给VFS，原zone3 stats和运行态缺stack现场均保留。共享runner故障LDR快照失真诊断零退休词已存，恢复按原ADRP和精确故障前Frame，不重复通过旧scope。

恢复包20261212-vfs-pageout-operations.tar.gz保全三目录76成员/1371094B原文/556549B压缩；20261212-thread-ro-initialization.tar.gz保全27成员/110497B原文/35136B压缩。两者路径相对Q、依赖07c66de及本次源码，保留原输入/target/C/Frame/读证明/失败诊断，排除so/o/pyc。整体goal继续active。

APFS入口结果：从未退休A74492C原callee Frame继续19新词/C，真实vnode_mount读取vnode+D8=0并返回NULL，随后81CFF50读8F8/8B精确停止；未先读取fsnode。新增RAM/CPU为0，旧caller不重跑。原比较过宽过滤调用栈，现将逃逸VNOP record64B纳入保存结果比较，2读/46113B RAM一致；仅--compare-only，无新guest/C，旧checks另存。下一真正生产者是已有root_alloc.c:40初始化mount、association.c:75 insmntque81A03E8和vfs_setfsprivate81CFF58；完整volume/inode仍须上游产生，不能补NULL consumer。

APFS恢复包20261212-apfs-pageout-entry.tar.gz为13成员/97874B原文/47887B压缩，路径相对Q、依赖07c66de、本轮VFS恢复包及本次源码；扩大record比较前后checks均保全，排除编译缓存。本轮新增退休原指令总计8321，旧通过的原producer通过相同CPU ABI/有序读证明复用，整体goal继续active。

## 2026-12-12 同Bus真实mount初始化与关联

前一目标轮次为no progress：回答社区源码问题，未改变实现或推进停点。本轮继续STATE指定生产者。假设：从更早registered-pageout初始Bus加入raw mount/storage及明确postallocator入口ABI，真实root mount初始化会产锁/队列；真实insmntque会发布vnode+D8并维护mount队列/引用，APFS将越过原NULL mount停点。预期原指令与可读C逐有序访问、全部适用RAM（含逃逸VNOP参数）/架构/返回或strict一致；volume/inode保持真实尚未生产状态，下一缺口由执行暴露。未返回的root constructor保持独立停点，内部producer边界不宣称完整mount创建；不跳过allocator制造返回。

两sol分别实现PC-aware mount初始化与关联，root在同初始Bus组合已确认operation writer/vnode发布/pageout/APFS；旧原producer只在相同CPU入口ABI和全部有序读取成立时复用，C始终在recipient Bus重算。另一路只读定位APFS volume/inode构造，不导入旧STAGED或已完成对象。

结果：mount初始化3新case861原词/C通过，实际producer353词产锁/三队列/标志/名称并停81A2370；未截断入口358词真实pending 8707C90，缺vfstable flags150词精确停81A22E0。insmntque15新case886原词/C通过，普通/new空与非空队列、NULL/missing/竞争/真实panic/移除/禁用LSE均按实际原行为；原生PAuth/opaque拒绝为另3个C-only检查。原生mount/label分配与未完成callee保持边界。

同Bus组合：真实ordinal/六vector注册→mount字段producer→insmntque→vnode发布→pageout连续APFS，7327组成原词，7058词在相同GPR/SP/NZCV/SIMD/TPIDR及完整有序读取证明下复用；269新词实际运行，C从更早recipient raw INPUT重算全部producer。3096有序访问、33101B适用RAM/架构/strict一致；mount队列/计数1、vnode hold1/IO2、preempt0，真实越过NULL mount停点，停止A744978读NULL fsnode+98/8。扩大association panic参数区的公开比较只读保存original/C，guest/C新增执行0。

咨询Claude一次ABI边界取舍；checkpoint明确constructor未返回、函数ABI接缝及mount消费字段来源。8F8保留明确raw-zero入口，E0由真实publisher从caller参数写NULL；没有把它们称为真实volume/inode产物。静态证据定位主volume A781024→85ECCDC→8027108(view7F6D4B0,size22E8)、container A71C278、setter A7811A8→81CFF58；VREG fsnode A708E08用AE14D20分配，A708E0C构造，A709054建参数→vnode_initialize，A709690回链。root DIR inode不代替VREG。

恢复包recovery-data\20261212-vfs-mounted-pageout.tar.gz保全145成员/1307269B原文/570208B压缩，相对Q，依赖be11d59及此前包与本次源码；包含三实验目录和APFS静态生产者证据，排除so/o/pyc。本轮新增退休原指令总计2016，既有通过scope不重跑，整体goal继续active。

## 2026-12-12 标签/只读对象与typed库存生产者

前一目标轮次为progress，38c235b已接同Bus mount/关联至APFS真实inode缺口。本轮假设：真实8707C90会从KC empty_label和mount+9C8 owner生产32B模板，沿真实zalloc_ro zone4暴露stats/库存依赖；独立声明postallocator ABI仍须经过真实readonly源验证和pmap/libsptm路径，不能把RO元素直接写成完成标签。预期原字与独立C在逃逸模板、适用RAM、有序访问/架构/strict一致；stack_size由已有真实stack_init在更早recipient INPUT重算/读证明复用，不写常量当运行态。并行定位zone4真实startup生产者、推进data/shared heap以及APFS fsnode实际构造；不搬zone15..18库存，不制造分配成功。

标签结果：从真实mount→8707C90 callee Frame续接18原词，实际复制32B empty_label后请求zone4；真实zalloc_ro续接10词，在808DE84缺AB61248 stats。独立postallocator owned-label分支26词真实写owner并停808DFF8缺runtime stack_size；更早同Bus真实stack_init73词按相同GPR/SP/NZCV/SIMD与全读取证明复用，C重算其stores，再续62新词到87269A4缺7AD6468/libsptm_state。共116新原词/C通过，逃逸32B模板/65970B RAM（组合case）与strict一致，RO目标32B仍为CC。完整分配/RO更新/回调及mount创建仍缺；没有把内部入口称作allocator返回。准备stack INPUT时发现每字节重建完整memory字典，观测PID17 elapsed64s/CPU58s后明确SIGINT该准备阶段；一次建表修复，三份已存target均复用，诊断保留。

APFS fsnode：5新scope376原词/C完成真实清零/header/三RW与一mutex/accounting/flags(1<<44)，缺native AE14D20及group的停点保留，完整分配后片段使用明确软件caller group ABI。修正一个真实wrapper边界：A708E08 BL808DE20后的tail-B最终callsite为808DE30，LR仍A708E0C。只新增8原词/3读/456B RAM case，旧5scope不重跑，总384新原词。公共原指令oracle已据最后实际退役B/BL/BR/BLR记录call PC；用保存的APFS尾跳与MAC普通BL做零guest/C元数据检查，旧原target保留。

zone4静态链：AC7F710(ZALLOC/FOURTH)→8731918(spec AC6F228,size20,flags02800000,id4)→808A2F8；真实原生顺序先zone_init8731AC0建立submaps/metadata、permanent zones1/2，再由808A6D0分配zone4.stats并写AB61248。readonly geometry/owner4与VM zones15..18各自独立，未建新fixture填库存；证据mac_label_zone.md与Q/mac-label-zone/。

永久zone结果：在已有early-map祖先上新增真实zone_init调用块8731B5C、保留原生IA未知的171词停止现场；按继承的明确软件IA执行原permanent callback808ADB0与发布，新增55词真实产zone1 self/stats/flags B00/size1并归还锁与抢占。实际10B名称请求再执行30词，空库存真实pending808534C；共256新词/C匹配有序访问、251693B适用RAM与架构。旧构造前缀按全读证明复用，data/shared heap及kh_zstart仍未产生。

后续假设：从上述allocator真实pending Frame继续808534C，应先暴露真实VM/页库存依赖；不以early-map页替换permanent库存。有效原target新增83456词，独立C直接链接已有permanent_inventory_readable.c的SHA/HMAC-DRBG与随机guard算法，真实选择10页、2 guard、mask200、请求30000/KMA100150，抢占恢复0，停80859E0读取zone_submaps[0]@79D3B40/8B。20项公共有序前缀访问、24B逃逸context、251725B适用RAM、架构/几何/counter/strict通过；crypto内部按算法语义及全部持久RAM比较，不冒称逐PC内存轨迹一致。最初通用镜像provider误接纳mutable submap零值的83459词诊断单列保留；有效provider拒绝该范围，未把零值安装为运行态。原256词scope重跑0。进程已结束且有效原target完整保存后遭遇agent流中断，恢复时只完成已存target的C对照，未重跑原83456词。

真实zone1轨迹在steal/cram之前就需要VM submap0；其producer为zone_submap_init87321E0→kmem_suballoc80C8E84/guard映射→87323D8发布，既有组件可在真实kernel_map/BootArgs与metadata输入产生后复用。完整native启动顺序缺口保持，普通函数ABI map不替代kernel_map。Q/typed-data-heap-producer保留全部输入、原target、C、诊断与故障前Frame。本轮合计84212新增有效原指令，旧通过scope不重跑，整体goal继续active。

恢复包20261212-readonly-fsnode-permanent-producers.tar.gz保全四目录97成员/1358025B原文/630003B压缩，相对Q、依赖38c235b及此前包与本次源码；保存有效与拒绝原target、C/初始输入/diagnostic/故障前Frame，排除so/o/pyc。

## 2026-12-12 arm_vm实际物理边界／Mach-O布局与APFS vnode生产

前一目标轮次为progress：6744672保存并推送MAC/APFS/permanent实现及有效原字/C现场。本轮假设：目标arm_vm_init的真实KC segment/section发现可以直接消费固件原始Mach-O头和字符串，生产VM段边界；其上游BootArgs/SPTMArgs复制、cap与物理边界算法可用独立明确软件函数ABI完成新分支对照，而原native 814CA60/80859E0及BootArgs准入保持原停点。预期原target先保存，独立C在适用RAM、有序访问、架构和精确strict/内部边界匹配，遇到尚未生产的loader字段或arm_vm_prot_init依赖处停止。所有软件范围独立归属，不注入native pmap/submap/zone库存。并行APFS从真实fsnode constructor连接源inode字段与vnode参数，优先实现实际metadata/formatter callee，拒绝完成对象或callee成功服务。Claude仅基于事实摘要咨询一次，采纳补实际算法、保留native停点的取舍，不重查已关闭输入来源。

handoff结果：真实814F6D8复制480/188B并发布两套Args及first_avail_phys，真实814FEDC全前缀执行cap、物理边界与libsptm行搜索，四新case857新增原词/C通过。公共copy442词只执行一次，其他case全有序读证明复用；uncapped/capped到8150028，缺页数停8726CD8读取9A03028/4B，无覆盖行返回4并产root VA0。所有PA为新软件数值输入，未映射DRAM；native准入false，未改变原生停点。

Mach-O叶函数结果：真实strncmp7FC6950、section lookup85CF034的结构化C覆盖44新ABI/17057原词，返回值/公共有序访问/全部适用RAM/架构/strict一致。原当前KC的19个有section段均实际lookup；包括字节、向量、最后重叠窗口、第二字符串页边界、缺向量第二beat与缺literal等分支。初版编译失败与修正C2均保留，旧原target不重跑。

连续layout首段结果：同一更早handoff初始Bus加入固件原kernel header/load commands、字符串及raw输出存储；原553词用入口CPU/全部有序read-proof复用，C从recipient初始Bus重算两producer。新layout12512原词，13065组成词/C匹配2883项公共访问/9420B适用RAM/架构/strict，产17个匹配segment与2个section，停8150950读取7AD5400/8B。首次97词缺strncmp immutable index literal的target保留，加入原16B常量后从故障前Frame续接，97词不重跑。完整native BootArgs与物理库存仍缺。

下一实验假设：真实PE_set_kc_header A8C8C04可由本KC外层原始Mach-O及明确slide=0生产collection_mach_headers；adjust A8C8880/A8C8620可由同一KC子headers/符号数据生产segHIGHESTKC，软件Bus可继续fileset修正及VM范围发布。预期实际setter/adjust原target和C独立通过，再在新recipient Bus中重算这些producer与handoff，原layout12512词全读证明复用并从原8150950故障前Frame续接。若真实不可得的输入出现则保存严格边界，不写header/范围输出或提供成功服务；原生chained fixups/PAC启动函数仍独立。

APFS并行结果：真实fsnode初始化后接源inode选择/属性复制、source RW锁与A79E658 metadata helper的strlen/key大小计算，并链接真实kalloc；新增408原词/C通过，原constructor145词按全读证明复用，C在各recipient上重算。新node产mode81A4/+68=2B008/+98=120001080000；scratch停8026C78缺kh_zstart，key停8026C88缺descriptor+48 flags。原生分配、B-tree/源inode/volume仍缺，formatter/VREG参数writer尚未到达；实际vop为AE14880对应第4vector，pageout仍A74492C。没有把params独立写者当成连续完整创建。

KC producer结果：真实PE_set_kc_header A8C8C04执行2200词，实际产7AD5400/420/440的header/slide/base；真实adjust A8C8880与A8C8620 helper执行115778词，遍历292个原成员并修正segment/section及符号值。最高边界AEA0000、lowest/lowestRO7004000、highestROA8CC000均由实际writer计算。两成功路径匹配484716B RAM；三新严格输入另777词对齐缺command word、缺member ncmds与原panic依赖。所有文件输入重叠仅对immutable_source逐字节一致时接受，raw存储保留recipient所有权；未执行原生内联fixups/PAC函数。

最终连续组合结果：更早recipient初始Bus合并原始KC文件输入和raw输出存储，C重算setter→292成员adjust→Args复制→物理边界→完整kernel/fileset段布局。原KC/Args producer118531词与layout12512词均按完整有序读证明复用，原8150950故障前Frame实际续2553新词到8150E00→8151668 arm_vm_prot_init，未提供成功callee服务。133596组成词/C匹配37360公共有序访问、489009B适用RAM、架构/strict/pending调用PC与返回，23个segment匹配和2个section，真实产end_kern/page几何及kernel/kext/prelink/linkedit边界。参数在公开源码中为__unused，pending mask0；当前callee尚未实现与返回。原native 814CA60/80859E0及软件PA无物理背书的分类保留。本轮累计152142新增有效原指令，已通过旧scope未重跑；整体goal继续active。

恢复包20261212-kernel-layout-apfs-preparation.tar.gz保全五目录296成员/3313647B原文/2704052B压缩，相对Q、依赖6744672及此前包与本次源码；保留全部INPUT/原target/C/故障前Frame/读证明/失败诊断，排除so/o/pyc。

## 2026-12-12 arm_vm保护范围与SecureDT源码接入

前一目标轮次为no progress（回答并核实社区源码来源，未改实现）；可执行主线仍是已保存8151668现场，无外部等待。本轮假设：以公开XNU device_tree.c/arm_init_sptm.c为算法依据，实现目标SecureDT生产者、查询和保护范围，再从同一arm_vm软件Bus继续；并行实现BootKC范围查询供后继消费。预期原target先保存，C从原始DT字节/明确软件函数输入生产状态，公共访问/RAM/架构及严格停点对齐。原生BootArgs、运行期chosen范围和真实物理库存保持待产；固件模板零字段不充当原生BootKC范围。已通过KC/Args/layout前缀只做必要有序读证明复用，不重新执行。

SecureDT／PE结果：真实Lookup8700A50、PropertyInternal8700D6C、skip/recursive tree/strcmp8125B88、Init8702F1C/F2C及lockdown87007FC共34新ABI/5458原词，独立C3通过所有返回/strict/公共访问/RAM/架构及panic逃逸栈；PE_init_platform8702E2C fresh前缀4新scope212原词/C通过，实际从BootArgs读取DT/video、strlcpy原pixelFormat并重新读取PE head/size发布SecureDT，到8702F60内部边界。原native PE缺字段停点保留；前缀没有冒称完整PE返回。

保护范围结果：初始55新词在815174C严格缺PE head，C独立重算此前全部KC/Args/layout后同停点通过。新增两个更早软件BootArgs DT输入只重跑受影响COPY442词，其余通过全有序读证明复用；真实PE各149词发布后，保护函数分别1669/12184组成词正常返回8150E04，独立C比较37680/38700公共访问、490031/788735B适用RAM及架构/strict；离线已存Frame新增检查返回SP与callee-saved恢复。真正新增原词含COPY/PE/原55词复用扣除分别2205/12720。软件树TrustCache由同Bus既有libsptm算法转换，AuxKC头0；真实固件DT原文只投影property-length bit31，chosen/memory-map根本没有TrustCache/AuxKC及五BootKC属性。未把模板字段补造为启动运行态。

checkpoint实际问题：旧layout保存strict_before_frame时PC仍在8150E00 BL之前，旧target.frame才是已退休BL后的8151668/LR8150E04。新consumer读取真实terminal Frame，并修正源码导出选择：memory/arch严格缺失取故障前Frame，unknowncallee取terminal Frame；原target和旧包保留，没有补造LR、重跑原layout或迁入外部CPU bank。

BootKC结果：属性名表原文件仍是chained pointer，直接使用原表实际停8125B94读取00100000000578BE。实现真实A8C8394..A8C84F4页chain，31978原词写804字段（411auth位，明确CPU3 inactive-PAuth），再真实SecureDT init/query与8150E04..8150F60内联范围发布。4新case共38349原词/C2通过，五范围11页、稀疏slot1/4两范围5页、15词cache和缺chosen NULL/0。输入收紧到804个原chain字段和实际metadata，避开同页其他runtime/raw槽；全部旧原有序读取证明一致，原词重跑0。未输出的页错误W8/W16需在恢复完整native parent前实现。

最终组合：更早recipient中加入原chain节点/metadata并从实际页producer开始，随后KC setter/292成员adjust→Args→VM/layout→PE/DT→保护函数→BootKC范围。原804节点producer及其余旧CPU/完整有序读取证明复用，C全部在recipient从原始输入重算；软件/原模板新消费者3547/14836原词，组成170939/192743词，41906/43907公共访问、497403/796107B适用RAM/架构/strict一致，分别产5段7页与0段0页，均停8150F60。两者是明确软件组件ABI，native准入false，未装DRAM/active PAC/原生BootArgs/运行期chosen或完整loader。本轮共77382新增有效原指令，旧通过scope未重跑，整体goal继续active。

后继只读定位：8150F60..F78发布mt counters/kva_active；aux头/base分支后815103C..1068由已产mem_size/avail_start/gPhysBase计算sane_size/max_mem/slid_base。81510E0..11B4再需SPTMArgs+60指向的SPTM/TXM debug headers（+10/+20），其上游为iBoot；下一轮先补真实cold Aux初值和上述writer/原image header绑定，再继续init_image_offsets与pmap_bootstrap，保持native缺口。

恢复包20261212-secure-dt-protected-bootkc.tar.gz保全上述五目录277成员/7065640B原文/6250688B压缩，相对Q，内嵌RESTORE，依赖83896e0及此前包与本次源码；所有原输入/target/C/故障前与返回Frame/读证明/失败均保留，排除so/o/pyc。

## 2026-12-12 arm_vm镜像偏移与pmap数据启动

前一目标轮次为progress：fd23300实际实现并推送SecureDT/PE/保护/BootKC组合及恢复包。本轮假设：从已存8150F60同Bus现场补实际cold Aux初值与输出storage，可执行mt/kva、sane_size/max_mem与两次init_image_offsets，随后进入pmap_bootstrap；SPTM/TXM header必须绑定本固件真实Mach-O字节，debug-header地址来自明确软件交接ABI或真实iBoot生产者，二者分开标记。预期先保存目标现场再由C在recipient从原输入重算，公共有序访问/RAM/架构/strict一致；旧通过前缀只用未改变入口CPU及全读证明复用，改变的Args producer才重跑。并行恢复pmap_data_bootstrap的新真实依赖，沿用已有旧pmap算法证据，不把EXCLUDED LAB RAM迁入新软件Bus或装已完成pmap对象。

继续轮次：上一轮为no progress（答复社区源码问题，读取既有接入证据，未修改实现）；现有新producer与目标现场可用，无外部等待。本次组合假设：让SPTM与AP消费同一软件ADT memory-map字节，SPTM真实890A8 producer和75E74 writer产debug与Args+60，再执行改变的COPY/DT消费者并接8150F60镜像偏移。预期真实pmap call8141ACC；SPTM/TXM header使用原固件，C从更早raw输入独立计算，逐公共访问/RAM/strict/跨actor写所有权一致。输入是明确软件PA/VA/函数环境，原生DT根发布、translation库存和BootArgs仍待产。未改变旧scope仅全入口CPU/有序读证明复用。

真实debug组合结果：SPTM/AP实际共享同一memory-map字节，SPTM2504+3新词自行查询/翻译/发布，AP改变COPY442词及PE149/保护1669/BootKC3547/offsets486词实际执行；其余165132词入口CPU与全有序读取证明复用。C从earliest输入独立重算，173932组成词、42422公共访问/501695B RAM/架构/strict一致，实际8151294→8141ACC；无成功service。接下来把真实7604C shared writer→COPY→87268B0 libsptm_init接上，再从同caller Frame进入新pmap；earliest旧host-ready/count/rows指针删除为raw输出，由真实writer发布。明确SPTM globals为空IO的软件输入，native8A064 IO生产者依赖保留；增加不重叠bootstrap软件row供实际root/arena翻译，没有安装物理背书。

新增组件结果：arm_vm_offsets14ABI3501词/C2；pmap_data五scope14329词；pmap_initializer九scope5402词含100节点真实页writer；SPTM debug四case3586词、shared Args两case69词、AP libsptm_init五case170词全部独立C通过。基线47词严格缺debug。具体输入/函数范围/依赖见各组件md，不重跑已过cases。

最终组合结果：真实shared writer/COPY/AP libsptm_init取代旧host-ready与row-pointer预填；四条无重叠软件PA/VA row供各消费者自行搜索。178015组成词、27421新词、150594读证明复用，C2匹配43092公共访问/512439B适用RAM/架构/strict，包含PV逃逸查询槽。真实pmap产ID0/kernel_pmap后进入814CA24，最终7FC0C20首次写FFFFFE0040200000/8B缺backing；此前实际avail_start/PV arena指针与全部部分写入保留。空IO来自明确SPTM source globals，原native8A064 inventory/pool/metadata仍待产；无成功service/native准入false。

初次组合C检查把原新scope显式callee-entry成功边界与C pending-call边界要求同status，错误地拒绝kernel-layout；实际BL8150E00/target8151668/ret8150E04一致。修正仅比较此已知组成call的三者与原LR，原始状态未修改，target未重跑；失败说明保存在C/composition-boundary-difference.json，C2最终通过。

本阶段累计63325新原词。恢复包20261212-sptm-args-pmap-bootstrap.tar.gz保全九目录292成员/10480607B原文/7954880B压缩，含RESTORE、输入/原target/C/故障前Frame/所有失败；依赖fd23300及此前包与本次源码。下一步真实IO producer8A004..8A234及其pool/metadata/permission输入已定位，不复用旧4MiB LAB。整体goal保持active。

## 2026-12-12 SPTM真实IO库存生产者

前一目标轮次为progress：5ac5287实现SPTM shared Args→COPY→AP libsptm→VM offsets→pmap/data，真实停在首次arena清零缺backing。本轮假设：复用既有io_ranges/allocator/sort源码算法并绑定当前原字，恢复8A004查询/逐row校验/分配/复制链，可用真实DT88row替换显式空IO源。SPTM pool/metadata/权限硬件维护依赖按实际读/调用边界保留；不移入旧4MiB LAB、不提供成功callee。先保存原target，再独立C比较新边界和部分写入；已有scope不重跑。并行确认公开qsort源码的可复用性，避免无依据重写已有算法。

组件结果已提交6134f9a：真实IO查询/逐row校验→87334以及独立POST翻译/复制→qsort共7case178561新词；87334 allocator16case8817词；87100 bootstrap leaf/877A8权限12case838词，各自有序公共访问、适用RAM、架构与strict/pending匹配独立C。权限实际写87820后在87824 DSB ISHST保留未知动作；未提供分配/硬件维护成功服务。真实DT88row的前入口与POST为两个明确scope，当前未伪称分配已返回或全链连通。

公开源码复用结果：采用Apple Libc a61a5933206342413af76579500f313a045c1c33/stdlib/FreeBSD/qsort.c，保留BSD许可，按SPTM原字去除depth/heapsort、保留n<=7及预算、u32分区截断。五个全新raw输入执行真实caller/PACIA/BLRAA/qsort/comparator closure，38505新词、598比较，原DT88/7/8/重复键/重叠全输出字节和比较次数一致；重复键序号7,1,2,3,4,5,6,0，排除旧稳定insertion作为精确替代。编译警告修复只复用原target；此组件明确为算法语义边界，PC-aware Bus/PAC异常后继待接。

当前新单元累计226721原词。恢复包20261212-sptm-io-allocator-permissions.tar.gz保全四目录172成员/1569621B原文/1174433B压缩，依赖6134f9a及更早包，包含全部原输入/target/C/故障前Frame/失败、固定上游qsort.c及RESTORE，排除so/o/pyc；打包未运行测试。

只读定位下一前驱：74F80→88770布局生产pool/metadata，88DA0→87334(kind8,1,pool0)物理分配返回后88DA8实际发布5BB30 rootPA；8909C才发布MMU bit8，故前MMU分配不递归进入权限查询。现成boot_layout.c/h及boot_layout_words.py保留算法/准确原字。原启动接回仍需BootArgs virtBase/physBase/memSize/topOfKernelData、883D4的40B描述符库存与BootKC-rs workspace59250/59218；不手填native root。新同Bus IO→allocator→permission实验正由独立组件消费者推进，优先保留第一个缺root读取。

## 2026-12-12 前MMU库存生产者续接

前一目标轮次为progress：a1601aa保存并推送IO/allocator/permissions与公开Libc排序源码、226721新原词及恢复包。刚完成同Bus IO查询→分配→权限1437新词，87821查询词通过CPU/原词/全有序读取证明复用；10553公共访问/402393B RAM一致，真实产count88、pool2_used1、kind2、16KiB清零，停8713C缺5BB30，59130尚未发布。

本轮假设：直接复用boot_layout.c/allocator.c的完整88770前MMU前缀，可从明确原始BootArgs/descriptor/workspace ABI生产pool、metadata与root，移除下游手填root。并行实现实际883D4 descriptor publisher与73878 BootKC-rs必需查询→工作区clear/发布，后者直接执行现成72858查询和新的可复用SPTM bzero桥。输入保持PHYS3000000000的明确软件域，无旧LAB/RAM/PAC迁入；原生BootArgs仍缺。预期新原target先保存，C各自从原输入计算；PC-aware组件比较有序访问/RAM/架构/strict，原boot_layout C明确按数据算法语义边界比较全适用RAM和producer结果。任何真实缺失都保留首个边界，旧已过输入不重跑。

组件结果：前MMU88770→88F14实际执行40505新词，现成boot_layout.c/allocator.c独立匹配307166B适用RAM及root/pool/metadata，真实rootPA3000024000、flags73，MMU bit8未发布；不宣称该旧数据API提供逐PC/全CPU输出。BootKC-rs workspace三case17528词、descriptor十case172词、bzero十九case9593词全部独立PC-aware C通过；workspace实际查询/clear256KiB再发布指针，unknownCPU在6BA24停；descriptor补齐zero-pages允许在name/kind/count之前返回的真实顺序。bzero原B.HI指向未实现handler的callsite元数据依据已存trace修正，失败保留，原词未重跑。workspace初次绑定使用Capstone bytearray，Unicorn在首条执行前拒绝；转bytes后仅执行一次各新target，保存后C通过。

库存组合结果：earliest删除所有完成descriptor/workspace字段，count取原冷零、40slot及59250/59218为A5。原workspace→三883D4→88770同Bus57498词，93新词/57405全CPU与有序读取证明复用，262142公共访问/571294B适用RAM匹配；C从earliest自行查询/清零/发布/分配。首次descriptor driver继承layout stop元数据，原CPU已执行RETAB到opaque return；保留错误记录，依据完整Frame/最后原词与全read proof修正观察边界，没有重新执行其31词。调度是明确软件函数ABI，原启动main caller尚未接通。

页表结果：新增87DE4 reserve3049词与8810C commit193词，前缀40505词通过初始CPU和38095次有序访问证明复用；C从earliest原输入重算prefix后自行分配L2/L3并写leaf。root→L2→L3 PA3000024000→300002C000→30001AC000，leaf槽S+1AE000/PTE0060003000000603；pool0used4/pool2used12，root metadata+8为0200→0201，两个子表+6/+8均1/1。精确保留88208 DMB ISH/action11未知，原词D5033BBF，部分PTE/refcount写入完整保存。C2匹配323599B RAM/逐PC公共访问/架构/strict，初次编译诊断保留，未重跑原target。

最终earliest workspace/descriptor/inventory→tables七阶段组合60740词全部以CPU/原词/全有序读取证明复用，新增原词0。earliest只增加49B实际固件常量及16KiB raw A5页，C仅执行一次prefix后接reserve/commit，自产全部root/PTE/metadata；266354公共访问、587727B适用RAM/架构/strict一致。证据Q/sptm-boot-inventory-tables-composed/{checks.json,C/checks.json}及全部输入/原target/C/读证明。默认已过组合未重跑，原native上游与DMB未完成状态保持。路线检查：本轮移除了前驱字段手填，已沿真实生产者推进到页表写入和首个硬件屏障。

本阶段72570新增有效原指令。源码2f7b638/d8c4976/4d9cca6，恢复包20261212-sptm-pre-mmu-inventory-tables.tar.gz含八目录235成员/9374022B原文/1384397B压缩，相对Q、依赖a1601aa及此前包；保留原输入/target/C/故障前Frame/失败/读证明与RESTORE，排除so/o/pyc，打包未执行实验。下一步处理DMB/ISB和88F14真实外层映射/bit8发布，再续接IO分配返回、排序及Args→AP pmap；完整系统与native BootArgs/loader仍未完成。


## 2026-12-12 软件屏障与真实外层映射

上一目标轮次为no progress：回答了社区公开源码范围，未改变实现。本轮继续当前真实停点。假设：在显式单PE、串行Normal RAM、同步提交、无DMA/设备/异步观察者且代码绑定固定的软件执行域中，88208 DMB ISH可根据已提交访问计算顺序边界，8820C ISB推进本域取指epoch；默认未知域仍严格停止。新屏障事件从当前Bus访问重新计算，不继承硬件完成，不修改TTBR/SCTLR/PAC/TLB。先以已存commit故障前Frame和全部有序读证明复用旧前缀，只执行屏障后的新词，再由独立C从commit原输入重算对照。

并行恢复88F14..890A4真实外层reserve/commit遍历和88618区域合并；排序直接复用已取得Apple Libc qsort的目标变体，88750比较器为pages降序，保留非稳定次序。排序明示算法语义边界，不伪称generic qsort逐PC/CPU实现。原字确认8909C bit8是软件地址转换阶段，实际TTBR0/1分别在893A4/893B8，当前不把前者当作SCTLR.M。预期自产全部区域/页表/refcount并发布软件bit8；拒绝任何公共访问/RAM/事件差异、旧LAB或targetRAM迁入、成功callee服务和未知硬件状态填充。旧已过输入不重跑，所有新target先于独立C保存。

屏障结果：已存commit前缀193词全部有序读证明复用；新执行88208起10词，DMB/ISB及实际epilogue/RETAB返回120000。独立C从原commit输入重算，35公共访问/323599B适用RAM及两事件一致，order/fetch epoch依次1/0、1/1；默认未知域原case保留。首次新tail观察器在RETAB后取指缺映射：恢复现场X30是最近helper返回，epilogue从真实栈恢复外层return；只补显式stop_pc观察页后完成，失败说明已保存，旧通过scope未重跑。证据Q/sptm-boot-barriers/。

区域生产者12case共4599有效原词/C通过，另55词采集器失败已保留。88618逐PC合并保留第一零页行、跳过后续零页行，双邻接及u32溢出都匹配；88750比较器按u32 pages降序，复用Apple Libc qsort，8个等pages行目标/C顺序均7,1,2,3,4,5,6,0。泛型qsort明确PC0算法边界，全公共RAM/行序/比较次数检查；旧IO cases未重跑。

88F14..890A4实际315172新原词/C通过：2528次reserve、3次commit、2个region、1次比较，pool0/1/2 used=4/0/13，正常L3有240个leaf，protected L3保留零leaf；软件flags73→173。58147公共访问/340087B RAM与6次DMB/ISB事件一致，prefix40505词全读证明复用。只读products的root metadata+8输出使用raw halfword名称，避免把原0200标记算成512个新增entry。

最终earliest workspace→descriptor→prefix→mapping六阶段组成372670原词，全部CPU/原词/全有序读证明复用；C从冷零count、A5行/工作区自产一次prefix后接完整mapping，320289逐PC公共访问/604215B适用RAM匹配。六屏障按当前recipient已证实的访问重新计算epoch，未继承硬件完成；新组合零guest执行、无targetRAM安装/成功服务。证据Q/sptm-boot-mapping-composed/{checks.json,C/checks.json}。本阶段319781有效新原词。下一步从890A4原后继补SPTM-ro/BootKC-ro查询及其loader范围，再接实际TTBR切换与IO后继；native BootArgs缺口和旧LAB EXCLUDED保持，整体goal未完成。

恢复包20261212-sptm-mapping-phase.tar.gz保全四目录106成员/3638227B原文/456274B压缩，相对Q、源ec18c18，依赖a2ded73及更早包/原固件；包含原输入/target/C/故障前Frame/读证明/失败与RESTORE，排除so/o/pyc，打包未执行检查。


## 2026-12-12 完整固件驱动的loader物理库存

上一目标轮次为progress：70003f2完成真实SPTM外层mapping与earliest软件组合。新查明后继890A8..89384已经有逐PC C实现sptm_debug_header.c，不重写。当前4MiB范围不足以容纳真实loader：固定m1n1顺序装至SPTM-ro需载荷0x66E4000，加heap_top后32MiB间隔需0x86E4000；native heap_top/BootArgs/RAM边界未知。

本轮假设：直接复用固定m1n1 load_macos_sptm/prepare_image与真实完整MachO/CL4，可顺序产出loader PA/完整切片/DT字段；使用文件extents和prepare_image零填构建新的稀疏后备，不迁旧LAB或完成页表。原生缺heap/RAM时准确停；显式软件heap/RAM场景在首个容量不足项或缺失RTBuddySeg前保留已产前缀。文件TrustCache为显式source选择，原生运行时TrustCache仍未知。先保全上游实际原函数输出与少量原始字节窗口，再独立C验证范围，稀疏后备以这些原窗口校验；alignment padding和reserved runtime数据保持unknown，实际写入才可读。当前不以MMU-off寄存器演示冒充TTBR切换；后继必须同域PA-backed取指。
结果：固定原MachO.prepare_image实际执行3次，原CL4 bundle执行1次，20个源切片全部逐64KiB比较通过；原load_macos_sptm顺序/分配源片段产21个范围、used0x7058000（112.34375MiB），到RTBuddySeg首次缺输入。独立C MachO/CL4解析及4种容量/缺输入case通过；4MiB payload保留4个范围后在完整BootKC-rx前停止。late slide/entry/virt/SPTM-rm字段须整轮完成后发布，当前computed_unpublished；DeviceTree只有预留容量。完整source输出先于C保存，原函数不重复执行。证据Q/sptm-loader-plan/。

稀疏后备将完整切片保持为文件extents；44原源码窗口/2816B读取一致，8个padding/reservation/runtime/capacity边界严格保留，10次显式overlay重叠/跨页/合并写probe通过；源文件无改动、容量不增长、无全RAM字典。写probe是独立分析实例，不作为boot DT生产。证据Q/sptm-loader-backing/。

原72858必需查询→726A0→strcmp在新source prefix对象的独立raw ADT函数ABI上执行四case2911新原词，独立C匹配；SPTM-ro/BootKC-ro/TXM-ro返回完整PA与长度376832/16252928/81920B，并按PA读到真实源字节；缺RTBuddySeg进入原94A44 pending，24B逃逸诊断栈保留。所有原target先保存，旧通过scope重跑0。该raw ADT是prefix对象序列化，尚非原loader后期最终DT/BootArgs；没有把旧earliest域页表或CPU迁入本域。证据Q/sptm-loader-queries/。下一步需runtime blob生产者、同域BootArgs/earliest映射及PA-backed取指，TTBR/DSB NSHnXS/SPRR权限仍待接，整体goal保持active。

恢复包20261212-source-loader-prefix.tar.gz保全三个新Q目录，39成员/248440B原文/57509B压缩，相对Q、源77bd367；包含输入/原源码完整字节比较结果/44窗口/四原query target/C/严格边界/analysis写probe/RESTORE，排除编译产物与完整镜像，不重新执行检查。依赖原固件、固定m1n1及既有TrustCache。


## 2026-12-12 真实物理_start与可选boot blob描述符

上一目标轮次为progress：737d570保全完整source loader前缀、稀疏后备及真实查询。本轮从实际LC_UNIXTHREAD入口推进，假设68388→6B000先建立初始页表，是旧88770主mapping之前的上游；原公开_write_boot_args前三赋值可从显式软件heap/RAM生产仅32B已知首部，其余字段保持未知。另一独立假设：m1n1固定必拷runtime项并非SPTM同样必需，真实726A0 optional消费者能够在明示缺项的分析ADT上执行原skip。实验预期与拒绝条件已在两个新Q目录experiment.json中先于原执行保存；方案咨询采用实际_start与真实optional路径并行，不把未知native字段默认为缺省。

实际物理entry从完整source-loader切片取指，不使用旧VA软件映射或旧root；EL1/MAX/MMU-off是明确软件CPU输入，OSLAR/DAIF/VBAR/CURRENTEL由Unicorn原指令执行。正常与identity跨32MiB配置执行24791/24841原词，独立结构化C仅覆盖6B0D0..6B374 table body，8204/8205条有序8B写与各131072B全部表内容一致；实际C自产根各41次walk，读到所有非空source-backed行首尾及两identity页，邻页无效。两组调整后phys3002000000/virtFFFFFE0012000000/size224MiB。unknown CPU、缺mem_size、revision3缺debug指针分别真实停6B000/6B098/6B01C，执行1/25/8词；合计49666新原词。完整MMU、DSB/SPRR与handoff尚未执行。原target先保存，后续C复用目标，不重跑旧cases。证据Q/sptm-entry-tables/。

真实main的74664..74A6C内联六optional消费者已结构化C实现，复用原726A0/strcmp。六case22272新原词、3194公共8B beats/适用RAM/诊断逃逸栈/strict/已定义pending参数匹配；source21字段分析ADT中六项缺省真实skip；显式属性case原代码自产5行count2→7；长度错误、phase bit7、count40及74700缺PA槽的部分写保留。每原target均先于C保存。没有读取blob内容或调用成功服务，实际前驱73638..74664及后继BootArgs必查尚未衔接。证据Q/sptm-optional-blobs/。

修正边界：上一轮RTBuddySeg required-helper案例是通用helper的负控，不是其真实main调用方式；实际RTBuddySeg/SEPFW/preoslog可选，m1n1的三个必拷是其自身策略。原生运行态区域仍未知；SEPFW的IPSW候选不能代替个性化后的live region，preoslog是启动产生环形日志，RTBuddySeg暂无严格对应文件。相关原源码路径/行与目标PC已写组件文档，未再扫旧日志/恢复盘。新增有效原执行合计71938词，整体goal未完成。

恢复包20261212-sptm-physical-entry-optional.tar.gz保全两个新Q目录，54成员/361255B原文/123461B压缩，源1397e4e、依赖737d570及source-loader-prefix包/固定m1n1/既有固件；含原输入/target/Frame/overlay/独立C/表walk/真实optional错误与RESTORE，排除编译产物，无检查重跑。


## 2026-12-12 同域物理入口控制与社区SPRR原实现

上一目标轮次为progress：新控制原target保存0/13条，精确停6B374未知屏障及6B548未知SPRR激活；独立C seed+tables已从raw输入重算并逐项匹配原24791词前驱的全部访问与NZCV。新差异是比较器continuation漏记前驱原MSR OSLAR_EL1,XZR留下的bank值，C原seed已实际产0。修复依据为已存原指令9f1010d5及actual Unicorn记录，保存衍生bank证明，不修改/重跑原target。

本轮假设：同域DSB/SP/LR可以在明确单PE同步Normal RAM、MMU-off的软件域继续；SPRR冷bank及权限优先执行固定m1n1原C，首次激活需要严格的RuntimeArchInputs与原prepare/activate。预期缺上下文精确停6B548；完整明确软件上下文继续到APSTS前，不把原生ready/PAC/硬件锁默认成功。拒绝条件为跨Bus或原targetRAM/Frame输入C、跳过SPRR激活副作用、未知寄存器补0以及公共访问/寄存器/strict不一致。并行新image/optional和BootArgs/range前驱仅执行未跑的新scope，现有通过输入复用。

结果：新seed与tables独立C复用五份已存original，共49666词零重跑；正常两case8212/8213访问、全部产生overlay/NZCV/根与partial strict/GPR全过。默认控制两case0/13新原词，分别停6B374/6B548，OSLAR遗漏已按原指令证明修正比较元数据。

固定m1n1原SPRR adapter实际编译执行原initializer/权限/prepare/MMU handler/activate/deactivate，9case通过。新物理source-control明确软件host配置三case：正常63逻辑词（60 Unicorn、3 Apple MSR走原社区C），缺HCR/AFSR1各13词，合计89词；独立C seed→tables→control自产全部，guest/source/host bank/事件/defined GPR/SP/NZCV及strict一致，正常到6B610首APSTS前。guest VBAR原写→host临时70000000→恢复guest物理→guest高VA的来源分列；SPSR/ELR_EL12是明确独立输入，未拿当前trap PC/PSTATE替代。vendor_hardware_semantics_independently_verified=false；MMU仍off，native未知场景保持pending。方案咨询结论采用host/guest分bank及共享CPU模型假设范围标注，未让Claude读仓库/写代码。证据Q/sptm-entry-{control,source-control,sprr-source}/。

main新image producer73B4C..74664五case23371原词/C通过，原source21字段自产19行。已有image target19076词原样复用，新增optional7661词组成同Bus26737词，4046公共访问/4301B适用RAM匹配；C从原始image输入自产后接optional。runtime74A6C..74D38十case24973原词/C通过，原source前缀真实缺BootArgs停72904→94A44，新后缀1410词；明确软件范围ABI可产BootArgs及两ExclaveOS描述符，实际blob正文及finalDT依赖保留。证据Q/sptm-boot-{image-descriptors,descriptors-composed,runtime-blobs}/。

真实74D38..74DB0 /arm-io解析五case19103新原词/C通过，runtime4484原词按同CPU/原字/全读证明复用，2948公共访问及RAM/strict/pending/架构一致。当前memory-map-only末Frame真实续接128词后75138→94A44缺/arm-io；原T8132完整DT模板作为明确分析ABI产58810=0，单独t8140软件输入产1，compatible缺失和输出缺backing均精确停。实际strncmp由结构化C实现、真实目录/属性查询直接链接已有helper，未使用成功service。证据Q/sptm-boot-arm-io/，下一74DB0 CTRR gather；source-prefix缺BootArgs停点保留。

原main范围/order前驱新六case62078唯一原词/C通过：15个所需format7非auth节点原writer165词（per-node ABI，不冒称完整438节点fixup loop），两不同ADT count的真实workspace33760词，新增range/order28153词。四case workspace全读证明复用，C从raw节点和workspace输入自产；DCZVA真实字节访问完整保存。源21字段先在73AA0读NULL/8B缺AuxKC-ro；AuxKC-disabled诊断越过后，原TrustCache PA3002058000/lenF600的expected_end3002067600与BootKC-rx PA3002068000差A00，在73AF4→94A84拒绝，48B逃逸诊断匹配。固定m1n1原2146..2158确实按align(length)推进但发布原length，后期ADT tuple无round writer；chosenStaticTrustCache是显式源选择，native仍未知。另一个独立软件输入把该pair改allocation10000才完成18查询/14接受/2skip到73B4C，未更改source plan。

试图复用旧21字段image后缀的全读证明真实失败：新Aux诊断ADT23字段导致72890 wrapper+8不同，保留image-reuse-attempt-v2.json；未重跑image/optional、未安装旧Frame/RAM。原C/checks保留禁用Aux即可成功的失败假设，C2复用前五已匹配C结果只新增第六控制。原target约650KB来自245632条ZVA逐字节写及trace，不含完整固件（file-backed声明2288B），无需另造轻量恢复格式。证据Q/sptm-boot-range-order/C2/checks.json及组件md。当前批次共137288新目标逻辑指令；source-control中的3条Apple MSR走社区原C，其余软件CPU/profile边界按各组件文档保留，原生BootArgs/CPU/MMU/handoff与其余组件未完成。

恢复包20261212-sptm-entry-source-main.tar.gz保全八实验目录与必要固定m1n1原C/header/register/LICENSE、原输入/target/trace/RAM/C/read-proof/错误及RESTORE，共335成员/16084763B原文/1899910B压缩，代码源518ddbd；依赖既有source-loader-prefix与physical-entry-optional包及其固件祖先。排除完整固件和so/o/pyc，打包不重跑任何检查。整体goal保持active，下一实际物理边界6B610 APSTS→APCTL/PAC key→SCTLR，main各函数ABI接缝及原生上下文仍待完成。

## 2026-12-12 PAuth、实际MMU开启与main接续

上一目标轮次为progress：PAuth五case169新原词及独立C通过；main入口真实触及首auth节点，CTRR gather和保护范围已新增实现。用户问答回合复用了既有证据，没有新增执行；本轮继续实际入口。

假设：同域PAuth producer之后，标准SCTLR由真实Unicorn UC_TLB_CPU接管、实际16KiB根表驱动取指；固定m1n1的S3_4_C15_C12_0原通用shadow可支持该明确软件域返回high-VA main。预期原始指令路径和raw C seed/tables/control/PAuth/tail一致，缺vendor/debug/ordering精确停止；拒绝high-VA alias、原target Frame/RAM安装进C、强行填native寄存器以及架构/读写不一致。标准stage1由CPU负责，未调用m1n1尚未接入的MMU-on hypervisor shadow-builder，两者角色分列。原target先保存再独立C对照，已过旧scope不重跑。

结果：PAuth五case169新原词（138 Unicorn/31原社区模型）及raw独立C通过，正常实际68词到6B748，十标准key/MPIDR/metadata relocation由producer产生；APSTS0仅一轮、warm真停6B6D4→6B7AC。软件backend SCR30401/HCR30080000000与社区host分bank，MPIDR试写被UC忽略后按实际只读值80000000声明，原失败/input纠正保全。证据Q/sptm-entry-pauth/。

实际MMU probe最初在6B74C fetch异常；原Unicorn2.1.4源码arm_el_is_aa64读取SCR.RW/HCR.RW，16KiB walker直接由TCR选择。显式SCR501/HCR80000000后原MSR+ISB+high-VA NOP三词通过，ID仍1124，无引擎修改。随后真实PAuth原ancestor续接四case49新逻辑词（47 UC/2原m1n1 shadow），独立C raw seed→tables→control→PAuth→MMU全过；正常23词/8 actions真实RET到FFFFFE00186F7638，MMU实际使用自产原16KiB表，只有物理image mapping。缺vendor/debug/order依次精确停6B788/6B77C/6B74C，后者保留已退休SCTLR写。十标准key、definedGPR/SP/NZCV/全部访问/overlay/架构事件及partial strict一致。源固定vreg S3_4_C15_C12_0原shadow产0→18，native语义未知；标准stage1由UC处理，未调用m1n1 MMU-on hypervisor shadow-builder。新live C continuation seam供main同Bus消费者使用，旧scope未重跑。证据Q/sptm-entry-mmu/及组件md。

并行CTRR十二case16460新原词/C通过，28060逻辑前驱词（唯一14030）全读证明复用；5574公共访问/诊断/RAM/架构匹配。真实74DB0 gather调76524，source21自产十二字段，native bank到766C0首MSR严格停；独立fresh m1n1 bank+显式maintenance域完成16actions返回74EFC。原T8132模板真缺586F8，声明模板node ABI后仍缺CL4-rx，不拿source21 RAM填它。首次编译warning失败保留C/，修正C2未重跑original。证据Q/sptm-boot-ctrr/C2/checks.json。整体goal active，完整main/native启动及其余约定组件未完成。

恢复包20261212-sptm-pauth-mmu-ctrr.tar.gz保存PAuth/MMU/MMU-probe/CTRR四目录166成员、3744419B原文、1545543B压缩，代码源0b5ea7e，依赖fde3a6f及entry-source-main与此前固件/固定m1n1；含全部原输入/原target/Frame/keys/overlays/trace/C对照/源缓存/后端失败/RESTORE，排除so/o/pyc及完整Apple镜像。打包未重跑检查。

并行post-CTRR真实74EFC..74F90十case1281新原词/C通过，74067逻辑旧词（唯一14787）读证明复用、11546公共访问及RAM/strict/架构一致；实际A51A8=3000100000，AVAILABLE(kind0) PA3000100000/pages3FC0，PHYS_SLIDE(kind11) PA3000000000/pages800，count0→2/phase5→13，真实pending88770四参数匹配。原community输入续接2词缺BootArgs.memSize；正向另声明四BootArgs字段和caller X21/X28 ABI，未提供caller时真实74F78 unaligned atomic停点保留。源模型仍native false。证据Q/sptm-boot-post-ctrr/C2/checks.json。

源lookup定位到固定m1n1 HV._write_boot_args1823..1837/call2252，以及HV.start2327..2330最终ADT序列化/写入。AuxKC没有默认sentinel；TrustCache原取live ADT pair，当前F600为显式file-backed选择，后期writer无round操作。连续source pipeline仍先缺live RTBuddySeg/SEPFW/preoslog及可能LPOL；未把静态文件宣称为运行态tuple。接下来实现原BootArgs writer的独立函数ABI并保留连续native缺口。原文路径和调用链补入sptm_boot_range_order.md。

运行环境事件：C盘可用空间0导致两个尚未执行的新脚本write_text截断为0B；agents停止新增写入，各scope无存活guest进程。只读统计Q逻辑总大小2869967469B，未清理固件/结果/源码。项目旧结果已NTFS压缩；仅对本线程2026-12-03旧history JSONL执行透明NTFS压缩，454564519B逻辑/386367488B物理，释放约68MB。新main-fixups/bootargs-source/boot-layout-from-main结果目录在G:/Hackergame/research/apple-research-results-20261212，Q同名目录为junction；已有fixups文件先完整复制并逐字节比较，原目录另存为sptm-main-fixups-pre-storage-20261212，全部保留。WSL经原Q路径读取169168B source.json成功；未移动已有固件/WSL/Docker环境。被截断新脚本由持有完整会话文本的owner恢复，之后只执行新scope，所有新大产物落G。

环境收尾：另两份本线程JSONL及thread_history_1.sqlite透明NTFS压缩完成；后者4797800448B逻辑/2379902976B物理，最终C可用3732856832B，原逻辑数据/路径全部保留。未删除或移动用户历史/固件/项目。新增dt-initialize与adt-source也经Q同名junction落G，已有代码继续在R。

新88770真实caller后缀两target共22原词、7708组成词全读证明复用；原phase13在887A8分支到89AD0，89AE8调用94A44。独立C从raw CTRR→post重新产生同Bus后直接调用现有boot_layout_prefix，1181前缀公共访问+1新phase读、5223B RAM/架构/partial保持一致。现有C低两位判定本来正确，无需修改。真正bit1前驱为73694→72924 DT init，72954发布root/length、72970查chosen/memory-map、729A4实际LDSETL；下一步实现该producer。证据Q/sptm-boot-layout-from-main/C/checks.json。

新增原HV._write_boot_args1823..1837完整执行，并调用原BootArgs_r1/r2/r3 parse/build；独立C直接从caller原raw字节重建五字段和原Construct padding并发布，13raw+2私有对象case全部通过，6次/4960B及地址匹配。当前32B显式ABI在top_of_kernel_data offset20缺8B；完整revision2需2E0、revision3需480。真实KeyError/unknown revision/非ASCII/范围溢出/缺发布backing保留pending，没有补native数据。原source结果先保存后C，输出均落Q→G，旧scope未重跑。证据Q/sptm-bootargs-source/checks.json及组件md。连续loader仍缺live RTBuddySeg等，finalDT继续实现原ADT source parser/builder/publisher。

main完整438 fixup现已接真实物理MMU祖先：实际VA FFFFFE00186F7638→FFFFFE00186F7670，共7289唯一原词（首次hook注释失败前2词保全，后续缓存续接7287词），438slot各一次写、254实际PACIA1716及1实际PACIBSP签名，所有254签名结果与unsigned操作数不同。独立C从raw seed/tables/control/PAuth/MMU重算同Bus一次，用自身producer在保留CPU中实际MSR生成全部keys；C独立计算链解析/偏移/节点/存储，签名为显式Unicorn指令oracle边界，非native Apple PAC验证。891有序访问/69260B mutable PA RAM/255PAC事件与真实fetch/definedGPR/SP/PC/NZCV/SIMD/strict一致。24945旧原词及8218访问read-proof复用；X19/27/28/29沿reset诊断rawABI保留，逐词证明旧前驱未读未写；未消费X2..7/18保留mask，不灌target Frame。首次UC data-hook已给PA却再次翻译的annotation错误按原指令有效VA修正，原失败Frame与已退休2词保留。早期standalone高VA/MMU-off零退休失败也保留未重复尝试。证据Q/sptm-main-fixups/checks.json及C-live/all438-produced-slots.json。下一真实边界73670 phase/BootArgs copy，DT init由独立scope实现；完整native启动未完成。

恢复包20261212-sptm-main-fixups-bootargs.tar.gz保存main-entry/full438-fixups/post-CTRR/layout-from-main/BootArgs-source五目录226成员，5527936B原文/1045015B压缩，代码源339ee4d，依赖11d9ecc与pauth-mmu-ctrr包及更早固件/源缓存。G侧junction产物按实际G文件枚举，archive相对Q路径保存；含全部原输入/target/C/源快照/read-proof/Frame/RAM/失败与RESTORE，不含so/o/pyc、完整固件或用户会话历史。打包零guest重跑，整体goal保持active。


## 2026-12-12 同MMU的BootArgs、设备树与源代码接通

上一目标轮次为progress：原ADT parser/builder十三case、BootArgs→ADT五个原顺序发布case及真实main BootArgs复制两scope已新增并通过。原32B输入28新词精确停6BBD0缺PA300FFFC020/8；完整明确软件r2+424B尾部由原source writer/独立C各自产生后，245词范围含217新增、28读证明复用，298访问/71556B RAM/Frame/签名与RETAB一致，实际停73694→72924。24,945+7,289旧原词全读证明复用。原生完整BootArgs仍缺。

原linked DT initializer九case4978新词及同recipient initializer→CTRR→post→layout组合8576新词已通过；真实phase5→7→15→63，后继88A78严格缺59250/8，其writer已在既有73878 workspace组件实现。原source ADT十三case含五次601632B发布；原顺序BootArgs736B→T8132+source21 ADT300376B五case通过，容量失败保留已经发布的BootArgs。

本轮假设：同实际MMU/438/BootArgs祖先，可让72924使用自己复制出的DT字段与原source/独立C分别发布的树，真实执行relocated helpers的PACIBSP、栈保存/恢复和RETAB，并返回73698；缺后继继续严格停止。预期所有新有序VA/PA访问、partial RAM、PAC事件与定义的返回状态一致；拒绝目标RAM/keys/query结果进入C，拒绝重跑旧guest前缀或给native未知值补零。helper仅公布其API可观察状态，不冒称全volatile GPR/SIMD恢复。

并行两个独立假设：固定m1n1原_remove_oslog可从raw协处理器设备树直接完成名称/32B range删除，独立C复用现有ADT处理并匹配原结果/错误顺序；既有workspace/bzero可显式重定位并接profile8，保留真实PAuth和未知DCZVA停止。只执行新输入/改变行为，旧已过scope不重跑。root负责io/debug共享适配；各agent保留失败现场后从自身已退休Frame继续。


实际MMU DT结果：原source21+IPSW模板156原词，全部56有序访问/372140B RAM含私有栈与signed LR匹配C；首template长度80000011被72654按真实u32消费，在7269C→79418拒绝，phase1保留。固定m1n1 adt.py392..400将bit31视为模板字符串，784..794原样重建；HV.init1425实际读self.u.get_adt()运行态树。原IPSW模板求值不属于现有source-loader，新增resolved runtime ADT前置依赖，未清原输入标志。明确无模板递归软件树独立原source/C发布后939原词真实RETAB返回73698，phase3/node真实写出；330全有序访问/72196B全overlay/34 PAuth事件通过，X19..29/SP与signed LR实际保留。旧32479词全读证明复用。最初C缺strcmp的6BE10签名及6BE40/6BEF4认证，root按原词补齐property实际SP/LR72758；保留C-v1，C-v2只重算改变实现，原target不重跑。全部私有栈已离线纳入最终checks。

原m1n1_remove_oslog完整method+原ADT解析构建及独立C五case通过：8次匹配、5完整/部分对象快照、3次发布。真实T8132模板无匹配保持299284B；软件树覆盖只删首token、遍历直接nub、名字先退休、32B slice截断及range缺失/None保留部分修改。既有ADT C parser经本文件桥接复用，未另写通用parser。

下一main真实randseed header已接：73698..736C8共35新原词，复用共享memmove新scalar路径和checked veneer6DC30，读8B randseed并写A5084，真实PACIBSP/RETAB两事件，最后BL751F0 pending。所有2有序VA/PA访问/72204B全物理RAM及定义的CPU一致，33418旧词全读证明。DT后volatile/SIMD显式unknown，C输入用诊断poison，逐新原词regs_access证明从未消费未知；真实先定义的x0..3/6/16/19/LR、保留x20..29/SP、最终NZCV比较，未声称全SIMD复原。证据Q/sptm-main-seed-header/checks.json，目标先保存再C。Claude一次无工具咨询支持按实际read/write传播valid mask；LR单独按本域真实签名/认证结果处理。

接下来三个新scope：memmove同实际MMU的8B/17B/缺源/checked overflow，复用已有C引擎只验证新scalar行为；workspace/bzero显式base与active PAuth，改用实际MMU祖先而非高VA/MMU-off猜bank；751F0真实seed查询→复制→擦除/超长拒绝。均先保存新原词，再C；不重跑旧guest，不成功服务缺失seed或native状态。


组合观察器修复：root C-v1把live list直接放入父scope结果，后继callback追加使父main事件255显示274、DT330/34显示332/36。真实消费者对照已通过，但父段元数据串段；原C-v1保留，fixups/BootArgs/DT/header在调用continuation前冻结各自结果，reader/CPU/callback继续共用。新C-v2复用同35词target重算，scope分别891/255、298/2、330/34、2/2，完整消费者对照仍通过，guest重跑0。header已导出live continuation，定义mask及SIMD未知状态一起交给后继。

新memmove relocated四case通过，共64新原词：checked8B、veneer17B的实际签名/认证与完整31GPR/SIMD/SP/NZCV/VA-PA/RAM/keys匹配；缺源保留已退休8B后在6BCD8严格停；oversize真实B.HI到6DC4C。32234旧原词全读证明；首次错误低PA caller输入保全，新输入使用自产页表实际映射的VA和DT reservation中的raw存储。通用actual-MMU helper driver由workspace复用，停止高VA/MMU-off bank猜测。证据Q/sptm-memmove-relocated/mapped-dt/checks.json。


本批代码d192c0c已推送私有分支。恢复包20261212-sptm-dt-main-source.tar.gz从实际G目录收集八个已完成scope，517成员/25853826B原文/3120917B压缩，源d192c0c、依赖749bab3及main-fixups-bootargs与此前恢复包。保存全部原输入/源码结果/机器码target/Frame/keys/全栈RAM/有序访问/读证明/失败和C源码快照，附RESTORE；排除so/o/pyc及完整Apple执行镜像，未重跑guest。workspace relocated和entropy仍在执行，未把未完成结果列入该包。


静态源码消除BootArgs边界混淆：实际SPTM7368C传0x488，公开XNU arm64 boot.h与m1n1 r3均止于memSizeActual@478、总长480；XNU自己的814F6D8复制480再发布const_boot_args。STATE旧句误把后者归给SPTM，现已更正归属；SPTM额外8B语义仍未知，公开boot_flags已在470内，不能据此命名额外字段。没有新guest或旧scope执行。


新actual-MMU workspace/bzero两case16388新原词/C通过，32234祖先词CPU/原字/全读证明复用：source21 BootKC-rs PA30058F4000/span3C000的明确函数ABI，实际startFFFFFE00158F4000/endFFFFFE0015930000，正向15876词、245810有序访问/315348B全部RAM/18PAuth/3838次DCZVA与C一致到73914；未知策略512词在6BA24停，已退休范围/vector store保留。主main连续caller仍未接，原高VA/MMU-off失败均保留且诊断模式只读。C复用真实MMU helper harness，未重跑旧linked原词。

新751F0 entropy三case共3348新原词/C通过（含加入random-seed64后实际DT新树967词）：缺seed691词/265全访问在752FC→94A84真实诊断；seed64 875词/340全访问/72460B全RAM/36真实PAuth，复制01..40后源64B全零，RETAB返回736CC；capacity32 815词/297访问真实752CC→94A84诊断，全逃逸栈一致。旧DT939及header35均按实际输入/defined寄存器/全部读取证明复用；改变树的原DT967词只执行一次，容量控制复用该祖先，未移植未知volatile/SIMD。

entropy首次C-positive暴露真实环境适配缺陷：父write先提交Reader后CPU mem_write遇未映射ADT物理page，异常被ctypes吞掉。C-seed64-v1标记无效保留；v2局部严格map通过；root新增Domain.write_physical统一方法，只从本C raw/自产已知字节初始化物理CPU page，CPU写成功后才提交Reader，UC错误转Unbacked；fixups/BootArgs/DT共享write全部调用此法。最终C-seed64-v3使用统一方法，重用同875词target完整通过，未新增guest。该修复与真实seed擦除一起验证，旧scope不重跑。下一主caller736CC长度发布与cl4-entropy查询尚未接；native finalDT/完整BootArgs/entropy及后续组件均未完成，goal保持active。


代码457cdb2已私有推送。恢复包20261212-sptm-entropy-workspace.tar.gz保存workspace-relocated/entropy两目录383成员、8352591B原文、1146324B压缩，源457cdb2，依赖9ffb9c1与dt-main-source及更早包；保留全部原输入/target/Frame/keys/RAM/读证明/失败/C源码快照/RESTORE，排除so/o/pyc和完整Apple执行镜像，零guest重跑。STATE压缩为短当前状态，完整旧事实明确继承Git457cdb2:STATE.md，各原文件/结果均保留；下一主caller736CC尚未接，整体goal active。

## 2026-12-12 main entropy and workspace continuation
- Hypothesis: the preserved seed64 return at736CC can publish its length, consume a second chosen cl4-entropy property, follow the optional ASMB branch and enter workspace on the same recipient. Parallel work owns entropy tail, ASMB and relocated range/order; root owns continuation-state propagation and composition.
- Expected: new original words only, original targets saved before independent C; raw DT additions produce their own DT ancestor, unchanged ancestors reused by full ordered-read proof; all RAM/access/PAuth and defined CPU state match.
- Reject: helper query globals transplanted into main, target Frame/RAM/keys supplied to C, unmodelled volatile registers marked valid, native-boot claims from explicit software DT inputs.
- First subexperiment: reuse the saved original15876-word workspace target to check the new success-boundary GPR-state API; C independently recomputes all earlier producers, no original guest reexecution.
- Result: workspace continuation-state API passed against saved15876-word original target. All13 exported GPRs (0,8,19..29), SP/PC, ordered accesses/VA-PA/PAuth and complete physical overlays match; zero original guest words rerun. X30/NZCV/SIMD remain invalid. Evidence: Q/sptm-main-workspace/abi-state/checks.json.
- Result: entropy tail missing/128B cases passed750/914 words; positive changed raw tree separately produced953-word DT and875-word first entropy. ASMB four cases passed2569 words. Relocated range/order two cases passed10145 words at the source21 missing-Aux and explicit-control A00 gap boundaries.
- Result: actual same-main ASMB→workspace passed17790 original words (43-word saved adapter checkpoint plus17747 newly executed),246278 ordered accesses/319609B fullRAM/82PAuth/3838DCZVA and13knownGPR/SP/PC. New source21 raw-tree DT/first-entropy/tail snapshots also match the one C composition. No helper ABI query globals/Frame were installed at the join. Evidence Q/sptm-main-workspace/same-main/C-v1/checks.json; next actual caller is73914 range/order.
- Result: actual same-main workspace→range/order passed4354 new original words,903 ordered accesses/146PAuth/319609B fullRAM; all13 known entry GPRs/SP/PC match. Source21 stops at actual73AA0 NULL/8 after four accepted pairs, without caller register or query-global overrides. Tail914 and workspace17790 original words were only fetch/read/VA-PA proof replayed. Evidence Q/sptm-main-range-order/C-v1/checks.json.
- Recovery: 20261212-sptm-main-entropy-asmb-workspace-range.tar.gz preserves625 evidence files from five scopes (15084592 raw bytes;2220519 compressed bytes) plus MANIFEST/RESTORE; source4e172ac, previous checkpointa889e7f. Original targets, failures, raw inputs, C source snapshots and complete CPU/RAM proofs are retained; regenerable binaries/full firmware images excluded. No guest or C scope rerun for packaging.

## 2026-12-12 active image and runtime descriptor continuation
- Hypothesis: after the proven source21 missing-Aux stop, a separately declared raw-map control (AuxKC disabled, allocation-sized TrustCache pair, own software BootArgs slot) can execute the complete real range loop and produce actual image/optional/runtime descriptor state on one main recipient.
- Expected: original/C whole ADT writers publish those raw edits; no caller register/query-global or completed-state injection at any join; complete words/accesses/VA-PA/PAuth/RAM and defined GPRs match. Native admission remains false and TrustCache padding bytes remain unknown.
- Independent workers implement explicit-base/profile8 image+883D4, optional+runtime and range-success state export. Root owns controlled raw producer and full main composition. Preserve the default source21 boundary; no old passed guest is reexecuted.
- Result: range-success state passed12996 new words; image/883D4 normal+count-limit cases passed20671 words; optional/runtime missing-required+normal+count-limit cases passed5272 words. All ordered VA/PA accesses, PAuth/private stacks, complete RAM and exported known state match.
- Result: the actual main continuous controlled-raw case passed32297 new words through74D38:5824 ordered accesses,1104PAuth and320213B fullRAM. It publishes19 image rows and one BootArgs row (20 total); six optional and two runtime optional blobs are absent. Known states at74664,74A6C and74D38 match. Changed raw-tree DT/entropy/tail/workspace/range snapshots match this one independent C execution. Evidence Q/sptm-main-image-descriptors/C-v1/checks.json and descriptor-products.json.
- Next experiment: continue the exact existing74D38 parent through arm-io. Expected original missing-arm-io diagnostic and independent same-recipient C match; no old original words rerun, no query-global/register installation. CTRR and post-CTRR explicit-base/profile8 implementations proceed in parallel from their own declared ABI inputs.
- Recovery:20261212-sptm-main-image-runtime-descriptors.tar.gz preserves251 evidence files/8255270 raw bytes/1390748 compressed bytes plus MANIFEST/RESTORE, source24cdfb2 and dependencyad55393. Four descriptor scopes retain raw inputs/original targets/CPU/RAM/C snapshots and failed attempts; no guest/C run repeated for packaging.
- Result: relocated arm-io six new scopes passed5088 words/1459 accesses/142PAuth with original T8132 compatible flag0 and three actual strncmp RETAB paths. CTRR two new scopes passed14787 words: unknown firstvendor766C0 retains twelve fields; explicit software community/maintenance reaches74EFC. Post-CTRR two new scopes passed601 words, preserving two descriptors and atomic OR8 before real layout/bit3 pending calls. Each compares full private-stack RAM and defined state.
- Producer fact: target DATA_CONST already supplies initial CTRR bounds at59230/59238=MAX and59240/59248=0. Subsequent88770 descriptor traversal updates the min/max according to flags20/40. Evidence sptm_ctrr_bounds_producer.md; do not install the older ABI fixture bounds in actual main.
- Result: unchanged raw software main tree follows its actual missing-arm-io path,574 original words/218 accesses/24PAuth/320221B fullRAM and exact75138→94A44 pending argument match. The571-word ordinary-word binding checkpoint at75130 was saved, extended by the three true diagnostic words and never reexecuted. C independently recomputes its entire raw lineage and consumes only the actual main state. Evidence Q/sptm-main-arm-io/C-v1/checks.json.
- Result: new raw T8132 arm-io node goes through whole original/C ADT and actual same-main producers, then9261-word arm-io→CTRR continuation passes2048 accesses/319PAuth/320486B fullRAM. Flag0,12 queries/12 fields and source cold bounds are consumed on the same recipient; real first dependency is unknown vendor766C0/D518B000, no callee pending or added bound input. All changed producers pass65840 original words, total75101; unchanged32514 ancestor words only proof-replayed. Evidence Q/sptm-main-arm-io-ctrr/C-v1/checks.json.
- Decision consultation: Claude received only a short factual summary (tools disabled); recommended preserving default native-first-MSR stop and requiring same cold vendor-bank continuity for any later explicitly declared software-shadow continuation. Adopted as an implementation constraint; hardware enforcement remains unknown. Next distinct implementation is PC-aware88770→88A78, not acceptance of vendor writes as protection enforcement.
- Recovery:20261212-sptm-arm-io-ctrr-relocated.tar.gz preserves250 evidence files/12138274 raw bytes/1671044 compressed bytes plus MANIFEST/RESTORE, sourceeca6566 and dependencyd724dd7. Three relocated ABI scopes and actual-main missing-arm-io retain all source targets/failures/raw/C/CPU/RAM.
- Recovery:20261212-sptm-main-T8132-ctrr-boundary.tar.gz preserves152 evidence files/5734500 raw bytes/816487 compressed bytes plus MANIFEST/RESTORE, source/dependency010d5f8. The whole new raw-tree lineage,75101 original-word scopes and actual strict766C0 state are retained without rerunning guest/C.
- Result: pinned original VREG_MASKED/ALIAS extension passes38 new cases plus an alias back-write on one existing Source handle. No extra CPU or host operation is created; default builds/state and old command IDs stay unchanged. Actual source macros replace Python mask storage only in the explicit new software continuation. Evidence Q/sptm-ctrr-cold-source/checks.json.
- Result: new structured PC-aware layout88770→88A78 passes338-word normal and155-word group60 cases, including real87A74 helper PAC/private frame/RETAB, all87388B RAM, ordered VA-PA and knownCPU. Outer frame stays live, no invented return. Evidence Q/sptm-boot-layout-entry-relocated/checks.json.
- Hypothesis/result: explicit same-cold original-macro CTRR admission was intended to reach layout. It passes62 newly executed words after the saved9261-word unretired-MSR boundary,2074 accesses/321PAuth/16vendor/320494B fullRAM and all source ranges/EL12/aliases. Actual next boundary is884C4→94A84: raw BootArgs top=RAMend gives zero AVAILABLE pages. The real firstAvail store survives and inventory remains20. No raw field was changed to force layout. Evidence Q/sptm-main-ctrr-cold-source/C-v1/checks.json.
- Same-cold proof: original source-call journal reconstructs its own initialized source/host without bank-field assignments and zero guest replay; C uses its existing ctx domain.source/host. Original VREG_MASKED bodies perform all12 writes; per-run handle identity is invariant, process addresses are normalized only for cross-run metadata comparison. Default native policy still strictly stops766C0; hardware enforcement remains unknown.
- Top producer finding: pinned hv/__init__.py2252 passes guest_base+image_size to _write_boot_args1830 after full sequential allocation2143..2158 and optionalSPRRpool2160..2161. Current source21 stops RTBuddySeg with used7058000, prefix cursor3009058000; final top is absent. RAMend3010000000 is the declared publication fixture input, not a recovered allocator result. Missing live segments/blobs/pool inputs remain and no guessed helper was added.
- Recovery:20261212-sptm-cold-ctrr-layout-entry.tar.gz preserves174 evidence files/3712799 raw bytes/629610 compressed bytes plus MANIFEST/RESTORE, sourcef4579b7 and dependency3f6de0e. Three scopes retain source macros/generated C/provenance, ABI layout and same-cold post zero-page CPU/RAM evidence. No guest/C reexecution for packaging.

## 2026-12-12 live layout workspace and first allocation
- Hypothesis: the proven active88770 frame can continue88A78 through workspace/metadata/page-kind initialization to allocatorBL88D1C, and its first actual87334 allocation can consume that same recipient's own counters and metadata.
- Expected: explicit raw function-ABI inputs are declared before either execution; original words run first, independent C produces all intermediates; ordered VA/PA accesses, private stacks, PAuth, complete mutable RAM and known CPU match. The actual-main zero-AVAILABLE/native-vendor stops remain separate.
- Rejection: final top guessed from the incomplete loader prefix; completed workspace/metadata, target RAM/CPU/keys imported into C; skipped PAC/private frame; invented allocator success; rerun of unchanged original ancestors.
- Parallel implementation: explicit-base/profile8 allocator; active-frame workspace/metadata continuation. Root connects the resulting allocator call on the same recipient and preserves new evidence only on G-backed output directories.
- Result: relocated allocator pool0/pool2 plus explicit metadata-provider refusal passed2838 new words;2790 earlier default-provider control words retained. FinalC-v2 reuses saved targets, and all private-stack/VA-PA/RAM/known-state comparisons pass.
- Result: live layout workspace/metadata passes5153 local words plus17990 full-software-RAM words. The full case produces262144 bytes of metadata,19 descriptor-page kinds,16 metadata-page kinds and16 checked workspace pages with4094 actualDCZVA; all349572 mutable physical bytes match.
- Result: same-recipient layout→first87334 allocation passes1396 new words after saved17990,19386 total,264730 accesses and365956B fullRAM; true return88D20/PA30086A4000. The initial PAuth summary label included4094 DCZVA events; report-v2 derives the correct85PAuth/4094DCZVA counts offline from retained records. No guest or C execution is repeated for this reporting correction.
- Scope: native BootArgs/runtimeDT/finaltop/vendor-enforcement gaps remain. Goal was paused by the user;2026-12-13 request authorizes committing/pushing these existing results and recovery evidence, with no resumed research runs.
- Recovery:20261213-sptm-layout-first-allocation.tar.gz preserves188 evidence files/12817918 raw bytes/1310743 compressed bytes plus MANIFEST/RESTORE; source5b1bfe3, previous checkpoint39c5a23. All three new scopes retain inputs/original targets/C records/private stacks/source snapshots/failures and corrected statistics. Packaging executes zero guest or C runs.

## 2026-12-13 live layout roots and page-table continuation
- Hypothesis: the saved successful first-allocation recipient can continue88D20 through sparse/root/second-root/pool2 and auxiliary inventory to88F14, while independent C consumes only its own live allocation state and metadata.
- Expected: original executes only new words after its own19386-word checkpoint; C independently builds its entire raw lineage and passes its actual states between implementations. All ordered VA/PA accesses, private-stack RAM, active PAuth and defined CPU match. Outer88770 remains active.
- Rejection: completed roots/pool records or target RAM/Frame/keys imported into C; old passed original scopes rerun; hidden pending helpers treated as success; native-main continuity inferred from this declared function ABI.
- Parallel work: live layout inventory, relocated table reserve/commit, relocated leaf/permission routines. Root owns same-recipient integration. New evidence is retained in fresh G-backed paths; native final-top/vendor/runtime-DT boundaries stay as recorded.
- Result: same recipient88D20→88F14 passes29682 newly executed original words after its saved19386-word checkpoint,49068 total. All295686 accesses/607228B mutableRAM/647PAuth and known CPU match. It independently produces root30086A8000, second root30086AC000, ten pool2 pages,254 freelist nodes and10 cleared records. Outer88770 stays active. Evidence Q/sptm-layout-inventory/C-v1/checks.json; duplicate agent C record is preserved and no further run of this scope is needed.
- Next: consume those exact live C roots/metadata in88F14→89028 descriptor reservation and2048 protected-window calls; original resumes its own49068-word checkpoint. The harness instruction budget is extended for this new loop only; raw inputs and firmware semantics are unchanged.
- Result: explicit-base/profile8 table reserve, same-memory commit and missing-root scopes pass3290 new original words/4392 accesses/26PAuth. Reserve genuinely allocates L2/L3 pages and returns88F94; commit publishes its metadata-selected leaf and parent refcount before strict88208 DMB. Leaf normal/missing/writer scopes pass342 words, including actual writer PTE store87820 before strict87824 DSB. All private RAM/VA-PA/keys/known state match; these scopes require no rerun.
- New boundary: continuous layout reserve reaches pool1 allocator clearing VAFFFFFE0010100000 and actual Unicorn raises a CPU data-abort at6BAC0. The first failed attempt also exposed an LDADDH hook annotation using VA+2 for the write callback; the original instruction uses the same address for both callbacks. Its original before-frame/Reader and all retired words were retained. The new failed scope is being exposed as a precise unretired store boundary; passed49068-word layout ancestors are never reexecuted.
- Result: the continuous inventory→reserve scope passes3642 newly retired words/52710 total,300187 accesses/639996B RAM/674PAuth. Four page reservations complete. The fifth commits pool1_used=1 and kind9, then strictly stops at6BAC0 on the first8B mapper store beat. Original TTBR1=3008730000 has L2 slot3008734040=0 for VAFFFFFE0010100000; faulting code remains mapped and its bytes remain000000AD. Offline original Reader reconstruction matches842 reads. The next missing producer is that32MiB VA interval's mapping, not an invented allocator return.
- Recovery: exposing the previously captured CPU abort as a rich before-store strict snapshot repeats2090 words from this failed new scope; this count is retained explicitly. Passed49068-word ancestors execute0 words. The original LDADDH annotation failure, actual CPU abort, normalized target and independent C all remain saved under Q/sptm-layout-reserve. No further check of the passing inventory/table/leaf scopes is needed.
- Recovery archive:20261213-sptm-layout-roots-tables.tar.gz preserves225 evidence files from five scopes,19869304 raw bytes/2103215 compressed bytes, plus MANIFEST/RESTORE. Source86cbb95, previous pushed8eb3593, depends on the first-allocation archive and its chain. Includes both duplicate inventory C records and both original reserve failures. Excludes27 regenerable binaries/empty logs; no guest or C runs for packaging.

## 2026-12-13 source workspace and permission-maintenance successors
- Previous goal turn classification: progress. It implemented live roots/inventory, relocated table/leaf functions and same-recipient reserve with saved independent comparisons; pushed7c39d3d.
- New source evidence changes the next action: cold entry intentionally skips the first32MiB; full-ram function fixture moved its hand-declared workspace into that gap. The missing L2 record is confirmed, but no additional cold-map producer is missing for the source workspace. The existing73878 producer consumes source21 BootKC-rs=(30058F4000,3C000) and publishes mapped59250/59218. Native finaltop/runtime blobs remain separate dependencies.
- Hypothesis: replacing only the new case's raw workspace-bound overrides with actual workspace-query/clear execution, and deriving its workspace descriptor from the same raw BootKC-rs, lets same-memory layout/pool1 consume its own valid14-page workspace and proceed past the old fault.
- Expected: each side computes bounds from raw source21 property/virt/phys on its own MMU/full438 recipient, then enters a declared layout function ABI; no completed bounds/RAM/Frame/key import. Old unmapped fixture stays preserved. All ordered VA/PA/RAM/PAuth/defined CPU match through next actual stop.
- Parallel independent implementations:86C4C TLBI/SYS dispatch and87B68 page-kind transition with explicit-base/profile8/private frames/state; hardware actions remain explicit and unknown actions stop before effect. Original target precedes independent C; no passed unchanged original scope is rerun.
- Result:86C4C dispatch passes six new cases/441 original words/119 ordered accesses/19 realPAuth. All85684B of each recipient RAM, VA/PA paths and knownCPU match. Actual zero-page RETAB and bad-alignment94A84 remain distinct; nonzero requests stop before action20 issue, emitted0. Evidence Q/sptm-tlb-dispatch-relocated/checks.json.
- Result:87B68 transition passes three new cases/316 original words. Matching kind2→8 retires metadata and PTE stores before strict87824 DSB; mismatched kind skips and returns; zero pages reaches actual diagnostic. Direct594E0 read at87C40 is preserved rather than inserting8C08C. UnknownX4 remains unknown. Evidence Q/sptm-boot-retype-relocated/checks.json. Restricted8789C is next independent implementation.
- Result: actual source21 BootKC-rs query/clear/publication plus the explicit raw layout ABI completes all2084 reserve calls, including2048 protected pages.291912 new words/643795 accesses/902312B RAM/4859PAuth pass; raw bounds declarations0,14-page source workspace uses one pagePA30058F8000. Original indexed-LDRB harness failure was retained and resumed rather than replaying passed ancestors. Evidence Q/sptm-layout-source-workspace/checks.json.
- Result: same recipient89028 descriptor commit passes381 additional original words,292293 total,643954 accesses/902312B RAM/4872PAuth. Both first-descriptor PTE/reference updates precede strict88208 DMB. Original checkpoint saved before C; passed original guest words reexecuted0. Evidence Q/sptm-layout-commit/checks.json.
- Hypothesis: the existing explicit single-PE synchronous Normal-RAM barrier model can admit the relocated88208 DMB/8820C ISB and complete all descriptor commits in the same live recipient. No device/DMA/asynchronous observer or changing bound-code context is admitted. Original resumes its own strict snapshot; independent C recomputes raw producers. Reject any RAM/VA-PA/PAuth/knownCPU/event mismatch, additional raw roots, native completion assertion or replay of passed guest words. Evidence will be Q/sptm-layout-commit-serial.
- Adapter correction: the new original reaches89094 after2805 additional words,295098 total. The first C attempt stops before its main scope because the old globalbarrier_domain key was overwritten by the leaf profile. The new isolated scope retains that ancestor profile and usesleaf_commit_barrier_domain. The saved original suffix used identical parent memory/CPU/words and identical leaf profile; its successful2805 words are reused, not reexecuted. Failed build/evidence stays in the first scope.
- Parallel results:8789C unmap passes612 new words in three cases, preserving PTE-clear then page-table-page halfword reference decrement, strict unknown-atomic admission, and actual underflow diagnostic. Integrated87B68→8789C adds286 passing words,109 accesses/8PAuth/85768B RAM, with targetkind2→1/PTE0/ref2→1 retired before8792C DSB. No old guest case reexecutes.
- Parallel results:877A8 writer→explicit serialized software DSB→86C4C dispatch passes224 new words/78 accesses/6PAuth/85752B RAM, strictly before86EE0 VAALE1IS issue. OperandFFFE0018660 and emitted0 match. software_dsb_domain leaves ancestor and native/default unknown contexts intact. Evidence Q/sptm-permissions-tlb-relocated/checks.json.
- Parallel results:88618 regions merge/profile8 passes234 new words across three cases. Real frame/PACIA(X16,X17)/AUTIBSP and exact pending886A8→6D014 match; unknown PACIA and zero-inventory diagnostic preserved. No generic CPU qsort is substituted with the old profile7 semantic sort. Evidence Q/sptm-boot-regions-relocated/C-v2/checks.json.
- Parallel results: fixed m1n1 loader2117..2161 tail algorithm passes seven new source-AST comparisons, including exact ordered optional/runtime copies, publication failures, partial-copy retention, BootArgs reservation and SPRR pending. Software complete inventory adds nine rows and allocation candidate3009080000; top_of_kernel_data remainsNone until actual late2252 publisher. Evidence Q/sptm-loader-tail/checks.json. These are source algorithms, not guest memcpy execution.
- Final serial result: three descriptors/18 pages commit to89094 after2805 additional original words,295098 total,645147 accesses/902312B RAM/4973PAuth. C matches RAM/paths/keys/knownCPU at first full comparison. Original logger reused PAuth's event local and duplicated each of six barrier records while adding unrelatedX17value; raw target and failedC-v1 remain intact. Offline normalization verifies identical pairs and actual trace-site counts, removes only duplicate/value metadata, then audit-v2 compares the saved C output with no guest/C reexecution. Six epochs match and PASS_LAYOUT_COMMIT_SERIAL_DOMAIN is saved. Next: actual89094→88618 region helper then genuine6D014 qsort dependency.
- Recovery archive:20261213-sptm-source-workspace-maintenance.tar.gz preserves11 scopes/557 evidence files,74209160 raw bytes/5154691 compressed bytes. Source130161e, previous pushed7c39d3d, dependencyroots-tables and its preceding chain. All new original/C/source snapshots and failures, raw duplicate events, offline correction and own-C reuse remain;67 regenerable/empty files excluded. Packaging performs zero guest/C executions and preserves full firmware separately.

## 2026-12-13 region merge, real qsort and late loader continuation
- Previous goal turn: progress. Source workspace/layout reservation and descriptor commits reached89094 on the same explicit function-ABI recipient; permission/retype/TLB successors and source loader tail were implemented, compared and pushed79dd6b7.
- Hypothesis: actual89094 BL88618 can consume those same produced descriptors and regions, preserve real PACIA/AUTIBSP, and reach genuine6D014 qsort without semantic sorting or memory redeclaration. Next, reconstruct the real small-array qsort closure used by that inventory, including authenticated comparator calls and private frames.
- Expected: original resumes only its own saved295098-word checkpoint; independent C derives all inputs from its raw lineage and passes its live state directly. Complete ordered VA/PA/private RAM/PAuth/defined CPU/pending match. Raw unsorted small-array cases exercise real swaps; larger-array dependencies remain exact until implemented.
- Rejection: copied target RAM/Frame/keys, PC0 semantic sorting in profile8, guessed native runtime/finaltop, unsupported callee success, old passed original guest reruns, or claiming the overall system complete from a local chain.
- Parallel source work: continue fixed m1n1 loader2163..2252 through late mode/LPOL/oslog/final BootArgs publication using explicit source callbacks and already implemented producers. Missing runtime/native data remain missing; original AST results precede the independent implementation.
- Result: actual89094 BL88618 adds88 original words,295186 total,645180 accesses/902376B RAM/4976PAuth and exact886A8→6D014 pending. Two original-runner compile failures preserve zero new guest execution; the fixed adapter prepares only events and leaves execution/retirement with the existing runner. Evidence Q/sptm-layout-regions/C-v1/checks.json.
- Result: real small-array qsort passes four scopes/664 words. Three rows2,1,5 become5,2,1 through3 comparisons and2 full24-byte swaps; count0 returns, unknownBLRAA stops6D838, count8 retains6D23C→6D934. Real signer/comparator/private frames/keys/fullRAM/knownCPU/SIMD match; semantic sort and successful callee services are zero. Evidence Q/sptm-qsort-relocated/C-v1/checks.json.
- Result: same live layout independently consumes genuine qsort and returns89098 after341 new words,295527 total/645334 accesses/902388B RAM. Three realBLRAA events were omitted only from the summary counter; existing reports are preserved and corrected offline4980→4983 from unchanged target architecture_events, with zero guest/C executions. Evidence Q/sptm-layout-real-sort/auth-metric-correction.json.
- Result: standalone phase/header switch three cases pass1178 new words: normal1165 reaches89384 DSB after3 RO conversions, missing atomic domain stops8909C before RMW, duplicate-phase12 words preserves RMW then actual diagnostic. The later continuation guard and partial property-helper state repair are exercised by the new live missing-property scope rather than rerunning passed cases.
- Result: same layout phase suffix adds169 original words,295696 total/645386 accesses/902388B RAM/4990PAuth, phase173 then actual72904→94A44 because unchanged raw source-workspace node lacksSPTM-ro. C-v1 ctypes type failure is preserved; C-v2 compares full RAM/paths/keys/PAuth and known partial helper CPU with zero target state imported. Evidence Q/sptm-layout-switch/C-v2/checks.json.
- Result: real6D934 median closure six scopes pass553 new words/259 ordered accesses/27PAuth. Cases chooseA/B/C, equal choosesC; unknownBLRAA stops6D9B4, upper-bound pointer stops real6DB08 BRK. Each85812B fullRAM/VA-PA/key/knownCPU/SIMD matches, normal return6D240. Evidence Q/sptm-qsort-median-relocated/C-v1/checks.json. Large-array partitioning remains next.
- Result: late fixed-source2163..2252 eight scopes compare236 events and2097152B RAM; two publish736B revision2 BootArgs at300907C000 and only then top3009080000. Missing entropy/LPOL/AMCC, badDER, oslog partial failure and rejected write retain exact state. Final source2327..2330 ADT four scopes compare2293760B RAM; positive publishes3664B at300863C000, missing/zero host capacity and7-byte partial publication preserve exact source boundaries. Gap2254..2325 hardware/caller operations remains explicit. Evidence Q/sptm-loader-{late,final-adt}/checks.json.
- Next hypothesis: compose these source-published bytes into the recipient before the original SPTM BootArgs consumer, using a strict retired-publication view. The writer emits736B while target copies0x488=1160B; remaining424B cannot be invented from A5 backing. Preserve source192B CL4 entropy, TrustCacheF600/A00 gap and inherited host BootArgs/native missing inputs. Parallel new qsort-large closes the true median caller and partition dependencies. No old passed original guest scope is reexecuted.
- Recovery:20261213-sptm-regions-sort-loader-publication.tar.gz preserves8 scopes/556 files/59803386 raw bytes/3992673 compressed bytes; source7818d6f, previous pushed79dd6b7, dependency source-workspace-maintenance and preceding chain. All original targets/independent records/partial failures/source snapshots/corrected summary remain;64 regenerable/empty files excluded. Packaging performs zero guest/C runs.

## 2026-12-13 source handoff, large qsort and actual CPU TLB boundary
- Previous goal turn classification: progress. Saved live phase C-v2 PASS, fixed only the BLRAA summary metric offline, committed implementation7818d6f and pushed full recovery checkpoint30be159.
- Source finding changes the handoff experiment: existing writer already supports revision3=0x480 (1152B), with all15 old cases confirmed. The736B size belongs to the selected revision2 software raw input. Existing target6B010 reads the entire first64-bit word, signed-compares against3 at6B014, and onGE reads+480 at6B01C. Its value is the debug-record pointer, initializing magic4D545053/version2/zero fields and publishing6A020 when present. Original native Revision and pointer stay unknown; source u.ba copies its inherited runtime revision. No guest/test is rerun for this source finding.
- Handoff hypothesis: the same newly produced raw source handoff can feed target consumers with a strict retired-byte view. Revision2/version0 reaches main's missing424B boundary; revision3 reaches the earlier cold-entry missing8B debug-pointer boundary. Expected exact partial writes, full recipient RAM and source/target independent state; reject padding/source backing treated as published bytes or arbitrary debug-pointer zero.
- New large-qsort result:104 additional original words consume real6D934 median and return6D240 on the prior count8 recipient, then stop6D274→6DC10 with actual return6D278 and argumentmask3. All97 accesses/85836B RAM/6PAuth/knownCPU match; old81+32234 original words only checkpoint/proof reused. Evidence Q/sptm-qsort-large-relocated/C-v2/checks.json. Continue thunk and real partition/recursion in a fresh scope.
- Architecture hypothesis: a minimal raw16KiB-page UC_TLB_CPU probe can determine whether actual D50883E9 VAALE1IS has an observable effect on cached translation after a leaf change. Reject host-side tlb_flush substituted for the target instruction, or completion/native claims from issue retirement. If no cache/unsupported semantics prevents distinction, preserve that observation and keep action20 unknown. No old guest scope runs.
- Result: source handoff three scopes pass409 new original words. Source r3 physical cold entry branches to actual6B01C and stops after8 retired words on PA300907C480/8B. The separate r2/r3 main function ABI cases retire162/239 words, preserve source publication and partial memmove, and stop6BBF0/6BC04 on424/8 missing bytes. Complete mutableRAM/VA-PA/PAuth/knownCPU/SIMD compare; no debug-pointer zero or raw backing admitted. Evidence Q/sptm-loader-handoff-publication/handoff-checks.json. C-v1 knownX6 overpromotion artifact retained; C-v2 corrects only the mask and reuses target.
- Result: minimal UC_TLB_CPU probe passes observable localTLBI causality. After actual guest PTE remap, no-TLBI control still readsPA1; realD50883E9 thenDSB/ISB readsPA2. StaleRW store commits before secondTLBI, and subsequentRO store raises interrupt4 without commit.16 new instructions,15 retired+1fault; two realTLBI, no hostflush. Initial wrong36-bit geometry failure retained; valid39-bit/16KiB input succeeds. Backend ESR/FAR/ELR stay0, so full architectural exception entry remains unsupported. Evidence Q/sptm-tlbi-cpu-probe/result.json.
- Next: admit only the proven live-CPU single-PE software action20 domain in a new writer composition, then actual87840 DSB/87844 ISB/epilogue/RETAB. Existing same-recipient PTE writes already synchronize the domain CPU's physical pages. Keep default/native unknown and compare all side effects and issue ordering; do not infer hardware completion.
- Result: eight-row partition continuation passes701 newly executed original words after saved185,886 scope words total. Actual6DC10 thunk,6DB0C full-row swap,partition and6D68C bounded insertion return89098 with17 comparisons/2swaps and no pending. All316 accesses/85836B fullRAM/24PAuth/31knownGPR/SP/NZCV/SIMD match. The existing qsort component gains only an additive actual-swap export. Evidence Q/sptm-qsort-partition-relocated/C-v3/checks.json. Real recursive call arms6D6C8/6D6F8 and alternative scalar-swap arms remain to implement; next raw20-row case must actually exercise recursion.
- Result: same live877A8 writer now issues realVAALE1IS, returns through dispatcher, executes87840 DSB/87844 ISB and authenticates87854 RETAB to actual736B8.12 new original words after proof-reused224,236 total/88accesses/85752B fullRAM/8PAuth match; emitted1,returned1,strict empty,knownmask7FFFFFEF preserves unknownX4. The new C LDP tail reads both beats before committing either architectural register. Evidence Q/sptm-permissions-tlb-cpu/C-v1/checks.json. Native multi-PE/DMA completion remains unknown; follow-up retype/restrict uses a separate scope and the same real CPU policy.
- Result: new raw20-row recursive case passes4699 new original words,1707 ordered accesses/86124B fullRAM/94PAuth/knownCPU.6D6C8 executes twice,6D6F8 once,4sort calls/71comparisons/27swaps; actual final20..1 preserves complete record/tag associations and RET89098. No pending or successful services. Evidence Q/sptm-qsort-recursive-relocated/C-v4/checks.json; old guest scopes0,32234-word ancestor only proof-reused. Count>=41 sampling and alternative scalar swaps remain explicitly pending.
- VM source finding: pmap_steal_memory8106340..810651C consumes first_avail79D9270 at8106400, commits cursor/pages before8106464 BL813CC90 pmap_enter_options_internal, and only then produces counters. The real mapper body is not implemented; missing-table path goes through pmap_expand→pmap_page_alloc→vm_page_grab, not an early stolen-page shortcut. Closest useful producer is pmap_init_pte_page814105C..814122C plus ptd_alloc814E924..814EAC8, consuming existing pmap_data_bootstrap PVH/PTD inventory before arm_vm_init815153C publishes first_avail. Next experiment restores that complete stock path; no old guest/test is rerun for this source finding.
- Recovery:20261213-sptm-handoff-recursion-real-tlbi.tar.gz preserves6 scopes/255 files/3374936 raw bytes/742882 compressed bytes; source252e464, previous pushed30be159, dependencyregions-sort-loader-publication and preceding chain. Includes r2/r3/cold handoff, actual TLBI causality and writer return, first large caller,8-row partition and20-row recursion with all retained original/C/source snapshots/failures;30 regenerable/empty files excluded. No guest/C runs during packaging.

## 2026-12-13 restricted retype dispatcher and producer completion
- Previous goal turn classification: progress in retained worktree. New restricted-retype continuation saved target and independent C before interruption; no original guest replay is required.
- Result: Q/sptm-retype-restrict-tlb-cpu/checks.json passes38 new original words after full read-proof of286 saved words;123 accesses/85768B fullRAM/11PAuth/knownmask7FFFFFEF match. Real8792C barrier then87944 BL86C4C reaches86C78 LDRB requiring root-frame kind at PA3008667FB2. Root metadata has no raw producer in this ABI; TLBI issued0, restrict return0, outer return0. Later C epilogues remain unreached.
- Next hypothesis: connect root metadata from actual existing87334 allocator/layout inventory rather than declaring a finished metadata byte. Select the shortest same-Bus producer with complete raw provenance. Parallel PTD stock initialization and64-record qsort sampling continue from the retained unfinished source. Reject target/checkpoint patching, successful callee service, inherited unknowns promoted, and rerunning old passed cases.
- Result: raw64-row sampling passes22067 new original words/7554accesses/87180B fullRAM/456PAuth. Three actual sample medians then the fourth median, partition and ten sort entries return89098 with381 comparisons/121swaps. Complete24B record associations and knownCPU match. Evidence Q/sptm-qsort-sampled-relocated/C-v6/checks.json; old target retained, no old guest replay.
- Integration hypothesis: real89094 BL88618 produces regions and signed comparator, then same Bus consumes full recursive qsort closure. Twenty fresh raw40B descriptors require recursion; reject completed region declarations, semantic sort, comparator re-signing or target state import.
- Result: new actual layout call through region production and recursive sort passes5099 new original words/1875accesses/86932B fullRAM/96PAuth,4sort/71cmp/27swap and true return89098. Original C-v1 comparison overlooked8864C LDR Q0; retained failure. Report-v2 derives Q0 from C own read beats, compares actual SIMD and all complete region records; no target/C reexecution. Evidence Q/sptm-layout-recursive-sort/report-v2/checks.json.
- Root metadata source finding: genuine layout88DA0 calls87334(8,1,0),87544 produces kind8 then88DA8 publishes5BB30; workspace produces594E0. Old restrict root300864C000 differs from live layout root30086A8000. The existing three produced regions omit this live root, so direct composed restrict next stops8719C→8D558. Continue via sourced descriptors rather than patching a kind/region into saved state.
- Source boundary finding: main-producedSPTM-ro descriptor3008688000..30086E4000(kind2,flags28) covers root30086A8000. Existing software layout metadata3002180000..30021C0000 overlaps main BootKC-rx3002068000..300496C000. Preserve that fixture as standalone; new composition must use the already produced source top3009080000 or native final loader cursor and genuine descriptor inventory. No guest rerun.
- Recovery:20261213-sptm-sampled-layout-restrict.tar.gz preserves3scopes/143files/1872854rawB/670929gzipB; source3ba914a, previouspush9138659, dependencyhandoff-recursion-real-tlbi and preceding chain. Original/C/failed reports/source snapshots preserved;16 regenerable/empty excluded, guest/C executions0.
- Result: PTE/PTD bootstrap-stock four scopes pass44428 new original words. Init/PVH/reuse273words returns twice; inventory44074words consumes629 independently produced PTDs then real814EA34→814CDE8; unknown-thread81words and unknownPAC0words retain precise strict.89688B applicableRAM/access/PAC/knownCPU/pending match; old guest0. Explicit separate active-PAuth software CPU, no nativeTTBR claim. Evidence Q/pmap-pte-page-inventory/active-pac-v2/C-v2/checks.json.
- Final source refinements only admit profile8 and use W23-width allocation boolean; PASS inputs unaffected. Final source-freeze gcc -fsyntax-only succeeds without guest/reference execution. Tested C-v2 library retained as binary because these two source refinements follow the tested build; source/test distinction is explicit in pmap_pte_page.md. Next real producer814CDE8 physical-page/zone, no successful allocation service.
- Recovery:20261213-vm-pte-ptd-inventory.tar.gz preserves33files/8616721rawB/419448gzipB; sourceb5ef30d, previouspush2370929, dependency pmap-boot-data/KC/bootstrap recovery chain plus prior checkpoint. Tested .so deliberately retained alongside final source-freeze;2 cache/empty excluded. Packaging executes no guest/reference.
- Next goal turn classification: prior turn made progress (committed b5ef30d; new PTD execution44428words plus sampled/layout closures). Continue actual814CDE8 from saved inventory exhaustion; independently plan source-produced top→AVAILABLE/layout to eliminate metadata/BootKC-rx overlap.

## 2026-12-13 actual post-to-layout caller and source-top integration
- Previous goal turn classification: progress. PTE/PTD producer/consumer implementation and its original/C/tested-binary recovery archive were pushed as2b8f789.
- Hypothesis: actual74F8C BL88770 consumes the post-produced arguments and the real preserved caller state. New additive state wrapper can retain SP/LR/X19..29, leave unknown child volatile outputs unknown and enter real88770 without ABI register reset. Full Bus/VA-PA/PAuth/RAM must match; reject imported original state or successful helper services.
- Result: unchanged phase5 post298-word target reused by full input/key/fetch/access/RAM proof;15 new words save the real88770 frame then89AD0 rejects phase13 missing bit1. No partial CPU state claimed by the entry API at this boundary.
- Result: fresh rawphase7 post→layout passes476 new original words/166accesses/88461B fullRAM/15PAC/knownmask3FF80003, actual88A78 reached with layout frame active. No raw register/SP reset or successful callee service; two descriptors and phase updates originate from ownpost. Evidence Q/sptm-post-layout-state/phase-seven/C-v1/checks.json.
- Source integration decision: source top must feed the software BootArgs writer before real73670 copy. Its initial32B stays unchanged so cold/MMU/full438 original read-proofs remain usable, but the245-word copy must be new; later read-proof replay must preserve new ambient top/source publications. New controller owns this dependency, while actual post-to-layout state API removes the former explicit88770 ABI reset.
- Address/name correction:814CDE8 is SPTM pmap_page_alloc(ppa,options), pmap_data.c455; prior single-argument pmap_alloc_page_for_kern name belongs to separate PPL source and is not this binary body.
- Result: same exhausted PTD caller→pmap allocation three new scopes pass341 original words:52 native-empty prefix stops810C364/AB481A0;249 software rawpage→actualinit/release→actualVMdequeue changes free_count0→1→0 and qstate3→4 then physicalquery8727010 lacks7AD6480 densemetadata;40 IRQ-disabled path returns shortage6 then actualouterRETAB NULL.7PAC actions/fullapplicableRAM/orderedaccesses match, oldguest0. Software PA3000100000 is a finite declared component resource, native DRAM admission false. Evidence Q/pmap-ptd-page-allocation/C-v2/checks.json.
- Recovery:20261213-post-layout-ptd-page.tar.gz preserves2scopes/104files/7043831rawB/434691gzipB; source09bfa6b, previouspush2b8f789; dependency vm-pte-ptd-inventory and previous post/MMU/full438/bootstrap chains. All original/C/readproof/frozen source/failures kept;10 regenerable/empty excluded, guest/C runs0.

## 2026-12-13 direct scalar sort and sourced main input
- Previous goal turn classification: progress. Actual post/layout caller and PTD allocation producer were committed09bfa6b and recovery evidence pushedbb1e498.
- Scalar hypothesis: raw16-row8B records exercise formerly strict direct64 pivot/crossing swap arms. Generic qsort accepts a caller-owned eight-instruction comparator; fixture code is explicitly separate from recovered SPTM and executes on the original CPU, while C independently reads its own Bus with a shape-limited comparator algorithm. Reject generic memswap, host successful comparison services or fixture words counted as original SPTM.
- Result: Q/sptm-qsort-scalar-relocated/C-v3/checks.json passes2192 originalSPTM words plus424 separately counted callerfixture words,864accesses/85804B RAM/70PAuth/allknownCPU.6D27C pivot twice,6D538 crossing six times;53comparisons/25swaps/3sort calls, realRET89098. Old exports/default88750 retained; median standalone --no-undefined build passes. All oldguest0; original/C-v1failure/C-v2pass preserved. Direct32 and equal-key side-group arms remain strict.
- Dense metadata source finding: existing libsptm_initialize87268B0 reads ArgsE8/F0 and publishes7AD6480/6488, and814F710 copies whole188B Args. Existing pmap-shared raw source deliberately has dense_table0 and different physical extent; itsglobals cannot be imported. ActualSPTM76074 exports5BB40/5BB48 bounds, Args110 points at594E0-produced16B rows. Native crossdomain link depends on corrected source-top/layout memory and real export/AP mapping. Do not add a redundant zero-table missing-read scope.
- Recovery:20261213-qsort-direct64.tar.gz preserves75files/698249rawB/206505gzipB; source18bd031, previouspushbb1e498; inherits sampled/layout/MMU/full438/source chains. Fixture words explicitly separate, all original/C/failures/source/link proof preserved;9 regenerable/empty excluded, packaging guest/C runs0.

## 2026-12-13 source top and layout inventory join
- Previous goal turn classification: progress; direct64 recovery code18bd031 and original/C evidence72b4d9e were pushed. New independent tasks use the existing sol workers and exp-loop; passed ancestor guest scopes stay read-proved.
- Source-main hypothesis: source producer top must enter the BootArgs writer before real73670 copy, survive ambient replay of DT/header/entropy, and agree with independent C. Result PASS_SOURCE_TOP_COPY_DT_ENTROPY at Q/sptm-main-source-top/C-v1/checks.json:245 new copy words,1863 read-proved words, four comparisons empty errors,92924B complete final RAM; copied58278 retains own3009080000. Explicit software analysis tree/trailer and source BootArgs admission boundary retained.
- Source-layout hypothesis: each own source top and actual source-pair883D4 descriptors can produce non-overlapping metadata/root inventory. Result PASS_SOURCE_TOP_LAYOUT_INVENTORY at Q/sptm-source-layout/C-v1/checks.json:65508 new words/541702 ordered accesses/874048B RAM/703PAC/7932DCZVA, metadata3009080000+40000 separate from BootKC-rx, roots30086A8000/30086AC000 inside own SPTM-ro. Explicit function ABI on own same-MMU recipient, actual_same_main=false. Raw source then ABI storage order documented; no completed descriptor inputs. Next88F14 actual reserve/commit.
- Scalar hypothesis: finite raw4B/8B duplicate-key inputs exercise all six remaining direct32/64 arms. Result PASS_SPTM_QSORT_SCALAR_GROUPS at Q/sptm-qsort-scalar-groups/C-v1/checks.json:5050 originalSPTM words+912 callerfixture words,2054access/148PAC/allRAM/knownCPU, actual authenticated RET89098 and complete-record multiset. Direct32 pivot/crossing2/5, each32/64 left/right equal group5/4. Default88750 and old interfaces unchanged; next misaligned/odd-width full-path arms.
- Recovery:20261213-source-top-layout-scalar-groups.tar.gz preserves3scopes/205files/20759899rawB/1761396gzipB; source3022e6f, previouspush72b4d9e. Inherits direct64, post-layout/PTD, sampled/source/MMU/full438 chain. All original/C/attempts/proofs retained;27 regenerable/empty excluded. No guest/reference runs while packing.
- Export hypothesis: the actual76024..760EC shared metadata suffix can export this source-layout recipient's real bounds/root/dense pointer. New relocated state API must retain live X8/X19/X20, scratch registers, field widths and ordered beat PCs and stop before760F0 timer. Reuse identical source-layout original checkpoint only for original, C recomputes own raw producer65k chain; reject copying a dense pointer/row/global into C or claiming full75E14/world transition. New evidence Q/sptm-shared-export-relocated.
- Unaligned result: Q/sptm-qsort-unaligned/C-v1/checks.json passes three complete misaligned4B/8B and odd9B paths with14896 originalSPTM+1368 separate callerfixture words,6033 accesses/222PAC/fullRAM/knownCPU.156/351 byte and78 word32 swap beats;342callback key reads remain within declared fields. Existing implementation needed no patch; all trueRET89098 and record/tag/payload association. Frozen checker; worker moves to actual813CC90 mapping prerequisite of pmap_steal_memory.
- Same-main result: Q/sptm-main-source-layout/C-v1/checks.json PASS_SOURCE_TOP_MAIN_COLD_CTRR_LAYOUT.1201 new words,73273 later/34342 predecessor saved words read-proved; eight producer checks pass. Source top produces AVAILABLE7136 pages and actual22 descriptors, cold CTRR12 fields complete; actual74F8C BL88770 enters88A78 with same Bus/stack/knownCPU.2385 accesses/337PAC/339826B RAM. No register/query ABI reset. Next real88A78 workspace uses main's BootKC-rs bounds.
- Export result: Q/sptm-shared-export-relocated/C-v2/checks.json PASS_SOURCE_LAYOUT_SHARED_EXPORT.51 new suffix words/34new accesses,874193B wholeRAM/knownCPU, Args108 ownroot30086A8000 and Args110 own dense VAFFFFFE0019080000 (PA3009080000). Existing65508-word original source-layout checkpoint reused only for original; C independently recomputes raw source/layout then exports. C-v1 missing parent build directory failure retained, C-v2 parent creation fixes controller. Actual suffix stops before760F0 timer with frame active; full75E14/later aliases/AP world remain.
- Source-table result: Q/sptm-source-layout-tables/C-v1/checks.json PASS_SOURCE_LAYOUT_TABLES.237961 new original words,303469 cumulative;2124reserve calls/76descriptor-page visits/2048protected pages and2commit calls/38mapped pages.648615access/923200B wholeRAM/5215PAC/7932DCZVA, explicit serialized RAM barrier epoch2/2/knownCPU all match. Own root/top unchanged, complete old65508fetch/541702access proof; actual89094 boundary reached with frame active. New synchronous continuation exposes own inventory/reserve/commit states and Bus for region production.
- Root-consumer hypothesis: use root/assigned descriptorVA from this own source-layout inventory as explicit86C4C arguments. The actual produced kind8 row should close prior86C78 missing-root-metadata and select the already probed VAALE1IS on its own live CPU. Reject declared metadata bytes, importedtargetstate, hostTLBflush and main/restrict-outerreturn claims. New evidence Q/sptm-source-root-tlbi; original prefix reused, independent C recomputes raw source/layout.
- Root-consumer result: PASS_SOURCE_ROOT_TLBI at Q/sptm-source-root-tlbi/C-v1/checks.json.75 new original words consume own actualroot30086A8000 kind8 rowFFFFFE00190A1AA0 and assignedVAFFFFFE0019FA4000, issueD50883E9 operand0FFFE0019FA4 and authenticate actualdispatcher return.541726 cumulative access/874048B wholeRAM/PAuth/knownCPU match; X4 stays unknown mask7FFB0F0F, strict/pending empty. Own source/layout prefix65508 reused only original, C recomputed; no metadata declarations or hostflush. Explicit function ABI, nativecompletion/main/restrict-outerreturns remain.
- Page inventory hypothesis: walk every assigned VA through the saved committed root. Expect distinct leaf slots but one duplicated physical page between BootArgs and AVAILABLE. Decode +4 and +8 from own snapshots and compare loader slot independently. Reject a missing PTE, wrong PA, repeated leaf slot or a candidate slot counted as committed.
- Source main result: inventory, reserve and commit pass to 89094 in serial software RAM. 539780 + 3845516 + 2230003 new words, 34798 reserves, 20 commits and 2577598 ordered accesses. Separate two-descriptor regions pass to missing SPTM-ro. See component checks and original journals.
- Page inventory result: all 13287 real leaf slots resolve, 13286 distinct physical pages. BootArgs and AVAILABLE[7135] both map 300FFFC000. Root row +4 stays zero while +8 changes 512 to 514. Saved original RAM only. Q/sptm-main-source-commit/report-v2/page-inventory.json.
- VM result: 21G93 steal to page grab strict, bootstrap virtual bounds publication and ASID input pass in their separate scopes. Q/pmap-steal-mapping/C-v4, pmap-bootstrap-{virtual,asid}/C-v1.
- Source-slot hypothesis: publish loader-owned r2 bytes at its own address, add the declared caller trailer, use the same address for ADT and the actual main copy argument. Reject changed loader bytes, old-slot reads by the copy, inherited ADT address or native entrance claims.
- Loader-slot copy result: PASS_SOURCE_SLOT_COPY_DT, actual 245 copy words followed by 953 DT words; 736 producer bytes with original cmdline plus 424 software bytes. All 1160 bytes read at 300907C000, ADT pair offset 1768. Scope starts at 73670/X1.
- Descriptor hypothesis: replay the unchanged original until the 74A6C runtime seam. The first changed 74A84 pair must produce PA 300907C000, ending at AVAILABLE. Expect no duplicated physical page across 22 descriptors. Reject any changed prefix read, altered source cmdline, imported target memory or false physical entry claim.
- Slot result: PASS_LOADER_SLOT_LAYOUT. 27790 original words re-used up to 74A6C and 4507 new through 74D38, then 10462 read-proved. 22 disjoint descriptors at 88A78. Q/sptm-main-source-slot/layout/report-v2/descriptors.json separates the prefix.
- Physical-entry result: own 736B r2 plus software trailer from physical X0 through MMU/full438, then natural X1 copy and DT. 32234 + 1198 changed-input words pass to phase3 at 73698. Q/sptm-entry-{source-slot,slot-copy}/C-v1.
- Physical-layout hypothesis: X20/X21 retain the changed physical slot across the header and entropy stack. Execute changed scopes through workspace. Expect register convergence by 73914 and prove remaining reads on each new recipient. Reject legacy-register substitution, changed reads, duplicate descriptor pages or any shared target/C memory.
- Initial same-main tree: 5493 new words through 12 regions and phase 17B, plus 8 software-ordering words. TTBR0 bank read 3008694000, second root 30086AC000; strict before 893A4 MSR. Q/sptm-main-source-{regions,ordering}/C-v1.
- XNU 21G93: MMFR1 hardware input remains strict at 8141D70, explicit field controls each execute 114 words, publish 0/1 and parse empty BootArgs three times. Outer saved frame next at 8141E58. Q/pmap-bootstrap-features/C-v1.
- PASS_PHYSICAL_SLOT_LAYOUT at 88A78. The two physical PA registers converge by 73914. 19614 changed header/entropy/workspace words, 55770 follow-up words read-proved. All eight producers plus 2385 accesses/337 PAuth/339090 bytes agree. The independently regenerated 22 records match the corrected function-ABI layout byte for byte. Next inventory uses the physical recipient in Q/sptm-entry-slot-copy/layout.
- Physical inventory hypothesis: resume each saved 88A78 endpoint independently with the same 425984-byte initial RAM contract. The loader slot and AVAILABLE last page should receive separate metadata and final translations. Reject old RAM snapshots, changed replay reads/fetches, disputed CPU state or any duplicate physical page. Compare independent C journals and full RAM at 88F14 and 89094.
- Inventory PASS at 88F14 with 539780 changed-input words, 475534 accesses, 858918 RAM bytes. Physical metadata rows 30090A41F0/30090BFFF0 are now kind11/kind0. Only commit segment 3 changed its 89074 load. The original root walk covers 13287 unique PAs.
- Regions hypothesis: both VA and PA are now adjacent for BootArgs and AVAILABLE. Actual 88618 should coalesce those rows into one 7137-page extent, with the same complete page pairs after qsort. Reject a discontinuity, duplicate PA, missing record or divergent CPU/Bus.
- 21G93 pmap outer frame: actual entry SP 09B07E40 and saved frame 09B07DD0 differ from the features ABI stack. 17 original active-PAuth words publish 88 saved bytes and reach lck_grp_init 802B5D0; absent CPU profile remains strict at 8141ACC. Q/pmap-bootstrap-frame/C-v2/checks.json.
- PASS_PHYSICAL_SLOT_TABLES. Original journals prove 5903175 unchanged words. 89074 reads the new BootArgs pair in commit segment 3, whose 172344 instructions executed again on new inputs. Independent C agrees across 2577598 ordered accesses and paths, 149518 events, 1039198 bytes, CPU/keys and empty strict/pending. 34798 reserves and 20 commits map 13287 distinct pages without aliases.
- Physical regions pass. 88618 merges BootArgs and AVAILABLE into the largest region (7137 pages); 11 sorted regions preserve 16375 physical/virtual pairs. 5490 region/phase words and 8 ordering words, 1040266B final RAM match at 893A4. Q/sptm-entry-slot-tables/regions/C-v1.
- Context hypothesis: the corrected 11-region recipient can publish both own roots on each software CPU, with matching current-bank reads and fetches at the next barrier. Check actual installed roots against the inventory and read back the two formerly overlapping translations from the installed upper root. Reject an inherited old translation, unknown hardware result or cross-recipient import.
- PASS_PHYSICAL_SLOT_CONTEXT. Both recipients publish second root 30086AC000 and root 30086A8000, two ISBs and one current-CPU TLBI, with 1040266B RAM and keys matching. Under the installed TTBR1 the two translations resolve to 300907C000 and 300FFFC000. Strict 893C4 D503363F. Q/sptm-entry-slot-context/C-v1 and Q/sptm-main-source-context/backend-opcode-probe.json.
- PASS_PMAP_ACTIVE_LOCK_GROUP_RETURN. Actual 21G93 lck_grp_init and callees return to 8141B10 on the preserved stack, 192 new instructions, 93 accesses, 5 authenticated helper returns. Q/pmap-bootstrap-lock-group/C-v2.
- Naming correction from 21G93 callsite: lck_grp_init is the public source call. The optimized target receives flags in X2 and follows lck_grp_init_flags. The next actual caller instruction is 8141B10.
- 893C4 实验：若单核同步 RAM 的 VMALLE1 收据与新根吻合，显式完成 NSHnXS 后，原指令与独立 C 应在 896A8 前产生相同的转换、访问和发布值；缺收据或异步域须停于屏障。
- 893C4→896A8 通过：1 条软件完成、399 条后端执行、89 读 8 写，7 个转换值反查各自页表命中源 PA，末指针差值 0x38000。21G93 kernel_pmap 初始化及两个实际调用通过，82 词 52 访问至 SecureDTLookupEntry。
- 896A8 实验：同一已重定位根和栈第二次调用 72924，预期目录查找成功、phase 17B→17F、RETAB 回 896AC；任一 RAM/页表路径或返回现场不一致则排除。
- 896A8→896AC 通过：954 词、220 读/108 写、34 次 PACIBSP/RETAB，节点 FFFFFE001863C1E0、phase 17B→17F、1040338B RAM 一致。修正单条向量加载的第二次访存地址。XNU C-v2 将现场移出 setjmp 所在栈帧，已用此前原指令结果核对。
- 896AC 实验：原分析树缺 /cpus，预期停 73174；独立 896A8 输入分支加入 J717AP /cpus，再走第二次 DT 和 CPU0 读取，预期命中 reg=0、三个 16B 属性并到 730A4。用两侧各自 RAM、栈、MPIDR 和有序访问判定。21G93 同时验证 SecureDTLookupEntry 能否保留未知 X28/X27 往返。
- 原树 1191 词/345 访问到 73174，J717AP 10532B /cpus 分支 4542 词/1006 访问到 730A4，CPU0 三段页数为 3/17/4；第二次 DT 返回亦通过。
- CPU 资源登记实验：首个游标对应的二级槽初值为零，预期 730A4→8829C→87DE4 进入 87334，再到 877A8。若重定位表行、已知参数、分配写入或嵌套栈不同则排除。
- 首次登记 1645 词、2152 访问，分配器 2048 笔 8B 写覆盖一个 16 KiB 物理页，X0/X1、活动栈和 1065592B RAM 一致。权限入口实验：直接交给已实现的 877A8 与 86C4C，预期从当前根的元数据得到一致请求，若依赖缺失则保留首个严格停止。
- 877A8→86EE0 新 340 词/100 访问，当前根导出 kind8，软件 DSB 后维护请求尚未发出，1065640B RAM 一致。XNU 430 词/209 访问至 phystokv，软件树缺 /defaults，返回 FFFFFFFF，X27/X28 保持未知，24B 符号栈数据通过。
- 21G93 对照：把 J717AP 原始 /defaults 追加到现有 chosen 之后，通过实际初始化重算树边界，预期查找返回 1、三个 PV 覆盖字段仍缺失；若地址、已知现场或有序访问不同则排除。原树在 phystokv 继续验证有效返回。
- 21G93 活动 pmap 已经从真实翻译结果请求 0x54000B 清零。仅补这段显式软件写入区及既有 64B ZVA 软件 CPU 输入，从首条 STP 接续；预期 5374 个 DC ZVA 加两端 128B、RETAB 后串起 PTD，任一写入、寄存器或 CPU 边界不同即排除。
- 21G93 两组通过。J717AP 原样追加3344B，5段变化6305词，查找返回1，5968词/906访问，三次各扫31属性。两组各246词/62访问完成4次地址转换；各21545词/343965访问完成清零及629项PTD发布，停814CC1C。证据 Q/pmap-bootstrap-defaults/C-v1/checks.json、Q/{pmap-bootstrap-phystokv,pmap-bootstrap-defaults/phystokv}/{C-v2,zero/C-v1}/checks.json。
- 21G93 由两条 814CC1C 现场接当前线程和 CPU0，预期各自恢复原外层寄存器、SP、返回地址并进入 814ECB0。若需搬用另一调用栈、已完成的 per-CPU 状态或未知寄存器，或有序访问、实际 CPU 边界不一致则排除。
- 两个现场各452词生产CPU/线程、410个公共访问匹配；C-v2直接调用可读C生产对象，以先前C访问序列独立对照。修正首片段保存X8被下段参数覆写，只重取该58词快照。每条活动栈再49词、29访问、6架构事件一致，尾调用进入814ECB0，首次kvtophys转8726880；实际模板10个CPU全waiting。证据 Q/{pmap-bootstrap-phystokv,pmap-bootstrap-defaults/phystokv}/zero/thread/{C-v2/checks,source-limits}.json。
- 21G93 两份活动 per-CPU 现场继续：先用明确的软件 AP DAIF 验证原 MRS/MSR 和缺映射边界；另以同一软件 AP 的 16K 表做对照，预期两次 AT/PAR 各自还原 DAIF 并产生同页内相差 0x600 的输出。若需借用其他处理器页表、注入成功 PAR 或任一可见状态不同则排除。
- 两份有效映射各70词、23次访问、15个架构事件，两个物理地址为3008D03010/3610；缺表在AT停、显式无效PTE产生PAR=80F并恢复DAIF后停8726B20。证据Q/{pmap-bootstrap-phystokv,pmap-bootstrap-defaults/phystokv}/zero/thread/ap/*/C-v1/checks.json。
- 21G93 在独立 DT 组件入口逐行执行 815BA2C..815BA5C，预期 SecureDT 读取 J717AP 十个 reg，经实际 0x78 步长写出各自 phys_id，与单独 C 解析一致。若CPU0写入缺失、非零行对不上或需引用另一生命周期RAM则排除。仅把已产生的CPU0字段供给活动pmap。
- /cpus十个独立行片段1490词，实际815C724读取各自子节点、815BA5C写row+4，C解析十个phys_id一致（0..5、256..259）。仅CPU0四字节接两套原活动栈，各7词1读至A8C8CC4，SP=09B07D70，LR=814ED40。证据上述ap/mapped/{topology-rows/checks,cpu-id/C-v1/checks}.json，行片段共用684B输出。
- 21G93 补齐 arm_init 814F9A4..9FC 的中断栈、异常栈及 CpuDataEntries 发布。旧 BootArgs 预计产生范围外的 PA；新增软件对照从 BootKC-rw 连续加载位置推导 virtBase，自 raw BootArgs 复制起验证受影响代码。若 CPU 地址与文件页摆放不符、旧访问读值改变而未重新执行或 C 与原指令不一致则排除。
- 4028B新软件virtBase=K+1E48000，自raw重跑复制与physical-prefix 565词，42902次公共访问与C相同；缺APDA停814F9C4。显式软件CPU的22词产CPU条目，原输入PA=2FEAB4C630越出软件内存，加载布局对照PA=3008D04630与__percpu文件偏移3B48630吻合。证据Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/{missing-apda,inherited,linear}/C-v1/checks.json。
- 将新增栈及CPU条目接回线性布局分支：预计新寄存器入口执行线程复制后，其365次公开访存与C同序，后续pmap各阶段可重放到原停点，栈和CPU条目保留。若任一读取不符、出现额外RAM差异或签名后现场被覆盖则排除。
- 线性对照已在新入口运行391条线程指令，365次公开访问及3个线程寄存器匹配，重放29+23+1访问到A8C8CC4，保留864299个已知字节、24个符号字节。证据 cpu-entries/linear/active/C-v1/checks.json。
- 用前一版两次独立AT输出推算只覆盖 BootKC-rw 的线性基址，再用BootCpuData所在文件区间独立预测下一页PA；对照m1n1既有BootArgs发布与三段装载偏移。若两个锚点不一致则排除局部线性控制，若三段位移不同则排除全局统一线性映射。
- 旧原指令AT和C表遍历各自的两个地址均导出K+1E48000，下一页CPU PA与文件区间独立推算一致。m1n1 writer发布K+10000000，按BootKC-ro/rx/rw装载位置线性投影分别需D970000/A0A8000/E1B8000，排除统一位移。见cpu-entries/placement-check.json。
- 从4028B线性对照的args-copy入口接入J717AP /cpus，经原始复制和PE发布，由ml_parse_cpu_topology函数入口执行到首次注册前。预期模板只写首行，显式running发布boot_cpu/boot_cluster，cpumask=64跨六核选择物理256为逻辑0。若需要注入子节点/选中编号或C字段不同则排除。
- 暂停前四个拓扑输入均已通过C对照：原模板访问1节点且boot指针空；running0访问1节点物理0；running6-mask64访问7节点物理256；running9-mask0访问10节点物理259并清cpu_config_correct。每个已选行均逻辑0，公开1456B拓扑区一致，注册尚待执行。
- 继续将三个自产行分别作为pmap函数输入绑定：预期逻辑CPU号保持0、物理参数依次0/256/259，后续7词由原活动栈到sptm_cpu_id，LR仍814ED40。若需要模拟注册成功、整块移植拓扑生命周期或原/C参数不同则排除。
- 三个拓扑输出分别接814ED38，原/C各7词均到A8C8CC4，参数0/256/259，SP=09B07D70且24B符号状态保留；见cpu-selection/*/active-pmap/C-v1/checks.json。
- 从同一BootArgs复制的真实Frame接814F730的58词cpu_data_init，随后按每次读值重放PE与已完成拓扑片段，并从真实master Frame接22词栈发布。预期BootCpuData全字段、CpuDataEntries PA3008D04630及签名事件与C一致。若旧拓扑区有受CPU初始化影响的读取、pending Frame被替换或新master需注入编号则排除。
- 四个拓扑分支合计86789原指令，4x1456B拓扑表与其余公共RAM和独立C一致。两个已选分支各58词CPU初始化接copy Frame，每次旧PE/parse/master读值一致后再22词产栈与PA3008D04630；保存selected-stacks/{joined-target,C-v1/joined-C}.json.gz。所有registration和拓扑返回仍pending。

## 2026-12-13 CPU登记入口
- 假设：保留首次解析的原始调用栈，815B890的BL可以沿request14和两层PAC帧到严格TPIDR读取；另在显式TPIDR0/GXF0软件域到真实GENTER。独立C从自产ROWS.phys_id构建X0，未知caller寄存器按origin保存，禁止移入target Frame或成功返回。预期三个running输入分别携带0/256/259；缺系统寄存器必须停7FC5368，完整软件输入停A8C8CDC且SP恢复、请求仍pending。下一实验只执行这一新增桥。
- 结果：六case均PASS，共117新原词；默认各14词停7FC5368/TPIDR，软件inactive域各25词到A8C8CDC/GENTER前。三物理号0/256/259、request14、两层PAC/栈48B及恢复SP一致。C只从自产topology取X0，其余caller按origin处理，比较有序访问、全public RAM/新增栈、knownGPR及全部opaque保留值。登记返回仍缺。已执行raw target/C各一次，已有通过结果直接复用。

## 2026-12-13 已发布线程的CPU身份调用
- 假设：active-pmap实际request19可以复用guarded pre-hook，并从既有thread producer读取当前线程的preemption_count=0，真实加为1后在缺GXF处停；显式GXF0软件域可到真实GENTER。预期同pmap原/C各自caller栈、typed未知内存及线程字段全部保留。只执行新hook，不重跑已通过登记或祖先。
- 结果：request19新增六case全部PASS，共105新词；使用已产生的TPIDR/线程记录，真实4B读取/递增/存回thread+1A8，0→1。GXF未知三case各13词停7FC537C，显式GXF0三case各22词到GENTER且恢复SP。保留各自实际pmap完整state、24 opaque栈字节及known SIMD，public/已产caller RAM和所有有序访问匹配。登记响应和post-hook待接。
- 路线回看：本轮从设备树产出的CPU物理号接到真实XNU受保护调用，新增状态写入是线程抢占计数；下一段依赖SPTM响应域，继续从已有SPTM现场推进。

## 2026-12-13 SPTM登记记录的CPU编号查询
- 假设：实际72DFC产生的CPU0/DC0物理号与DC8逻辑索引足够执行request19 handler734E4；在独立函数ABI中用AP待决request19的X0作参数，并保留SPTM原/C各自producer RAM，预期18原词返回逻辑0。只改变明确函数entry/LR/X0，原开机主帧作为pending metadata保留，不模拟GENTER切换或把结果注入AP。
- 并行producer结果：SPTM CPU0资源从86EE0连续完成首次预留、重分类、3/17/4页映射，24个叶PTE及730D8 release=1真实发布，RETAB返回896B8。八段合计14047新原词/4352有序VA-PA访问/234事件/1065640B RAM通过。C的setjmp lifetime修复只重跑C-v2，保留全部原target。证据serial-cpu/{checks-C-v2,publications-C-v2}.json。
- 查询结果：request19 handler734E4通过18新原词，6访问/2PAC及1065640B全RAM匹配，从实际CPU0 record+DC0/DC8读回phys0/index0，真实返回函数ABI的896B8。AP物理标量来自自产待决request19，SPTM原/C各用自己完成的资源RAM；pending boot/AP frame均保留。结果未注入AP，GENTER与返回世界桥继续待接。

## 2026-12-13 资源登记后的启动CPU初始化
- 假设：从真实cpu-resource-return的896B8原/C各自栈和软件MPIDR开始，启动调用可用已发布区域表解析CPU0的arena，写记录、更新簇标记并RETAB到896C0。预期状态字段清零、16字节常量按原顺序发布、半字RMW和栈完全一致。缺已产映射则保留实际外部调用边界。
- 结果：CPU0初始化72新原词/32有序访问/3架构事件/1065642B可变RAM通过。第一行区域表将30090C0000映射为FFFFFE003E044000，写record+E38，清410/438，Q0完整匹配，LDSETH簇掩码0→1并标记首核，RETAB真返回896C0。

## 2026-12-13 CPU栈和上下文库存
- 假设：沿896C0的原栈与继承X24能发布CPU0指针，并从pool2真实分配10组6页和5页公共资源。预期两侧独立产生首个清零页、全部CPU栈及状态指针，原/C用同一单核同步RAM约束，TPIDR_EL2仅按存储语义处理。任一未建模寄存器或映射必须保留实际停点。
- 并行假设：XNU常规DT行计算可从冷输入独立产出双簇及只启用P核的offset和最大AFF0，直接用原收尾指令核对，保留待决登记。
- SPTM 两段分配独立匹配117546条原指令、144506次内存访问、1207个事件（含单列的TPIDR_EL2存储投影）和2130714字节RAM。pool2用量35→100，共十组每组6页及5页公共分配。CPU0已登记，RETAB返回74F90。续跑见cpu-init/stacks/all-stacks。
- XNU 普通行ABI三case匹配335471条原指令和53088次观测访问。十核CPU0/6启动的逻辑号为0/6，两个簇的offset为[0,6]，仅P核CPU6启动时为0和[-1,0]。停于815C240，登记响应仍需接通。

## 2026-12-13 XNU 芯片修订号和启动 CPU 线程寄存器
- 假设：普通行的offset之后可以继承迭代结束时的DT基址，在815C240继续执行真实查找。当前树应写0xff，附加固件arm-io的独立DT输入应写其chip-revision。两次MSR应直接产生0/0x1006/0及零，停于815C324。原始读值、查找游标、可见内存或寄存器任一差异即否定。
- 三组原树和一组追加完整236980B arm-io子树的独立输入均通过。53016条发布指令、11751次访问，附加树另有13条初始化指令。八次MSR由Unicorn原指令执行，寄存器回读和C一致。精简树revision=255，251540B树走4B分支得到0。停于815C324。

## 2026-12-13 XNU 启动核选择到 CpuDataEntries
- 假设：同一个启动物理核CPU6，十核与仅P核在真实814F984..814F9FC会选slot6和slot0。用各自的拓扑输出、冷CPU记录和线性BootArgs，C从未知X8、X23开始。按原序核对全部访存、签名事件、十个slot及已知寄存器，任一错位即否定。
- 十核带arm-io及仅P核两组30词、各11次访存和签名事件全部匹配。CPU物理号0x100对应master_cpu 6/0，分别写K+AB821C8/K+AB82168，另外九个槽保持原值。两组PA=3008D04630，C已知寄存器掩码830700，原/C独立arm_init均停814F9FC。

## 2026-12-13 从所选CPU槽接入启动线程
- 假设：在814F9FC两侧原有现场上执行模板复制和machine_set_current_thread，后者将从BootCpuData+428重新取TPIDR_EL0。十核入口1006应随冷字段变为0，slot6及CPU号保留。预期C按序产生全部读写、保留X29来源、还原Q0和三次MSR。任何寄存器、栈来源或内存顺序差异都否定实现。
- 启动线程两组均过391词、369次有序访存和5个架构事件，X29保留8字节来源30，Q0=0，NZCV=6，已知掩码408BFF2F。原/C同栈到814FA50，分别保留master及slot6/0，EL1=K+AC15D88，EL0从1006/0改为冷字段0。完整现场在topology-publication/stacks/thread。

## 2026-12-13 PE 时钟表、启动时基和首条启动事件
- 假设：PE 在 8702F60 通过 arm-io 查找启动 CPU 频率。含完整子树应能产生时钟表并驱动 814FA50 的回调，精简树缺少 arm-io 应走未发布时钟的分支。两侧用独立 PE 结果、814F96C 的 X22 定义与显式软件签名环境，逐访存、寄存器和时间比值比较，停在真实计数器输入或出错调用前。
- 假设：回调返回后原指令打包 kernel_startup_bootstrap，早期记录应读已登记的逻辑号；保留未知计数器的停点，再用已有 XNU 追踪的显式软件计数器继续。若 CPU 不符、出现实际未建模读或回调未返回则排除此路径。

## 2026-12-13 处理器登记字段到当前线程消费者
- 处理器登记中的独立字段片段已从十核和仅P核两棵CPU6拓扑各执行43词，BootCpuData+428分别写1006和0，L2字段16777216。假设：在这些输出上独立调用7FC5A44，真实MSR会把上述两值写入TPIDR_EL0。预期两侧各8词、5次访问、3次MSR，维持已保存的CPU号和槽位。若TPIDR、调用寄存器或访存错位则否定。
- 消费者两组各8词、4次访存和3次MSR通过。访存比预期少一次，原函数读线程CPU指针、写active_thread、读两个缓存字段。十核CPU6+428=1006写入EL0，仅P核为0。该字段链为独立调用，主arm_init继续使用原线程现场。
- PE两组共48344词9382次访问。含arm-io的J717AP树CPU6命中，时基唯一非零写为870223C的24000000默认值，回调61词16访问产出秒/微秒除数24000000/24和125/3。精简树保留冷零，22词8访问到81625E0。X22取独立执行的814F96C。
- 早期事件从同栈814FA7C前进155词56访问到841B9AC。使用前次XNU追踪的首个软件计数样本0x100000后再14词10访问，事件07020010内容kernel_startup_bootstrap，index=1，返回814FAB0。真实时钟样本、完整启动与登记回链待接。

## 2026-12-13 同栈进入 kernel_startup_bootstrap
- 假设：首条事件返回的原/C同栈能由814FAB0真实BL得到启动表首尾、2782条记录和24字节宽度，携带独立签名比较器到84E57B0。由21G93原始__init_entry_set和已保留的format8重定位声明生成当前软件域的未排序输入。若需要前次已排序内存、未定义寄存器或调用替身则停止。
- 814FAB0→84E57B0原/C 29词、两次保存通过。独立format8解码66768B一致，2782条函数/2719个非零参数/63个空参数，静态游标AC15B18→AC6F258。
- 假设：从两份真实qsort入口各自合入未排序表，内核比较器按(subsystem,rank)排列完整记录，递归栈只读取本轮写入，返回8730C20后恢复到同一arm_init的SP/LR。若出现越界访存、未写先读、未知操作数参与运算、异序或返回错位即排除。
- 结果：独立合入表并从84E57B0运行，15次qsort调用、7039次实际比较、314265词/109128个8B以内访存逐项一致；最深栈访问1752B，记录多重集合相等，键从(1,0)到(16,FFFFFFFF)。8730C20后5词恢复SP=7E7F00和LR=814FAB4，W0=3进入8730C94。
- 假设：同栈读取静态游标后，首条TUNABLES记录写phase=0并继承当前早期日志index=1。保留前一条记录，用已有软件时钟步长24推进，游标应在首个实际回调返回后才前移。若需要假定日志重置、伪造回调返回或填充未知启动参数则在实际依赖处停止。
- 8730C94→8730E98原/C 213词、91访存一致。使用已有软件时钟步长24，第二条tunables记录写入后index=2、logged=1、phase=0，游标仍为AC6F258。当前BootArgs实为cpumask=64，进入非空命令行扫描。
- 假设：前三条tunable均不匹配cpumask，按每次正常返回推进；第4条DT回调将读到当前已初始化的251540B组合树，真实SecureDTLookupEntry可找到/defaults，随后在该节点查询kern.memstat_more_free_mb。若执行读取冷树替换值、外部补节点或未写栈数据则排除。
- 结果：前三个标量回调各221词/66访存，依次真实返回8730CF4。第4条实际lookup 1472词/310访存，在6F002AC找到/defaults（31属性），property 1892词/296访存未命中，boot override也未命中。游标推进至AC6F2B8。
- 假设：第5条同一节点的kern.swap_all_apps长4、值1，会走真实memcpy把4字节写到AB9AA90，随后cpumask不覆盖。第6–51条连续普通tunable，含第8条字符串尾调用；若出现其他回调、变量改写或错误签退，在第一处分歧停下。
- 第5条property从6F004D8读取4B、以7FC0B14四次字节写发布AB9AA90=1；第6–51条原/C连续11975词、3934访存、46个实际返回和游标写入，含第8条字符串尾调用。下一入口为第52条8730D20。
- 假设：第52条沿同一树查询/chosen，未命中后继续；第53–57条返回后第58条SMR初始化从AB28000读前面RTC发布的24MHz，按smr.c:1986-2008应先写5000us再写120000 ticks。若读取历史零频率、颠倒两次写入或提前推进游标即排除。
- 第52条命中/chosen节点6F00038且属性查询缺失，第53–57条运行1330词，第58条14词按预期先写5000us、读24MHz、再写120000ticks。8730C94至第58次游标推进共21443词、6256访存，原/C现场与事件一致。接8730CC4，第59条游标AC6F7C8，SP=7E7EC0、phase=0、upto=3。新共用短拷贝C再对原两个已存日志现场，完整一致。

## 2026-12-13 组合树连续启动与 per-CPU 回写
- 假设：从第59条当前现场进入连续调度，真实登记表第59–161条包含93个普通回调、10个DT回调。按内存中/defaults节点的实际属性，4次命中应分别写回4/4/8/8字节；每条回调之后才由8730CF8推进游标。到872CE18时应保留当前线程、SMR 120000 ticks和早期日志index=2。若依赖旧空命令行、重置DT或提前写入配置值则排除。
- 假设：第162–191条中，29个per-CPU回调会经TPIDR_EL1读到CPU6，逐个将自己的原始format8指针减去0x18000。夹在其间的第175条stack_init应按非空命令行写出16KiB栈配置。第192条应在当前线程找到真实内核Mach-O的UUID指针并把参数送入格式化函数。若出现回调次序、来源、写回宽度或调用栈不一致则停在首处差异。
- 第59–161条连续56797词/14484访存，103次扫描，DT 10次查找与4次写入，kern.max_task_pmem=5120、kern.entitled_max_task_pmem=6144、kern.vm_reclaim_max_threshold=536870912、kern.swap_min_capacity=69793218560。
- 第162–191条1623词/754访存，29个指针各减18000，stack_init写出4000/3FFF/FFFFFFFFFFFFC000。第192条前缀209词/85访存，扫描23条命令，指针700D350，栈中16个参数与原iPad panic UUID一致，停8497994。
- 假设：第192条传入的16个字节经8497994、8036178和实际字符写回调84979F8，生成36个大写字符及终止零，回到872CF1C；若引入主机格式化结果、缺少实际跳表或读取未生产的私有字节即排除。
- 第192条8497994到8730CC4新增3727词/860访存，8036178实际回调36次写54435F5F-1FB9-373A-9FEF-D4640A2C54FB，snprintf补零，panic_init完成debug参数扫描，游标AC70458。
- 假设：沿用同一CPU6线程至第240条，新增24个per-CPU重定位、16次SFI、4个SMR域，跨入第二子系统应写第三条启动日志；若游标、CPU派生偏移、时间戳或有序访存任一不符则排除。
- 193–240连续3646词/1620访存通过；新增24个per-CPU、16个SFI类、4个SMR域，SK标志由已发布副本读取为0，zone=95/5000，第三条日志timeouts时间100030，游标AC708D8。
- 假设：CPU6的树里没有machine-timeouts，cpumask=64也没有覆盖项。241–249应从各自容器读出九组默认值，再由250消费并跨入LOCKS。若出现属性命中、未经生产的栈读或最终各字段与KC指令执行不符则排除。
- 第241–249条91434词/18409访存，36次栈探测与36个名字，18次路径未命中、27次参数扫描。按调用点拆分18次global-scale与54次树内部属性读取。250新增1130词/337访存，24MHz下6000000 ticks换算250000us，ticket=3000000，low/high=240，第四条日志locks时间100048。
- 假设：早期LOCKS在phase=2使用静态compact ID，251占ID0后清空对应指针，252–568共55条锁属性和262个具名锁组，分配应越过4个位图字；若ID复用0、脱离真实位图、出现额外分配或跨字后访存不符则排除。
- 251–568连续68286词/32187访存，Compatibility清槽后ID0仍占用，55属性及262具名组，compact count/first-free=263。569–806连续12982词/7520访存，238把锁、180处计数器共223次更新。
- 807–810连续11159词/6443访存，workload组ID52，512+64个哈希桶自链，主SMR worker=AB48100。收尾31词/22访存将phase=3，游标AC73E48，双端各自恢复排序前SP、X19–X29，C端恢复符号来源，返回814FAB4。
- 假设：同一arm_init从814FAB4进入timer_call_init@807AB04，cpumask=64不命中其参数，沿807AE78回到807ABCC；以真实24MHz状态和返回814FAB8为判据，若依赖其他输入或访问分歧则保留首次边界。
- timer_call_init@807AB04经807AE78返回814FAB8，405词/148访存匹配，24MHz下past-deadline=240，长定时器队列已初始化，扫描预算9600/960 ticks。
- 假设：继承timer-call返回现场，cpu_init可初始化CPU6本地定时器队列，第一次缺值在8153034的MIDR_EL1。双端须同址同指令请求输入，若更早出现分歧则保留现场。
- cpu_init首段27词/14访存匹配，CPU6类型0x0100000C、本地队列AB4C740已初始化。原指令与C均在8153034请求MIDR_EL1，两份暂停帧各自保留。
- 假设：按m1n1及Linux的T8132 Donan P型号投影MIDR，并用Linux的P0亲和号，固件按低16位查找应命中iPad表第6行，置位4后首次缺值为CLIDR_EL1。若行号、类型、位图或暂停地址有异则排除此投影。
- Donan P 投影下两端87词/20访存，XNU写CPUID=0x610D0530，0x10100经低16位得到0x100，第7次读取命中CPU6，cluster_type=2，bitmap=4，停81544FC。
- 假设：由T8132 DTS给定的L1D/L1I/L2容量固定，令L2分别16路与8路，按公开cpuid.c对16KiB页着色应分别得64和128。双端预期按CSSELR 0→2→1读取并认证返回，首次未提供的输入是8153064的DFR0；任一处不同则检查首处分歧。
- 两组do_cacheid各87词/22访存，CSSELR=0→2→1，返回8153064且X30保留签名。L2容量均16MiB，16路/8路投影分别得到64/128色，数据不足以选定真机色数。
- 假设：在16路软件分支提供可区分两条SIMD通道的DFR0测试输入，cpu_init应发布4/6对调试资源，CPU6 subtype=2、running=1，迁移原睡眠令牌并把BootCpuData交给mt_cpu_up。两端的指令终点、内存或来源不同即排除。
- cpu_init余段41词/17访存到81679AC，DFR0测试向量写4/6，subtype=2，running=1，原0x50535553移至last并清当前令牌。
- 假设：mt_cpu_up先恢复本CPU的两份计数器快照，首次缺值为PMCR1。提供显式软件初值后，真实KPC冷状态应查询得0，再按两次读改写返回814FABC。用顺序、查询值及恢复栈作为判据。
- 两份PMC快照恢复后7词/4访存于81679C8请求PMCR1。软件PMCR0/1初值0分支54词/8访存，kpc_get_running=0，mt_cpu_up返回814FABC，SP恢复7E7F00。
- 假设：processor_bootstrap按固件boot_cluster=1和master_cpu=6选择启动处理器集合，发布五个队列并进入8043138；此时可用CPU交集应为0，直接返回后初始化3个运行定时器，直到读取DAIF。若锁、拓扑或交集不同则检查第一处差异。
- processor_bootstrap 206词/157访存到8043138，cluster 1/type 2、CPU6、pset与5队列一致。调度首次可用位图交集为0，直接返回；119词/107访存后3个定时器已发布，两端停8038A50的DAIF读取。
- 假设：814F75C/760和814F86C给出调用者X21/X20的最后定义，分别代入两端当前processor_init栈上对应的有类型保存槽。软件DAIF=0x3C0时，CPU6应作为首个成员发布，返回814FAC0后由原栈恢复两个地址，若来源或列表/位图不符则停止在首处分歧。
- X20/X21最后定义分别执行1/2词，双端得到7AD5000及AB28000。processor_init当前帧仍在SP+20与SP+18保留两份完整来源标签。
- 假设：CPU6组合树只给cpumask=64，复用启动参数解析和SecureDT查找后，maxmem与hw.memsize均缺省，24MHz应给出144000000 ticks，arm_vm_init应收到0和当前PE_state.bootArgs。按原指令比较参数、分支及地址，遇到不同路径保留现场。
- 两端各复用ap/mapped已存软件DAIF=0x3C0，processor_init尾段119词/66访存返回814FAC0，四份成员位图为0x40，首尾与processor_array[6]均指向master，原栈恢复X20和X21。
- 假设：沿同一个arm_vm_init调用帧，BootArgs给出的0x20001234按16KiB对齐成0x20000000，0x28000000实际容量字段单列；已有两行物理映射应在第2行完成根地址转换，交接8150028。若字段缺失或解析不符，保留当前输入。
- maxmem/hw.memsize均缺省，3379词/618访存到814FEDC，X0=0，X1=79D89E8，超时144000000 ticks。arm_vm_init前缀111词/52访存到8150028，软件BootArgs按16KiB对齐得0x20000000，第2行映射根PA 0x3000048000到VA FFFFFE0040048000，已知RAM 426252B，符号88B。
- 下一个实验：将vm-entry双端各自的SP、X23、已发布的全局区和有类型栈衔接arm_vm_layout。预期按当前KC头和命令发现段及节，首个缺失的fileset来源或实际全局写入偏差作为边界。
同栈布局新增两阶段通过：kernel-member 12512新词/3346访存扫描17段并得到HIB节；fileset 2553新词/677访存，消费各自KC header/最高地址producer，回到同SP 7E7E40后真实BL进入8151668，454303B适用RAM一致。
假设：沿相同调用帧补入各自KC调整器最后写入的lowest/lowestRO/highestRO后，arm_vm_prot_init应查询chosen/memory-map，实际缺失TrustCache/AuxKC时更新受保护区间并认证返回8150E04。以原序访存、完整栈及首个不同分支作为判据。
保护实验实际排除了缺失属性假设：CPU6继承的是带TrustCache/AuxKC及5个BootKC属性的软件组合树，原机器码通过查询后在81517D0调用8726C8C。TrustCache原输入PA3000180000/4000；下一步补入已有两行转换器及该正常分支，AuxKC-mach_header为0时应跳过辅助KC。
保护机器码1669新词已认证返回8150E04，独立C的顺序访问/内存/有类型CPU已比较一致。后续检查发现SecureDTLookup内部还调用两次GetProperty，直接属性调用仍为TrustCache、AuxKC、AuxKC-mach_header三次，改用三处实际BL作为计数。
下一实验沿8150E04接BootKC DT扫描，五名称指针分别准入旧804节点fixup原target和C2实际A8C8498写入。预期发现五个物理范围，共7个16KiB页，返回8150F60且保存当前SP/来源。
新保护阶段1669词/510访存全部匹配，PA3000180000→VAFFFFFE0040180000，AuxKC存在而头0，保护区间6F00000..A8CC000，认证返回8150E04。
新BootKC阶段3547词/848访存全部匹配，五范围/7页，454632B适用RAM含80B符号，仍SP7E7E40停8150F60。末LR保留FFA6FE0008150E94签名，末RETAB事件认证为FFFFFE0008150E94，修正原先把LR当未签名地址的附加断言后直接复用原输出完成统计。
本轮四段新增20281词/5381访存均接同一个CPU6调用栈，下一从8150F60衔接普通VM尾段与pmap调用。
假设：当前SPTMArgs载体的debug_header字段为0，普通VM尾段应先发布拓扑指针/内存统计，再在81510E8读VA10/8B停下；原C和机器码应保留同一栈、signed LR和全RAM。若实际输入已提供有效debug_header则排除此缺口，继续原SPTM/TXM头扫描。
同栈VM尾段47词/20访存匹配，在81510E8读VA10/8B，当前AP Args载体79D8E68的+60值0；原C同SP/有类型RAM/架构一致，continuation_complete=false。下一接当前物理SPTM主线的debug_header生产和Args+60复制，旧SPTM debug_header组件的FFFFFFF027000000域按独立ABI保留。
新定位：当前main已实际生产debug表VA FFFFFE00186E9000/PA30086E9000，count3，三头18688000/38688000/28688000。其Args+60发布在75E74，静态Args由75E40 ADR给出base+A5018；主线74F90下一先做6B7AC SPRR收尾。
并行实验：主线SPRR收尾恢复每actor自己的m1n1 source调用journal；另在当前物理RAM上以明确构造片段ABI执行75E6C三词、独立写Args+60，再由原AP8B memcpy和read-only投影连接现有VA函数模型。两者都保留主线真实暂停处，不能把片段ABI写成完整constructor或guarded return；新指针不使用旧FFFFFFF027域。
当前SPRR新实验完成：strict5词于6B7BC/D51EF100停止；各自原journal由source调用恢复56次且无guest重跑，source36词/12架构动作真返回74F94，2130714B RAM及roots/keys/knownCPU一致。维护指令由保留CPU执行，provider只供固定m1n1 vendor语义。
当前debug发布片段ABI三词、1次8B写与2130722B RAM通过，Args静态地址由原ADR75E40解码；actual_main=false，保存main74F90，不冒充guarded constructor已连续执行。
AP复制20词/6访存、镜像续跑441词/134访存通过，两个actor均读自己的SPTM物理表及原始Mach-O header；同SP7E7E40、458628B RAM含80B符号，实际pmap入口8141ACC/X0FFFFFE0042000000。源publication字节经显式read-only VA投影，native映射尚待。
下个实验：保留debug/images终帧，连续执行pmap_bootstrap首部，复用原lck_grp_init_flags和compact-ID producer，预期自产kernel_pmap根/锁/属性字段并停首个未支持调用。以原序访问、全RAM、PAC/来源标签及首次边界判定。
新pmap首部通过280原词、139有序访存、11PAuth、458928B全RAM含80B符号；各自原栈SP7E7E40→7E7DD0，停8141BE0调用前。kernel_pmap AB81820、根VAFFFFFE0040048000/PA3000048000、属性79D85B0、组ID263，compact263→264。原Args+68保持0，ASID数/bitmap字节0。源为匹配公开算法+目标21G93原词，同保留CPU6现场，无祖先重跑。
下一AP实验应从同Bus8141BE0进入pmap_data_bootstrap814CA24，消费当前内存大小、SecureDT和libsptm IO/range producer，首个真实缺失输入保留。SPTM下一独立主线为74FA0 BL6B884，source当前缺ABORT/ENTER stored bank与GENTER入口，原实现hv_sprr.c:1439/1638及1361可复用。
已私有推送源码edd6fa7。新增恢复包20261214-sptm-sprr-debug-and-ap-pmap.tar.gz保留51文件、5720000B原始/2812149B压缩，MANIFEST固定源码commit和source journals/父stack/AP尾段依赖，保存当前新scope输入/原target/独立C/投影/检查，打包未运行guest/C。
本轮假设：从CPU6 pmap-entry同Bus保留帧进入pmap_data_bootstrap，可消费已有SecureDT做真实PV overrides，再以首个缺失IO/RAM/架构输入为边界；不得把旧独立fixture库存导入。按新增原词/全RAM/有序访问/knownCPU/PAuth判断。
本轮SPTM假设：保留main74F94与当前MMU/keys，原GXF配置依次写CONFIG=1、ABORT=base+72844、ENTER=base+6B838后到GENTER6B8AC。strict应在6B888首MSR停；固定m1n1原VREG_STORED显式同handle扩展应接通两存储寄存器，原GENTER仍保留pending。source从各自原journal恢复，零旧guest重跑、零完成状态赋值；如寄存器/根/全RAM不同则排除。
新GXF准备段strict5词/source14词通过：各自独立原VREG_STORED写ENTER=base+6B838、ABORT=base+72844，CONFIG=1，2130714B RAM/当前根/keys/knownCPU一致，停6B8AC。两源寄存器独立扩展21case通过，零新source CPU分配。
新AP pmap_data段5988原词/921访存/25PAuth通过，629 PTD与3B00对象大小、默认PV10240/1024/1024自产，停8727330缺7AD64D0/8B。离线定位证明CPU6前驱跳过完整libsptm_init，IO globals未写；Args+138/+140及当前SPTM59130/59138均0，真实IOproducer在main后89ED8的8A004，保留当前strict。
新GENTER实验：提取原hv_gxf_genter/world-switch/switch_tables，使用每actor自己的同handle bank，先确认same mmu_el20且cur[]空，实际执行新诱导的5个source维护helper，不重放祖先guest；只投影原source输出PC/SP/PSTATE，并接6B838..880原guarded入口。预期保留roots/keys/全RAM并真RET74FA4，原GL2 remap来自固定proxy源码。若source切换MMU/未知table/回调或完整状态不同，保留首次缺口。
原source GENTER+guarded live续段20原词、10架构事件、5实际同CPU source维护helper、2130714B全RAM通过真RET74FA4。新SPTMCode仅投影原模型PC/SP/PSTATE，actual source world变SPTM，cur[]空且same mmu_el20；GL2→SCXTNUM_EL1来自原REMAP，PERM2020A52A302AFAE6/CONFIGFF，SP真实恢复，full PSTATE匹配。
新GXF/setup及guarded C将setjmp移到execute独立帧，保证strict longjmp后的可变context在C11下定义；三个C-v2完整JSON与已存C-v1全等，原target指令零重跑。新原GENTER source扩展34case、原generic控制扩展16case通过。
下一counter段已有559原词对应结构化C覆盖，先按真正75318 vendor边界运行，再接同handle AGTCNTRDIR和实际source寄存器前驱；CTRR/CTXR不能拿冷source初值冒充当前物理main写后bank。
新postguard strict8词/4访问停75318；source20词/5访问到7534C（D503363F DSB NSHnXS），Unicorn明确UC_ERR_EXCEPTION，2130714B RAM/全PSTATE/keys/knownCPU一致。AGTCNTRDIR_EL1/EL12各自产3，实际TTBR0=30086AC000与自产prospective root相同，无TTBR写。
修正跨scope vendor bank缺口：物理slot-copy/layout自己的architecture_events原12次766C0..76718 masked write/readback在recipient提取时丢失，现postguard按每actor自己的journal重放并比较38范围/EL12/ACC别名，architecture.source_protection带原producer/readback/去handle snapshot继续保留；没有cold CTRR替代、没有旧guest重跑。
新kind23明确allocator ABI通过1764原词/2205有序访问/16动作/2147098B全RAM，位mask bit35=0、descriptor byte4进入原877A8通路，pool100→101、metadata23、PA3009210000真RET S+89F84；actual_main=false，真实89ED8 caller仍待。
当前nXS假设：原Arm DSB NSHnXS在既定singlePE/NormalRAM/无DMA/无异步观察者/零未完成事务域有可显式完成的ISA语义；固定m1n1没有DSB nXS降级，不能说原映射。先取Arm primary完成条件，再以新resume边界7534C续跑，保留原word不改固件、不重跑20词父段。
7534C nXS新scope各自续行2词/0访存/3动作，756块2130714B同步RAM、known CPU/全PSTATE/roots/keys一致，另在各自CPU执行一次普通DSB NSH helper。停75354写TPIDR_EL2，旧20词重跑0。
接75354时沿用本CPU的TPIDR存储、固定m1n1原GXF_STATUS及SCXTNUM读，预期读到当前SPTM上下文及本CPU槽，再到首个ACC控制读取。缺历史或控制初值来源则保留严格现场。另由各自sprr_init_cpu初始化和12次历史范围写继续，比较两端六组范围、真实AUTIBSP、向量和CPU.started写入，任何读值或主线状态分歧即排除此组合。
75354→75634严格105词/18访问/9动作，TPIDR_EL2与SCXTNUM均指向本CPU槽，首次ACC控制读取前停止。原sprr_init_cpu在184..206明确初始化ACC，EL1独立槽；按此软件模型续149词/19访问/46动作到74FB8，包含6控制+12范围读取、12次CTXR写、两次新nXS、AUTIBSP、GXF向量及CPU.started=1。两端2130714B可变RAM一致，控制器共享同一份m1n1代码。比较器按实例内相对slot偏移消除进程地址差异，仅离线比对已存原/C。
下一实验由74FB8同main的X20/X21实际读入BootArgs及DT，预计89ED8分配十对kind1/23及一页kind1，发布10行后到8A004；若状态、真实权限写、页数或返回地址失配则排除。原树缺/defaults预期走诊断，独立软件输入投影固件defaults后预期解析2112B/88行到分配、复制和待排序。
74FB8→89ED8→8A004由同main读取X0=3000000000/X1=10000000/X2=FFFFFE00186DC228，38002原词/46702访问/392动作/2474858B全可变RAM一致，21分配、10个不同VA、pool100→121。首轮附加检查错误地预期21次通用写，实际11次kind1在87908写且87918加引用，10次kind23在87820写；离线核对这两条路径通过，原/C零重跑。
1911fb9恢复包20261214-sptm-gxf-guarded-pmap-data.tar.gz含516文件/13563440B原文/3843155B压缩，含两端source/guarded/nXS/controls、21页inventory、单页kind23、AP pmap-data及Arm原文。仅打包，零guest/C运行。
8A004之后从保留的每个actor的BootArgs/表/栈续行，预计原树进入94A84，分支追加模板/defaults后进入87334，kind2分配1页，复查拷贝88行，8A224签名回调进入6D014。预期每次BLRAA认证到86660，排序保全全部24B记录并真实返回8A234，若访问顺序/签名/页表/整行数据分歧则停止并保留。
原树8A004→8AE00→94A84缺/defaults，1525词/426访问。只在8A004增加模板/defaults（3344B）及根子数后，独立两端query/allocate/copy/sort共52115词/17605访问/1044动作一致。自产kind2页3009264000，发布59130=FFFFFE003E1E8000、59138=88；527次签名回调、175次交换，24B整行守恒、相邻逆序27→0。单独86660五例46词通过。
8A234→8A3E0复用各自排序后现场，预测88行按固件标记形成70条普通记录和7条SKIO，另11行跳过；应保留每条物理范围并经各自表根走到269个对应页。若总数、页身份、顺序访问或架构状态有差异则保留首个分歧。
复制段8A0F8已写表地址，但C-v1出参io_count遗漏读取59138。只对修正后的复制C生成C-v2，预期io_count=88且其余字段与C-v1逐项相同；若有其它差异则排查后继排序输入。
8A0F8复制C-v2已与保留原指令一致，io_count=88；与C-v1完整快照唯一差异为该统计字段。下游排序收到的内存、寄存器及架构输入逐项相同。
8A234→8A3E0原/C在161374词、50749访问、2572动作、2495886B RAM及已知寄存器一致，77条记录中70条普通、7条SKIO，11条跳过；269次reserve/70次commit，页计数24→293。两端各自TTBR1逐页表走查269/269对应原PA。87次相邻比较完成，证据Q/sptm-entry-slot-cpu/io-records/C-v1/checks.json。
8A3E0首个描述符5B5D0，先用原有GXF_STATUS及SCXTNUM的保留软件值执行四次MRS，预期+418字段写2、8D6C8请求87334(10,1,2)。若同一页经自产地址表回译且8E54C发布到首槽、原/C读写和状态一致，则停在8E56C回调前；任何未绑定寄存器或缺失数据都记录实际停止点。
8A3E0→87334→8D6CC→8E56C两端通过，63+1764+47词、26+2205+20访问、6+16+1事件。四次MRS复用此前GXF_STATUS_EL1与6B838留下的SCXTNUM_EL1，owner字段2，描述符1×312，请求(10,1,2)，自产PA3009268000、VAFFFFFE003E1EC000；两端逐表核对。
8E56C用两端各自描述符中已签名指针与X17执行原BLRAA，预期落7A5A8，经8D7E0登记首条SART记录、8DD0C取回、写58AB0；若认证目标、页地址、记录计数、两次真实返回或已知状态不一致，就保留停止点。
原BLRAA已进入7A5A8，95词/43访问后到7A604。下一实验从该现场执行722F4按name查arm-io，再由72440查arm-io/sart-ans。保留软件树的真实有/无返回及逐级游标；若缺子节点则停在真实缺项分支，若存在则在属性检索前保存。
现有缩减树在7A630返回W0=FFFFFFFF，但J717AP原模板含arm-io/sart-ans、sart-version=3。对现有返回继续到7A790→94A84；另从7A604用各自现成CPU和独立内存副本、完整模板299284B（只清属性长度标志）做孤立读例，预测返回1并由原7A680写版本3。若超过保留范围、读不到字段、改动其他输入或两端有差异即停。
SART主线8E56C实际BLRAA→7A5A8，95词/43访问/10动作，经8D7E0与8DD0C写S+58AB0。722F4找到arm-io、72440查sart-ans返回FFFFFFFF，3147词/961访问/126事件；7A790→94A84再9词/3访问。自8A004投影到诊断共11段218614词/71612访问/3775事件。
独立7A604输入：在原311296B保留区内使用完整J717AP模板299284B、清86处长度标记；两端都在75758词找到arm-io/sart-ans，113词后7A680写记录+114=3，合计15610访问/2570事件。证据Q/sptm-entry-slot-cpu/io-owner/sart/{missing,template,version}/C-v1/checks.json。下一步在更早树生产端保留所需子树，按实际前驱贯通，并复用已匹配的属性读取实现。
cb567d8恢复包20261214-sptm-j717ap-io-sart.tar.gz保存96文件/6947098B原文/3420246B压缩，含86660比较器、query/allocate/copy/sort、269页映射、SART缺项与完整模板的两端快照，依赖前包20261214-sptm-gxf-guarded-pmap-data.tar.gz。
下一验证7A684从SART version3现场读取reg并调用8E674：预期属性长度16、记录+120=0xC000、X1=0x285C50000/X2=0xC000。复用独立C的726A0，逐词原指令到真实8E674入口，若属性来源、堆栈、已知寄存器或访问顺序偏离即保留停止点。
reg原指令59访问已到8E674。首个C驱动把callee入口错当成caller内指令boundary，API按约定立即拒绝，保留C-v1。改用boundary=0由真实pending call停机，C-v2只重跑C。
已确认8A004树后的cpus和defaults仍被栈地址引用，原位插入sart会留下旧地址。新分支改在896A8第二DT初始化前：对同一各自producer/RAM只增armio子数、root子数与尾部sart284B/cpus/defaults，预计DT返回、CPU0对象及资源ranges一致，地址由新树自然算出。新分支只运行受输入变化影响的前驱段，旧现场保存。
reg两端187词/59访问通过，源指针/16B属性/记录+120=C000及真实pending相同。285C50000是reg总线地址；模板armio.ranges映射0..3A0000000到PA200000000，下一8E674应将它转成485C50000，且真实RETAB回7A6E0。
8E674地址转换两端16021词/2745访问通过，root #address-cells/#size-cells均2，armio ranges首行把reg285C50000转为PA485C50000，真实RETAB回7A6E0。下一7A6E0查exclusive-bounds应缺失，发布589A8=1并请求8D8F8(PA485C50000,3,0)，有差异保留现场。
新映射查找8D8F8以真实PA485C50000、3页、模式0执行，应找到88行中的SRT3范围与77条kind1A记录，原6CF54经签名86660比较器找到精确范围，owner字节7→1，返回既有VA至7A728。逐项比较且分别walk3页物理身份；任何新增映射或未知寄存器应保留pending。
根/armio父地址属性在旧analysis树不存在。8E674需要它们，故完整前驱选更早73670（首次DT前），在publication.edits中加入模板root #address/#size与armio #address/#size/ranges五项；物理入口/full438前缀输入相同可直接保留。新copy+DT预计自然指针、phase3、BootArgs同一producer，移动节点由首次查询解析；若指针覆盖、容量、两端有差异就保留现场。
8D8F8原词757词/193访问已返回7A728，5次比较、owner字节写1，取回VAFFFFFE004A348000。后继验证7A728存record+118、以版本3选择FB88+2*28函数表存+128、清+130并由7A774真实RETAB回8E570。C恢复callee-save已知位将取自自身7A5A8入口的publish现场，仅传位标记。
map C-v1在6CFB8认证停，驱动白名单只覆盖qsort X8/X22编码，遗漏本次实际BLRAA X20,X17的D73F0A91。加入固件已绑定编码后只生成C-v2，保留原target与失败现场。
source-tree新publication五项属性两端通过1226新词/628访问/92024B RAM，tree2732B，真实phase3与自然指针到73698。896A8追加sart/cpus/defaults的独立分支5705词/1385访问通过，node地址由新序列化结果计算。新source完整layout尚待接通。
map C-v2复用保留原target通过757词/193访问，五次原签名比较、owner1及own TTBR1三页PA485C50000对应，VAFFFFFE004A348000。SART callback结尾再20词/13访问/1RETAB通过，record+118/128/130自产、版本3函数表S+FBD8、status0真实回8E570。此链继承7A604显式完整模板输入。
下一假设：新source首次DT的父地址属性可自然传递至73698之后layout。复用新DT每侧自身CPU/栈/内存，按header/entropy/workspace/range/image/armio/CTRR/layout顺序运行到88A78，输入移动的node只经真实lookup；若已知CPU/有序访问/全RAM或源码地址绑定分歧则保留第一分歧。
源b5f47d6已提交。恢复包20261214-sptm-sart-source-properties-map-return.tar.gz保存161文件/3048958B原文/1694355B压缩，含source五属性、earlier subtree CPU和SART解析/翻译/既有映射/回调返回两端，保留两个已修驱动失败scope，依赖此前j717ap-io-sart及gxf-guarded包。打包无guest/C执行。
贯通后继假设：新source layout88A78接库存/reserve/commit后，既有regions/TTBR context/relocation真实指令将重定位自己的DT，再于896A8仅发布原模板sart/cpus/defaults尾部。为新输入加显式parent参数，DT原节点保留，source serializer只验证自己CPU的树。预计第二DT/CPU0 lookup匹配；所有新访问/寄存器/栈/页表/全RAM必须独立相等，旧通过scope不重执行。
SART runtime-dispatch真实64词/25访问/9动作通过，8E570→8A3F8，owner函数表登记handler8EFC8 flags2，context+418=8，真实X0=5。新局部PACIZA/XPACI适配分别用自己CPU和绑定word，保留模板分支。下一描述符5B670将再调8E4C0。
新source-cpu后继runner已参数化regions/context/relocate及CPU资源writer/allocator/初始化/十CPU栈的parent选择，准备一次运行受新DT属性影响的路径；既有默认scope及已通过输入不重跑。
新source首次DT后73698→88A78完整layout七段通过75496新词/257778访问，已知CPU/全RAM/PAuth及source bank一致；前1226词直接保留未重跑。新文件sptm_io_source_layout_check.py输出原context/producer给下一tables，后者开始基于新parent继续。
源c0a2ed5恢复包20261214-sptm-source-layout-and-sart-dispatch.tar.gz保存115文件/5901218B原文/1038896B压缩，保留新source布局七段、独立C恢复后继以及SART dispatcher完整返回；依赖source-properties-map-return包。打包无guest/C运行。
NVMe下一owner连续1872词/2250访问/23动作通过：S+5B670/name S+7126 count1 stride7C0 runtime index6，owner2，kind0A自产PA并发布VAFFFFFE003E1F0000，停真实8E56C BLRAA前，X8签名及X17=A51F保留。共享io_owner只新增已实现8E4C0入口gate，正常body复用；下一callback S+78338。
当前仍按同一目标推进：新source库存/页表及CPU连通消除输入跨阶段拼接，另一线沿真实owner链恢复NVMe初始化；不展开新组件或重跑已通过旧输入。
NVMe callback8E56C真实认证→78338，复用新live record8D7E0/8DD0C两入口完成登记与取回、S+58978发布，185272词/30460访问/4393动作通过。/defaults安全属性、/arm-io/ans queue-entries/reg和chosen/carveout-map真实读取及两次8E674转换；停788A4真实BL后的6CEF0，fmtS+78AD='region-id-%d'，va_list真实参数55，32B容量，LR788A8。两端RAM/knownCPU/PAuth一致，SIMD仅内存store观测。
后继假设：真实6CEF0按capacity32读取格式串和vararg55，经目标6CED4/6C1A4及输出/十进制分支生成region-id-55并返回788A8，且NVMe返回后能读取对应carveout属性。C独立保存调用帧/flags/有序访问并保留首次未实现PC，若参数、栈或任一访问分歧则拒绝衔接。
NVMe多页假设：788A8返回后正常queue_entries64路径实际请求87334(0A,8,2)，现有单页wrapper只接受W1=1。新专用8页API应保留首个真实allocator帧和一次pool+8，然后逐页执行8753C metadata/16KiB清零/实际permission维护，8页全回译PA且清零，最后真实RET8D6CC。拒绝新增映射/伪成功/未知source；每次访问与已知CPU/全RAM均需匹配原词。
新source tables→regions已通过11区合并/排序和ordering到893A4。随后context CLI在新output目录尚未创建时写input失败，尚未执行该scope原词；wrapper补建目录，从已通过regions之后续行，原/C regions不重跑。
新source tables连续到89094通过，本次实际执行712124词（inventory539780+commit segment3 172344），旧journal完整逐读证明5903175词；inventory475534访问，reserve/commit2577598访问，34798reserve/20commit/13287映射页，最终1039198B RAM，epoch20/20。新source后继regions→context→relocate→第二DT/CPU0查找和资源映射已通过，区域排序11区，CPUlookup4890词/1080访问，第二DT982词/330访问。
新source连续root/relocation→DT/CPU资源→初始化→十CPU栈已完成。第一栈页1834词/2234访问；其余64分配115712词/142272访问/1185架构动作，十CPU行、phase37F、2135186B RAM/knownCPU/roots/keys均一致，实际停74F90。已交新guarded runner消费该parent，再接继承同树的IO，不新增投影。
单页allocator的新source first-page/all-stacks实际编译并通过，新增NVMe8页专用路径仍等待真实格式化/queue调用前驱，不把编译通过当作8页执行通过。
新guarded SPRR36/GXF14/guard20/postguard20/nXS2已过。thread-pointer原105词/18访问真实首控制缺口75634（ACC_CTRR_C_CTL_EL2，initializers=false），driver误预期75508；修driver接受既有CONTROL两处实际停点，后段从各自真实stop续行并启用固定sprr_init_cpu来源，仅跑保留target的C及新后继，旧5段不重跑。
NVMe formatter从实际6CEF0 parent到788A8通过801词/272访问/16动作，输出region-id-55 NUL与return12，保留78874包装帧，pending全0。resume真实653词/264访问/10动作通过，原模板无region-id-55按正常分支初始化64项queue，8D6C8 BL87334参数(A,8,2)/LR8D6CC，historical known7FF80701由自身C的8D674 PAC回调保留；当前8页allocator正从这个parent对照。
真实NVMe queue8页allocator13706词/17423访问首次原/C通过，PA3009270000，counter一次+8、八个kindA metadata、逐页16KiB全零、八次TLBI及own TTBR1八页PA身份一致，真实RET8D6CC。只增加明确(A,8,2)API，旧单页路径由本轮新source CPU栈实际覆盖；未运行无变化旧case。下一8D674余帧标owner/返回78654，需读取自身saved-known tags。
新source guarded整体38348词/46744访问到8A004通过，thread-pointer首控制初始化按实际75634衔接。继承同树ranges query/allocate/copy/sort/records213727词/68366访问通过到8A3E0，88输入→77摘要(70普通/269页+7SKIO，11跳过)，最终2497014B RAM/known7FF83F07/source bank一致，8A004树写0。target真实SIMD变化已记录，移除driver错误Q恒定断言，沿用API SIMD_comparison=false。
下一新source SART假设：8A3E0注册/分配/回调后，在早896A8已发布的同一棵树找到sart-ans，真实7A680写版本3。GuardedReads.carry继承实际explicit_defaults_input_at_8A004=false，不把新继承树误标成晚投影；若首次lookup/全RAM/sourcebank/knownCPU有分歧即停，所有target保留。
源f1b4ada的source-tables-roots-and-cpu-stacks恢复包423文件/27251790B原文/5406753B压缩，保存新tables/regions/roots/relocate/CPU全部双侧；同源nvme-format-and-eight-queue-pages包41文件/4200726B原文/2540801B压缩，保留NVMe到真实8页allocator（queue-publish运行中scope排除）。源3302270的source-guarded-and-inherited-io包431文件/10353740B原文/3571509B压缩保留新source/host/guarded/control/88行269页，逐包MANIFEST指定依赖，无guest/C运行。
新source owner五阶段+SART版本完整5884词/3454访问通过到7A684；同树lookup7A630 W0=1，nodeFFFFFE001863CAAC，真实版本3写recordFFFFFE003E1EC000+114，最终2513425B RAM/known7FF80301/source bank一致。原SPRR/DT到此无需8A004 defaults投影或7A604完整模板替换。最后尾段正从这个新parent贯通reg/translation/map/callback+dispatch。
NVMe八页发布/后继软件1874词/497访问/31动作通过，8页owner2，PA3009270000与VA3E1F4000真实返回78654，87A74转PA与两次现成8D8F8映射已过；实际7870C再次请求87334(A,1,2)，8D674帧未来返回78710。下一从自己第二次8D674 tag和单页allocator继续，不造硬件数据。
新source同树SART尾段六段合计3510原词/962访问全部通过：reg→真实地址翻译→map-request→既有SRT3映射→callback真实返回→dispatcher到8A3F8，RAM2513442B/known7FFB7F1F，每侧CPU/RAM/PAuth/source bank及有序访问一致。全过程explicit_defaults=false且无isolated_template；早期属性/896A8子树由各自producer承接。
下一衔接假设：新source SART dispatcher8A3F8可直接选择真实NVMe描述符并产生owner2、抵达8E56C callback入口；仅复用既有next-owner代码，分别消费新source原/C父现场，拒绝模板替换/寄存器移植。此时NVMe旧模板callback仍独立，先连到真实入口再停。
NVMe ring软件尾段1824原词/2238访问/18动作通过，真实单页87334分配→8D674 owner2返回78710→发布ring head/tail→stack guard相等→78770 RETAB返回8E570，X0=0/pending0。ring PA3009290000，VA/headFFFFFE003E214000，tailFFFFFE003E216000。完整knownCPU/全RAM/PAuth一致；模板provenance保留，MMIO0。
第二次8D674调用的历史known tags由queue-publish自己的live PACIBSP读取；保留原target与C-v1，只新增C-v2以捕获入口标签，ring仅消费该来源及自身NVMe callback-entry known bits，未导入他侧寄存器或数据。下一保存新source SART和NVMe结果，无guest重复运行。
新source同树SART8A3F8→下一NVMe owner又1872原词/2250访问通过，停真实8E56C BLRAA，RAM2529845B。保留每侧实际树/CPU/页表/栈/source bank，actual_main/inherited_ADT=true、explicit_defaults=false且无isolated_template；这条source的callback尚待执行，独立模板callback完整返回结果保留单列。
恢复打包固定本轮已提交source SART/NVMe入口、NVMe队列发布与ring回调尾段的全部输入/原target/独立C/入口tags/失败记录；依赖此前source-guarded-and-inherited-io及nvme-format-and-eight-queue-pages包，只序列化文件，不重执行guest/C。
源4dd25bf恢复包20261214-sptm-source-sart-and-nvme-init-return.tar.gz保存113文件/4419893B原文/2206592B压缩，含新source SART版本/六段尾部/下一NVMe入口，以及模板NVMe queue-publish C-v1/C-v2和完整ring返回；依赖source-guarded-and-inherited-io与nvme-format-and-eight-queue-pages包，无guest/C运行。
继续两条互不混用的链：新source NVMe8E56C callback按自身树运行，先找真实首个缺少节点/属性和诊断边界；独立模板NVMe已RET8E570后继续owner分派与下一描述符选择。首次新input各执行一次，所有target保留，历史通过scope不重跑。
NVMe owner与SART调用点不同：本次8A404 BL8E4C0应真实返回8A408，旧SART为8A3F4→8A3F8。新增显式caller_return的owner-dispatch API，保留旧固定SART API；各组件自己的PAC入口捕获saved-known，拒绝借用前一owner标签。
新ANS输入假设：同版J717AP模板/arm-io/ans含其子节点共1836B，现source树缺该节点。将在已有896A8第二DT前输入adapter增加明确可选ANS子树，与SART同属arm-io尾部；保留此前全前驱和原有节点位置，由每侧原producer独立序列化并限制原DeviceTree容量311296B。仅新输入的896A8以后CPU/guarded/IO/SART/NVMe执行，原树分支保留。
Claude一次方案咨询建议核对容量、旧节点位置及各侧producer来源，并把缺carveout fallback保留为显式分析域。采用现有896A8输入边界与原节点保留契约：输入差异在该点首次引入，不回写更早内存；不采纳重新扫描所有前缀读集/指针的额外审计。native运行态ADT仍缺，由实际callee决定后续分支。
AP交接静态定位已明确：SPTM760BC读取S+59130，760C0第二拍写Args+138；760C8读取S+59138，760CC写Args+140。Args为S+A5018，此处X8=Args+58。source I/O原范围表是VAFFFFFE003E1E8000→PA3009264000，共88行2112B，每行24B(PA/长度/wimg/signature)，不是后继77映射摘要或269页数。
AP872692C/6938原值发布Args+138到K+7AD64D0，872693C/6944发布32位行数到7AD64D8，不换算VA也不建立映射。下一因果主线需I/O真返回74FC4→main→75D50 BL75E14构造器；当前76024导出后缀checker人为ABI入点仅保留原标签。后继边界760F0 CNTVCTSS_EL0和60EB0/raw00201420交接；静态证据见sptm_shared_export_relocated.c与research/sptm_boot_args/README.md。
新source缺ANS路径原/C匹配：初始化8989词/1759访问到787BC，再新增6词/1写入经787D0 BL94A84停诊断。fmt='%s: Could not find /arm-io/ans'，参数read_edt_properties，最终RAM2529853B/known7FF80301；独立保留strict-prefix、诊断两侧现场及template-provenance.json。
独立模板NVMe dispatcher64词/25访问/9动作通过到真实8A408；下一7484词/1160访问/256动作通过到8A484 BL8E4C0，owner3 UAT、descriptor S+5B6F0/runtime7/count1/strideB8，LR8A488。NVMe历史tags由next-owner自己的8E4C0入口C-only C-v2捕获，旧target/C-v1均保留。
下一UAT由本次真实owner调用继续登记/单页分配/发布及callback，遇首个真实未实现callee或硬件输入停；source ANS分支正运行其受新树影响的CPU/guarded/IO段，均分目录保留。
UAT新模板scope两段通过：owner/单页分配/发布1868词/2250访问/23动作，真实callback认证到7139C；初始化58294词/9668访问/1606动作，发布S+593D8=FFFFFE003E218000。模板/arm-io/sgx缺gfx-shared-region-base，实际属性返回FFFFFFFF，722A0 BL94A44诊断，LR722A4。完整knownCPU/全RAM/PAuth一致，保留isolated_template/actual_main=false，无MMIO伪造。
下一离线追踪gfx-shared-region-base及相邻属性在现有m1n1/Asahi源码的真正producer/allocator，明确运行态物理区来源后再接UAT；不按其它世代Mac常量填M4。
带ANS的新source链已完整到NVMe实际callback入口8E56C，RAM2531681B；树在896A8由两端各自原writer发布，所有旧节点/熵/CPU/sourcebank和311296B原容量保持契约。第二DT982词/330访问，CPUlookup5369/1135，十CPU后段115712/142272；guarded38348词、ranges215271词/68652访问、SART5884+3510词、NVMe入口1872词均通过。
下一正向新source NVMe假设：已有ANS允许真实读取nvme-queue-entries/reg；缺chosen/carveout-memory-map时直接从785D0正常分支到87334(A,8,2)，无formatter；再由本次自己的历史tags串接8页分配/发布/1页ring/真实RET8E570。共享queue-pages carry继承实际explicit_defaults=false，其余前驱复用新source，不移植模板状态。
现有社区源码确认gfx共享区是运行态输入：固定m1n1 hw/uat.py:284-289消费gpu-region的TTBR0/1对及gfx-shared-region固件TTBR1；fw/agx/handoff.py:25-29消费独立handoff，trace/agx.py:388-393仅读取属性，本地未找到这些ADT属性writer。原Heap.memalign可复用，但native M4 arena、GPU页表和handoff内容的生产仍缺。
目标UAT四组PA/size属性均8B：gfx-shared-region查询71444/71494，size>=4000且对齐，714D8映射mode1；gfx-shared-l2-region在71500/71550且size=4000，7158C mode1；gpu-region在715B4/71604，71648 mode2；gfx-handoff在716F4/71744，71788 mode2。size为字节，映射前右移14；71650-716BC还依赖真实自产映射行将GPU PA转VA。可选gfx-data/gfx1-data缺失可继续。不能用地址属性代替这些本端RAM和页表/handoff状态。
新source ANS的NVMe完整callback已经通过：初始化/无carveout fallback→8页allocator13706词/17423访问→八页发布1874词/497访问→ring1824词/2238访问，真实RET8E570/status0，无MMIO；queue/publish/ring均保留actual_main/inherited_ADT=true、explicit_defaults=false和自身signed tags。上一完整模板分支结果保留。
紧接新source owner实际返回：复用已通过NVMe dispatcher并新增return-only CLI，仍从本次owner PAC入口tags校验真实8A408；其后DT查询不在这一scope，所有已通过队列/ring阶段从cache直接读取，不重新执行。
新source NVMe完整callback/owner链累计38921原词/24900访问通过，最终实际owner RETAB到8A408。初始化20957词/4501访问至785D0，正常无carveout queue496词/216访问到87334；无formatter；8页13706+发布1874+ring1824+dispatcher64词均保留同树actual_main/inherited_ADT与各自CPU/RAM/PAuth/source bank。
源8b2abbb恢复包nvme-source-gap-and-uat-call保存41文件/2308602B原文/1361033B压缩，保留旧source缺ANS诊断及模板NVMe owner/下个UAT调用；源4d2b631的uat-owner-and-runtime-region-gap保存18文件/1697749B原文/1079784B压缩，保存UAT至真实缺GPU区域诊断。两包依赖前批source-sart-and-nvme-init-return链，无guest/C重复运行。
源e9453bd恢复包20261214-sptm-source-ans-nvme-owner-return.tar.gz保存695文件/21936560B原文/8180427B压缩，覆盖新source ANS输入、两端CPU/guarded/I/O/SART和完整NVMe callback/owner返回；依赖既有source-guarded、source-sart-nvme及本轮UAT包，695个文件全部来自已完成目录，原失败和原target保留，无guest/C运行。
下一轮两条代码主线：真实source NVMe8A408继续后继DT查询至实际首缺口；独立75D50 BL75E14 ABI恢复完整SPTMArgs构造器，消费新source各自CPU/RAM/页表和source bank，寄存器/global/内存不补值。此ABI不标为连续main已到构造器；760F0 timer和actualAP交接保留边界。
根任务恢复8D558物理地址→I/O摘要VA解析器，复用真实phase/594C8/594D0/A7E38映射库存。先支持本端当前的线性查询和诊断；二分查询依赖已签名8D520比较器。未知输入严格停，不创建GPU区域或伪造native属性。
真实source NVMe8A408后继已通过5391词/3182访问：主线811/270到UAT调用，owner1868/2250，callback认证后2712/662。source树缺/arm-io/sgx，实际lookup返回FFFFFFFF，720E4 BL94A84挂起、LR720E8；此分支尚未查询gfx属性。保留actual_main/inherited_ADT=true，DT新增写0/MMIO0；old模板分支缺gfx-shared-region-base的不同诊断仍单列。
8D558函数ABI两case通过：本侧kind1A实际行中PA281020123→VAFFFFFE004A060123，45原词/21访问，真实RETAB8D674保留页内123；PA3000000000负向2668词/599访问，经8D658 BL94A84停诊断，原/C全RAM/有序访问/knownCPU/PAC/sourcebank一致。phase11路径保留真实key/PACIA并pending6CF54，当前37F未执行二分。
75D50实际BL75E14函数ABI已恢复完整构造器主体210绑定词，新增执行2715词/595访问/83架构动作，到760F0 timer前原/C匹配。Args+138真实写FFFFFE003E1E8000，+140真实写88，三段内联转换均命中本侧库存。实际main caller仍停UAT；该scope只声明ABI入口，不提升为连续main。
计时器采用显式外部架构输入接口完成函数尾声：保留760F0父现场，新增MRS Bus.action；缺provider保留严格停点。一次正向ABI声明counter=0123456789ABCDEF，原/C均在绑定MRS读取同一声明值，真实写Args+180并恢复各自栈/签名到75D54；不当作native时间或AP handoff。
额外离线查清：当前source原88行I/O表中不存在WIMG低8位2或16，无法借这些现有普通MMIO记录当作UAT shared/gpu区域的mode1/2正向输入。后续需要真正运行态区域及其对应mapping生产，保留未知，不构造假属性或任意映射。
下一实验：8D558 的 phase bit11 路径应通过原6CF54与签名8D520 comparator完成同一summary库存的二分解析；优先复用共享实现，只新增该分支ABI，真实phase/sort前驱未到则保留显式输入边界。判定为原/C访问、knownCPU、RAM、PAC及真实返回或诊断一致，不重跑已通过线性case。
下一实验：从各自构造器尾声的真实75D54返回现场继续caller短段，不搬用旧LAB或覆盖寄存器；预期在原world/context producer缺口严格停，已有GENTER source语义直接复用，判定新词及first dependency，不宣称actual main/AP闭环。
构造器尾声完成：显式函数ABI counter=0x0123456789ABCDEF由原760F0/MRS D53BE0C9的provider提供，新7词/9访问/2事件真实76108 RETAB→75D54；Args+180写入，padding/其余Args原样保留，callee已知mask21F80000从本侧入口标签恢复。缺provider严格760F0/status3/零RAM访问/CPU不变。证据Q/sptm-boot-args-state/new-source-abi/tail/，此前body2715词/595访问不重跑。
构造器返回后小段允许在既有显式函数ABI/软件域上复用原source GENTER并消费真实回调frame；每侧同handle/source journal，缺vendor/source-MMU/shadow严格停，不补native完成、不移植key/root/frame。若原source正常完成才继续原603F8至首个缺失context/ISA。
phase bit11函数ABI完成：8D558→原6CF54→认证8D520 comparator正向274词/67访问/7次BLRAA，PA281020123→VAFFFFFE004A060123真RET保留123；负向224词/51访问/6次比较→8D658诊断94A84。各侧自身77摘要及原顺序保留，只声明phase37F→B7F的8B ABI输入，actual_main=false，真实phase producer待接。证据Q/sptm-physical-record-va/binary-abi/，严格链接通过，线性原case不重跑。
共享bsearch通过additive callback API复用sptm_sart_map.c原块，独立6D00C真实RETAB结束，实际BLRAA先认证再分派；原SART/构造器/线性默认链接依赖保留，API编译证据Q/sptm-bsearch-state/api/build.json。
新证据纠正旧60EB0标注：目标60EB0原bytes00142000=word00201400；6B8AC才是20142000=00201420。固定m1n1 proxyclient_m1n1_hv_sprr.py:312/313分别定义GENTER/GEXIT，353/354及src_hv_hv_sprr.c:1388,2002/2003确认60EB0实际GEXIT。旧summary/README曾混作GENTER，README已改；不放宽genter_abi以接收另一指令。
返回段下一实验改为原hv_gxf_gexit同source handle，消费SPTM.exc ELR/SPSR/ASPSR；其非GUARDED分支实际切XNU world，需要different-MMU时保留原source依赖停，不移植根表/键值。
恢复包20261214-sptm-args-and-physical-lookup.tar.gz固定源49e27e6，保存91文件/3032943B原始/1295147B压缩，依赖source-ans-nvme-owner-return；含实际source后NVMe→UAT诊断、完整构造器body/tail、线性/二分resolver原/C输入与现场、独立API链接receipt。主动排除正在进行的return scope及编译产物，打包不运行guest/C。
586F0的实际生产代码已静态绑定：75094/750A8/750C4三次required72858读取BootKC-entry(6A9B)、BootKC-ro(66F4)、BootKC-virt(6AA8)，750B0调用872B0实际PA→VA，750CC/750D0计算VA(ro.base)+entry.base-virt.base，750D8发布586F0；60E70读取、60E74写ELR_GL1。CL4公式另写586E0(75030)，两者区分；该producer尚在连续main UAT边界之后。
构造器真实RET75D54后新增返回段原/C通过：49个caller原词+5个保留CPU的source维护helper=54退休，5次RAM访问/13架构事件。5helper为DSB ISHST/TLBI VMALLE1/DSB NSH/ISB/PAC更新第二ISB，原fetch59保留且扣掉5条重复绑定注释，不重跑body/tail。
60EB0真实GEXIT按原hv_gxf_gexit同handle完成SPTM→XNU，SP FFFFFE003E0A0000→FFFFFE001873FF30、PSTATE200003C4→600003C4、PC0并严格stop[4,0,0,0]。本函数ABI的586F0尚0，目标750D8 producer未接入；Args/counter/当前CPU roots与keys均一致，非native故障结论。证据Q/sptm-boot-args-state/new-source-abi/tail/return/actual-source-maintenance/；父目录entry-target-binding.json保存25条future producer/consumer原词静态绑定，guest执行0。
恢复包20261214-sptm-caller-gexit-and-entry-gap.tar.gz固定源068a402，保存183文件/3216978B原始/796355B压缩，依赖args-and-physical-lookup包；保留GEXIT初次/修订scope、最终原/C/source完整frame/5条actualCPU维护及BootKC入口producer静态binding。打包不执行guest/C。
本轮：上一goal turn为progress（8a20f8b及两恢复包已改变权威代码/现场）。下一实验恢复75088..750D8真正BootKC入口producer：缺required property应走原诊断；正向只接受同recipient原late/source文件来源的显式DT输入，必须经过真实72858/872B0并写586F0，不把未发布computed值补进main。
并行静态确定GPU映射helper和XNU kernel_map/submap第一处尚缺producer；只实现目标词与真实来源允许的新行为，不重跑既有启动链，不制造runtime区域。
新增GPU假设：UAT四处map调用均8D8F8，现真实kind1A库存无GPU所需WIMG2/16；请求mode1/2应走8DCC4..8DCE8原不匹配诊断。新增scope仅验证该真实分类/拒绝，正向GPU继续strict，不造区域。
新增XNU假设：nonnull pmap的80D4F80 PACDA是当前vm_map_create_options的真实缺失动作；在同Bus显式DA域应签名字段并RET，未知DA域应停存储前。只测新增nonnull参数路径。
新nonnull-pmap分支完成：early_map_allocate.c在80D4F80通过action10执行真实PACDA X17,X16，modifier=((map+40)&FFFFFFFFFFFF)|(250C<<48)。显式softwareDA正向917词真RET，mapFFFFFE000AC28CD0，signed pmap51DBFE000AB81820可认证回FFFFFE000AB81820；未知DA465词status3停store前。1100/623有序非私有字节及186145B RAM/架构PAC匹配；C为函数效果接口、完整CPU在original保留，尚未发布kernel_map。证据Q/vm-early-map-kernel-pmap/。
新UAT map分类拒绝完成：共享8D8F8经真实库存把281020000/3页识别mode0，显式mode1/mode2各332词/88访问/11架构动作真实8DCE8→94A84，664词/176访问、2679165B全RAM/CPU/source bank一致。补齐8DCC4..8DCE8；callback的additive service调用者静态绑定到71788，兼容GPU正向输入仍未提供。证据Q/sptm-uat-mapping/source-abi/。
下一组合实验：仅消费本次750D8正向原/C各自生产态，ABI选择75D50后复用构造器、显式counter尾声与source GEXIT，预期实际F0非零并成为两侧world退出PC；750DC..75D50调用链间隙显式保留，main仍不连通。Args/自身keys/roots不得替换，不先给预期PC，只事后读取实际发布global比较。
BootKC正向producer完成：各侧live ADT原18728B经已验证codec扩至18832B（容量311296），仅显式file-computed/unpublished的entry=59506688=38C0000及virt=0为组件参数，chosen/mmap节点/query range/自身BootKC-ro/熵字节保留；实际source main publication未发生。75088..750D8原/C4472词/835访问/136事件真写586F0=FFFFFE003BF48000，缺entry case1717词/302访问/53PAC真实72904→94A44。证据Q/sptm-boot-entry-targets/new-source-abi/。
新producer→构造器ABI→counter尾→原source GEXIT组合通过：2776新退休（含5条source维护helper）、609访问，退出PCFFFFFE003BF48000。750DC→75D50仍显式ABI选择，main不连通；原/C各自Args/keys/roots保留。新增无guest执行的entry-backing读取证实该VA在两侧均映射PA300496C000，64B与同一KC fileoff38C0000/链接入口FFFFFE000A8C4000完全相同。
下一实验：直接从各侧实际非零GEXIT终态继续KC启动首段，不选PC、不搬旧AP状态，只绑定自身页表中的KC原词，对照start.s，到第一个真实vendor/context/缺backing处严格停。此slice开始XNU原词执行，构造器前仍有已声明ABI连接缺口。
稳定恢复包20261214-sptm-file-entry-vm-pmap-and-uat-modes.tar.gz固定源22c05c9，190文件/4557001B原始/1690745B压缩，依赖caller-gexit-and-entry-gap包；保存同源BootKC新输入/producer/constructor-GEXIT组合、UAT分类两case、nonnull-pmap及其原runtime父现场。排除进行中的xnu-entry目录，打包无guest/C执行。

XNU入口新片段完成：各侧直接消费实际GEXIT PC/自身页表，runtime=FFFFFE003BF48000；10个KC原词执行TPIDR_EL1/TPIDRRO_EL0清零并进入冷启动，0次RAM访问，3个架构事件（含末尾pending）。严格停在runtime+40/linked A8C4040的MSR VBAR_EL1,X9（D518C009）；证据Q/sptm-boot-entry-targets/new-source-abi/positive/handoff/exit/xnu-entry/。
下一实验：VBAR_EL1更新由固定m1n1原guest_vbar/sprr_update_vbar完成；同actor source handle以既有GEXIT source journal仅作读取证明重建已确认source状态，不重执行旧guest前缀/维护指令、不覆盖新TPIDR写入。只把新VBAR产生的实际CPU操作计入新增指令；预期继续冷入口，遇真实未知source-MMU/vendor/backing严格停，禁止直接移植完成source struct。
VM静态结论：vm_page_stolen_count初值0（vm_resident.c:444、目标common零填充），真实pmap_steal_memory_internal在8106464调用813CC90、检查成功后8106484累加存AB5DBFC；vm_mem_bootstrap@8733920先8733980→vm_page_bootstrap@8735988，在PMAP_STEAL与bucket/锁偷页及pmap_startup后才8733A28→vm_map_init。因此当前paused现场需要之前真实物理bootstrap产物，不能把初始0当最终计数。
VM首缺输入：同Bus的pmap_steal_memory@8106340先在8106368读取virtual_space_start@AB81B48/8B；该字段及virtual_space_end由pmap_bootstrap@8141C78生产，first_avail@79D9270先由arm_vm_init@815153C生产。后继还需本侧kernel pmap库存、物理页/页表及实际SPTM映射返回。本轮只定位，未重复执行paused vm_map_init或替换计数。

VBAR-source结果通过：2个新增KC退休词（VBAR、ISB），累计12；0RAM/0新增source helper，原guest_vbar把XNU exc.vbar写FFFFFE0039647000并读回。SPRR已启用，该原source分支不更新HOST VBAR。实际SPSel1@runtime+48（D50041BF）触发UC_ERR_EXCEPTION；保留PSTATE600003C4及CurrentEL/HCR/SCR receipt。
下一实验：用独立最小Unicorn2.1.4 CPU比较PSTATE EL1t/EL1h、实际MRS CurrentEL、SPSel及SP banks/TLB_CPU，解释PSTATE=EL1t而CurrentEL CPR读值0的冲突。仅修证据指向的模式/恢复适配，缺失SP_EL1继续严格；不把ISA异常伪造为guest成功，也不重跑已通过12词。

Unicorn原始实现已读：官方2.1.4/qemu/target/arm/unicorn_aarch64.c:383..386的PSTATE写仅pstate_write；CP_REG写403..406则调用arm_rebuild_hflags。cpu.h:1248..1256的pstate_write不刷新hflags。候选原因是恢复PSTATE后翻译缓存模式未同步；下一最小探针比较同值CP写前后SPSel，只有确认后修new continuation恢复。原文https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/qemu/target/arm/unicorn_aarch64.c；https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/qemu/target/arm/cpu.h。

最小探针已排除SP_EL1初始0导致SPSel异常：Unicorn2.1.4在只写PSTATE后沿旧hflags执行；同值HCR/SCR/TCR CP写同步后实际MRS CurrentEL=4、SPSel成功。54组初始/128组切换/8组SP bank通过；PC重写/TB flush/context往返/ISB均不修复。CurrentEL raw CP_REG视图总0不能判译码EL。证据Q/sptm-xnu-spsel-probe/{checks.json,raw-cpreg-source.json}。
下一实际CPU实验：冷入口只对本侧HCR执行同值API写，同步后端并断言PSTATE/完整frame/roots/keys不变；不改guest输入。继续A8C4048双SPSel/两次MOV SP建立本侧异常/IRQ栈，真实BL A8C4070→A8C8010；原/C比较双SP bank known标签和实际参数/LR。
下一重定位首块实验：消费上述真实BL后各自现场，执行arm_slide_rebase_and_sign_image@A8C8010的PACIBSP、栈保存、guard读取及BootKC header/slide推导，读写保留本侧物理后备；不提供guard/header/新stack fixture。预期原/C逐词和访问匹配，遇真实缺失页/字节或第一个未实现原分支严格保留。

冷入口首轮新增异常保留cold-native-failure.json：同值HCR同步后SPSel1退休，下一ADRP在正确fetch原词4A1A0090下抛UC_ERR_EXCEPTION。下一有界实验比较自身KC冷block一次预物化与逐词物化（CPU-TLB启用下mem_write物理地址的TB失效可能覆盖不到虚拟译码块）；绑定真实原字节不改变guest输入。B仅追加新独立序列探针，A保留真实父现场失败后续接入。

冷入口双SP及真实BL原/C通过：11个新增词/0RAM/4个架构事件，SP_EL0=FFFFFE003C288000、SP_EL1=FFFFFE003C290000，known-mask=3；实际PCFFFFFE003BF4C010（A8C8010）、LRFFFFFE003BF48074。HCR同值同步frame/PSTATE/roots/keys不变；整段自身KC预绑定排除ADRP译码缓存异常，旧失败保留。旧12词未重跑，source调用0。

重定位checker首轮停在入口、零退休：C源码case后带左花括号的PACIBSP未被绑定regex捕获，原执行support集合缺入口、C action读不到该word。已修regex支持带块case并要求完整28条，保留slide-prefix初次原/C失败；新slide-prefix-v2只执行此前未开始的真实函数。

重定位真实首块原/C通过（slide-prefix-v2）：28个新退休、3读17写、1PACIBSP，经本侧实际栈保存、guard及kernel vmaddr读取，自产slide与BootKC header，magic FEEDFACF后真实PCFFFFFE003BF4C098（A8C8098）。同CPU已知寄存器/20有序VA-PA访问/全部RAM/keys一致；新栈/header/guard fixture为0。
下一实验：各侧从真实A8C8098（不再执行28词）继续同一函数内联kernel_collection_slide的load-command扫描与fixup入口，公共arm_init_sptm.c+dyld_kernel_fixups.h对照固定KC原词，至首数据/PAC缺口严格保存。原/C分别消费本侧header和栈；既有KC adjust独立fixture不导入本轮。
附加独立探针已确认逐词物化旧TB问题：18例仅新序列，整段原字节预绑定通过；真实VA清TB/全flush通过，MMU开启时按PA清TB仍失败，旧probe/主线均未重跑。证据Q/sptm-xnu-spsel-probe/cold-sequence/checks.json；后继KC checker在执行前预绑定本侧支持词。

同一XNU重定位函数A8C8098续跑原/C通过：4564新词/672访问，实际沿空segment分支到A8C851C（VAFFFFFE003BF4C51C），首fixup写尚未发生。新增目标/C保留在slide-prefix-v2/fixup-scan；原whole-scan初次进程exit1已结束。下一只从两侧自产851C继续真实跳空段后继，保留849C为本slice精确边界，4564词不重跑。

首fixup续段原/C通过：从各侧自产A8C851C再66词/10读1写，真实A8C8454 PACIA1716/action21并在8498回写首signed pointer，精确slice终点A8C849C=VAFFFFFE003BF4C49C；2679674B RAM、known-mask7FFBFFFF、架构/CPU/有序访问一致。fixup-scan两段合计4630新词/683访问，加XNU入口/sourceVBAR/双SP/首块51词，本轮该真实后继累计4681。其余链和函数RET待下一scope。

恢复包20261214-xnu-cold-entry-first-signed-fixup.tar.gz固定源fd78a54，177文件/5601549B原文/1310739B压缩，依赖file-entry-vm-pmap-and-uat-modes；保存XNU入口/source重建/VBAR/双SP/重定位扫描/首signed fixup原/C、初次失败与PSTATE/TB独立探针，补存native VM paused父现场vm-early-submap-runtime。打包不执行guest/C。
下一沿两侧A8C849C保存态接真实后继读取/chain推进，先以明确checkpoint限制单次记录规模，再恢复其余fixups与原函数返回；保留SPTM实际main GPU/loader及constructor ABI间隙，native VM物理库存前驱不补值。

本轮前一goal turn为progress：fd78a54实现真实KC冷入口/首signed fixup并以de2f7be推送177文件恢复包。下一从各侧A8C849C继续，旧4681词不重跑；新增C bounded接口逐退休计数，预算用尽在实际PC/status6保存，真实BL退1词并pending真实callee。原入口849C默认slice保留。
并行独立推进750DC caller，目标缩小constructor ABI间隙；离线解析固定KC fixup数量/key分布用于安排真实执行块，原始/独立C均沿各自RAM/keys/来源。完整fixup后预期到85C8 BL adjust，若数据/架构依赖缺失则保留精确strict现场。

bounded链首块原/C已通过：从首fixup后再25000退休/2796访问/340签名，checkpoint6停VAFFFFFE003BF4C458，已知mask7FFBFFFF。原target产出3.88秒、C3.78秒，未重跑旧4681词。结果first-store/remaining-chain/chunk-001。
固定文件离线inventory：516710 slots/368 chains，全部format8，auth451016=IA448778+DA2238，未认证65694，最大链2048，目标链路径约2485万词。完整slots.jsonl.gz保留fileoffset/raw/runtime slot/rebased/modifier，第一条与已执行9C0000/8011000001720E98吻合；一个ADFBFFC槽跨16KiB页。证据Q/xnu-fixup-inventory/，CPU执行0。
性能新实验：对真正下一checkpoint使用bulk CPU执行（每条原词仍执行），以代码hook观察PAC前后；独立C继续逐语义迭代并比较完整有序数据访问与状态。代码fetch改为静态raw/PTE字典+完整16bit word-id有序流，缓存若遇code/PTE写立即失效。完整原词fetch保留，抑制重复路径JSON，判定以新scope原/C实际结果为准，不复跑25000已过块。
SPTM caller独立续段原/C128词/30访问/16架构事件，三次8ED24注册真返回，75120 LDSETL X8,X8,[X28]因继承X28=10000000无映射严格停status1/8B。外层main真实producer73670 ADR X28,A53F8（raw5CEC1810）；当前函数ABI缺该outer frame，75120不能补值通过。证据Q/sptm-boot-entry-targets/new-source-abi/positive/caller/。

新bulk+lossless journal实际100000退休/11122访问原/C通过，checkpoint6停FFFFFE003BF4C49C；原fetch100000/C实际签名fetch1385，无跳过guest，无PTE/code失效写。原/独立C产出6.32/5.49秒，状态文件187632/186634B。证据remaining-chain/bulk/chunk-001；逐词完整序列在本侧16bit gzip流/字典。
下一性能定位只profile下一100000新退休（parent=bulk/chunk-001），保留实际新target/C；不重跑已过块。根据真实调用耗时再决定数据翻译缓存或并行，避免无依据优化。

profile下一100000新词已通过（12109访问，停FFFFFE003BF4C400）；真实热点是LoaderBacking.write全表扫描/排序：10382次19.209秒（含profile开销）。接入只对本Reader生效的bisect+完整row-start页组重写，保持原有全overlays/overlay_starts/state序列化与未知backing错误。下一只从该新现场执行indexed100000新词，对照原/C有序访问、RAM、CPU、架构、keys和source，不复跑旧块。
C返回栈标签来自本侧原A8C8010输入的known_mask（C-v1/input-state），只传递恢复X19..30的已知性，所有guest值继续从本侧RAM/CPU产生。collection377词C模型已就绪，待真实fixup BL8880后进入。
indexed新100000词/11790访问原/C通过，精确checkpoint6到FFFFFE003BF4C4C4；未重跑旧225000。实例级writer独立5341次全canonical差分通过（未知gap/大row前后缀/异常/原state保留），本次实际CPU+独立C同时验证factory接入。下一从该自产checkpoint分段500000退休继续完整fixup（最多60块），到真实BL调整callee或新增strict依赖停止，保存每段双方输入/输出。
全量剩余链前5块各500000新词已过，合计2500000词；加先前四新块325000词，后继累计2825000，停FFFFFE003BF4C4F0/status6。完整run继续同一进程57900，不因观察输出而重启。返回后的collection377词及cold-return四MOVK代码已编译/raw绑定，等待本连续链实际到达。
恢复包20261214-xnu-fixup-chain-through-3325000.tar.gz固定源5679d95，191文件/48341627B原文/33964873B压缩，依赖xnu-cold-entry-first-signed-fixup；含首325000新词、全量前6块3000000新词、完整ordered fetch原/C、profile、SPTM caller strict与离线slots、writer/fetch/bulk独立证据。当前full后续进程仍持续，仅打包已完成scope，不执行guest/C。代码5679d95已推送私有分支。
全量full前24块各500000词原/C已过，后继累计12325000词，终点FFFFFE003BF4C458/status6；同一进程仍活跃。新增FIXUPS_COMPLETE GENTER source适配已固定原m1n1 handle重建、双SP/fullframe输入与原handler入口，离线编译完成、当前source新调用0。cold-return checker把真实未退休GENTER的strict missing记录为绑定raw00201420，与C边界语义一致。
新增三个恢复包固定源6652287：chunks007-012=113文件/32808375B原文/24986009B压缩（含GENTER source准备0新调用）；013-018=102文件/39910372B/32279915B；019-024=102文件/47991799B/40342985B。依赖依次through3325000→007-012→013-018→019-024，完整保存到后继12325000词，打包未运行guest/C。
下一连续实验：完整fixup真实BL到A8C8880后，原/C各自继续collection函数并恢复本侧frame，再由85CC epilogue真实RETAB到A8C4074，四MOVK自产X16=15后停原00201420。预期source原GENTER处理本侧完整frame，生成实际SPTM入口或精确strict；完成才按own current_SP_banks进入实际SPTM603F8前缀到首SIMD或新缺口。旧cold_SP_banks仅历史XNU库存，不用于重写新SPTM SP1。
GENTER消费者/source-after原MRS sidecar已编译准备，均0新guest；SPTM新65词bounded C已冻结。新编码事实D53EFB2A/28=TPIDR_GL2，按固定源REMAP读本侧SCXTNUM_EL1；C注释已更正。FIXUPS_COMPLETE槽15静态签名指向S+76248，实际dispatcher认证与handler尚待连续GENTER到达。full前41块+325000后继=20825000新词原/C过，当前FFFFFE003BF4C3D8。
恢复包chunks025-030固定源735a6f7，115文件/56076399B原文/48184333B压缩，含source-after只读MRS准备；031-036同源102文件/63637954B/55821129B。依赖019-024→025-030→031-036，原/C后继累计18325000词完整落包；旧guest/C零新增运行。
full前48块+325000=24325000新词原/C通过。第49块原侧在473953次entered、A8C83E8 LDR X5,[X4]出现bulk early stop，原程序未保存异常细节。下一只重入未完成49块，新增异常现场保存和read回调前frame；假设为reader missing触发emu_stop，预期得到准确PA/width/reader错误；若missing为空则排除该假设并查其他stop钩子。已过48块零重跑。
49块异常已实证为backend物化缺页：本侧VAFFFFFE003C450FFC→PA3008F84FFC，LoaderBacking原8B=a4abe302fee41080完整；fresh UC只map首4KiB时host mem_write同样UC_ERR_WRITE_UNMAPPED，map次页后成功。故障前读回调完整frame已捕获，故障LDR将X5置0，不能用异常后的frame。新scope从本侧pre-read capture截取已退休473952词，丢弃未退休尾fetch；独立C只执行本侧同长新前缀对照，旧48块与原473952已成功前缀不重跑。后续只补map已由Reader证实8B覆盖的backend页，再继续真实失败LDR。
本侧故障前473952词captured-prefix原/C通过（55508访问）；原侧取自真实pre-read frame及完整既有RAM，异常后X5=0未采用，尾部未退休fetch1被截除，原已退休前缀重跑0。补map整个已知8B覆盖的host 4KiB页面后，原失败LDR真实新执行1词/1访问通过；再53474词/6592访问真实BL到A8C8880。后继累计24852427词/2520544访问，writes516714，扣尾globals/stack5并加旧首store1=516710 slots；auth451015+旧首1=451016，精确吻合独立inventory。完整冷XNU到callee累计24857108词。
collection实际115778新词/35391访问原/C通过，真实RETAB到A8C85CC；slide尾16词/15访问真实RETAB到A8C4074；cold四MOVK4词/0访存自产X16=15，在原GENTER A8C4084前strict。原/C完整XNU冷路由累计24972906词，后续source GENTER开始使用各自完整frame/SP banks。期间C盘满导致cold首次在word-binding保存前EIO（guest0）；184个归档606180539B逐文件copy+SHA256验证迁G并保留recovery-data目录联接，另3个待推送归档199696570B已保全G。GENTER/cold/SPTM后继新scope均先建G目标+Q路径联接。
真实GENTER source两侧一致通过：1个GENTER语义退休、各5条新CPU维护原词，完整frame/双SP投影到FFFFFE00186E43F8=S+603F8。旧guest/维护重跑0；共用原m1n1 source架构提供器一致性，独立硬件验证false。SPTM successor首次重建触发旧Provider要求EL1t4断言（当前合法EL1h5），目的SPTM词0；下一以本侧pre-GENTER历史CPU作独立source replay，当前CPU不改回旧mode。
037-042/043-048/final-fixup-chain-and-signed-return三包固定源f445c49，102/102/95文件，压缩63742525/71551882/64402163B，顺接031-036；含到collection/slide真实RETAB的完整原/C及raw failure/pre-read capture/单词修复。

SPTM GPR前缀原/C32新词、23访问、3架构事件通过，实际停S+608F0首STP D8,D9，6858298B全RAM/known7FFBFFFF一致。历史source以独立EL1t scratch重建，当前EL1h frame/SP/roots保全，旧guest/维护重跑0。证据Q/sptm-fixups-complete-live/checks.json。
下一实验：从两侧608F0自产现场保存D8..D15、SPSR_GL1/SP_EL0/ELR_GL1与嵌套深度，然后真实尾跳8EE70。SIMD值来自各侧保留的software CPU bank（原case main_unused_raw_SIMD显式声明初始全零，后续本侧原词产生实际Q0..）；新C只读本侧D8..15并带knownmask，不从target导入。预期19新词到8EE70；若source/sysreg/内存缺口则保存原word处strict。

SIMD保存段实际19新词/15访问原/C已落盘到8EE70；边界诊断证实UC active SP_EL1原slot仍3E0A0000，实际MOV/STP后选中SP=3E09FFF0，规范bank从本侧活动SP获取，raw slot另存。原/C的D8..D15低64一致并各保留完整Q；旧域Q0..Q3载体原本不同，比较只消费D8..15和各侧Q不变，离线修正比较器，不重跑19已落盘词。
下一实验沿各侧实际8EE70进入request15分派，读取本侧state/event/权限表、执行真实认证路由与stack switch，到60320 BLRAAZ前保存。预期从表计算handler signed pointer；若原source/本侧metadata缺失则在实际MRS/读地址严格停，绝不选定handler跳过认证。

SPTM分派原/C62新词/17访问/5架构事件到8EBD0严格通过；GXF_STATUS原source读1。state5/event2在5A2B8读next9、signed handler DEC7FE00186E421C、发布context1；请求class0/group0权限594F8实际0，TBZ拒绝，尚未BRAA/stack-switch/BLRAAZ。saved target/C核心action的operand/modifier/value一致；完整backend frame分别保留诊断（C算术在C内，backend其他GPR属opaque，不跨actor比较这些debug快照）。
下一仅续8EBD0权限诊断到实际BL94A64并保存pending；同时静态定位594F8原writer，重点对照750DC caller/8ED24注册，定位缺失初始化后再补实际前驱。权限字段保持本侧实际0。

权限拒绝后继原/C20新词/9栈写通过，实际BL8EC1C→94A64，LR8EC20、pending参数X0=23h、完整frame/RAM均保留；旧62词不重跑。累计本轮SPTM133退休（32+19+62+20）。
权限初始化原producer静态已定位：8EDA8/A9000941 STP X1,X2,[X10]，X10=选表+domain*180h+W0*18h；750F8原调用8ED24以domain0/W0=0/X1=8EFC8/W2=2发布594F0/594F8（随后group1/2 mask4/8）。现成caller128词独立scope已跑过注册，但当前constructor/GEXIT/XNU同Bus尚未接750DC..75D50，故实际mask仍0。下一接该原登记producer与真实父帧，不能从独立scope移植mask/RAM。handler16词只raw绑定/编译，尚未执行。

恢复包20261214-xnu-genter-and-guarded-request-state.tar.gz固定源f5a0a4f，652文件/90622567B原文/82153744B压缩，依赖final-fixup-chain-and-signed-return。包含cold MOVK/source GENTER/完整SPTM133词原/C、source重建修复/四寄存器reader准备、未接收权限拒绝现场、保存失败空scope及迁盘完整性receipt；代码与包均未执行旧guest/C。

前一goal turn为progress：f5a0a4f实现SPTM保存/分派，133词原/C通过并定位权限producer缺失；a28d69e已私有推送652文件恢复包。下一验证750DC caller所需outer-frame的原producer与已有main现场，预期从同actor已有自然frame进入登记与75D50，若现有frame系独立ABI占位则保留边界并选真正main生产路径；不移植完成态。

新证据更正X28来源：10000000为89F14原MOV X28,X1自产mem_size；89F34将X20置59000，当前I/O帧仍活跃。原89EE0/89EF0 spill outerX28=A53F8/X20=58000；需8AC2C/8AC3C/8AC44真实恢复返回main74FC4，而非改寄存器。
真实UAT当前Q/sptm-entry-slot-cpu/io-source-ans/owner/nvme/dispatch/next-owner/uat/initialize/C-v1/checks.json已确认2712词缺/arm-io/sgx，源构建器只选SART/ANS漏选原IPSW静态sgx。固定DeviceTree.j717ap.payload原sgx[20F74,21464)1264B/26properties/0children存在；运行态8个GPU region base/size原固件确实缺。下一仅把原sgx节点在896A8输入branch追加（源parser/build和各侧writer），完整新后继至UAT，预期由缺node推进到缺gfx-shared-region-base。旧ANS分支不重跑，新物理输出在G。
并行实现729F8/884C8区域重分类wrapper，复用同Bus6DC94/87B68服务，先用明确helperABI原/C新输入对照首次严格边界。真实CL4/TXM交接/event5/ERET均仍需前驱，不把75120..75D50当线性空洞。Claude本轮一次咨询认同producer前推必须保持新scope/实际主线边界，root优先补真实main漏选静态node。

并行新增区域重分类wrapper实验：以各侧当前真实UAT库存作明确729F8 helperABI，只选PC，原词自产SPTM-ro/old2/new3参数，通过同Bus884C8/6DC94扫描实际40B描述符；87B68保留真正tail pending。预期phase准入后到实际retype地址，或保留原phase/name诊断。比对全orderedRAM/PAC/knownCPU，strcmp未声明SIMD输出保持opaque，wrapper不消费；native/main调用连接仍待。
下一新增continuation：从已通过729F8/884C8各侧真实tail87B68，使用本侧SPTM-ro描述符自产PA=3004EC0000/pages23/old2/new3继续原重分类与权限函数；原/C同Bus、无新phase/metadata输入。预期自产metadata kind3并进入真实877A8/87100，止于下一真实barrier/service/缺口，旧779词不重跑。
区域重分类后继469词/129访问/5actions、2695576B全RAM一致；首SPTM-ro页kind2→3和真实PTE store、DSB均执行，23页请求先停首8783C→86C4C。下一仅从该真实pending执行原TLB dispatcher，预期当前rootkind8选择实际VAALE1IS并RETAB到87840；缺metadata则精确保留，旧779+469词不重跑。
新静态SGX输入连续链闭合：原firmware SGX1264B/26属性从896A8声明输入、两侧各自ADT writer/parser/build发布后，经CPU/guarded/ranges/SART/NVMe真实main到UAT。新UAT回调5370词/1076访问/178actions、2696840B全RAM一致，真正722A0→94A44，missing_node=None、缺gfx-shared-region-base；未增任何运行态GPU物理地址/内容。区域helper后继真实TLB75词/24访问/5actions对照通过：metadata framekind8选择D50883E9/VAALE1IS，issue1、RETAB真实回87840，累计helper1323词。另新增main74FC4..75084完整49词C/raw绑定/严格编译已过，0guest，等待真实I/O epilogue。
下一从各侧真实87840继续writer屏障/epilogue、87D24页循环与下一页metadata重分类，使用新增187-word PC-aware C；调用877A8服务先留NULL，预期第二页原87D20→877A8 pending，保全当前双帧/known tags，旧1323词不重跑。原helper/retype入口mask取本侧saved input，writer保存的X19/X20/X29/LR由原87C04/87C08/prologue/BL自产。
87840后继102新词/25访问/3actions原/C通过，实际RETAB回87D24后进入第二页metadata重分类，87D20→877A8 pending；累计1425词。下一同一新scope从本侧第二页877A8 pending，通过实际permissions_tlb与专用writer六词RETAB服务、外层PC-aware retype逐页循环，预期完成剩余22次权限/TLBI并真实87D74 RETAB到72A1C，再读取本侧已产GXF/TPIDR/CTRR软件bank到首真正calleeboundary。绝不直接标23页完成或跳过return，旧1425词不重跑。
恢复包20261214-static-sgx-and-region-reclassification.tar.gz固定源83b8087，759文件/24247515B原文/9186456B压缩，依赖xnu-genter-and-guarded-request-state及source-tables-roots-and-cpu-stacks/source-layout-and-sart-dispatch/source-sart-and-nvme-init-return/uat-owner-and-runtime-region-gap既有链；含新SGX整链、779+469+75词helper后继完整原/C、静态input/parser及49词未执行main准备；G盘落包，0guest/C新增。
完整页循环原/C已落盘并逐项比较通过9077词/2557访问/221actions，实际停72A4C→788B4。原先预期剩22次权限调用被原码排除：23页范围中原metadata含1个kind8根表页、3个kind9页表页，87C58真实跳过，实际19个kind2页改kind3，权限/TLBI19次；当前scope余下18次完整writer/TLB/RETAB均成功。修正统计判据为逐原读记录派生eligible，已执行9077词不重跑；原23页路径与全RAM既已匹配。
完整剩余页scope最终PASS：9077原词/2557有序访问/221actions、2695576B全RAM/knownCPU/sourcebanks一致，18个新permissions/TLBI/writer真返回；加首scope共19匹配页，kind8/9四页保持，实际retype RETAB返回72A1C后本侧GXF/TPIDR/CTRR_C/D读取，72A4C→788B4真实pending。整条helper累计10502词/2928访问/281actions。CTRR_C/D新MRS通过固定m1n1头789/790行编码映射只读已有本侧controls，未创建hardware值。
恢复包20261214-region-page-loop-and-authenticated-returns.tar.gz固定源4979b5d，22文件/741726B原文/312906B压缩，接static-sgx-and-region-reclassification并列明既有source-IO四包；保存102词后继/9077词完整剩余页原/C、逐权限/TLBI/RETAB日志、187词和6词API准备、只读register reader编码准备。0旧guest/C运行；当前下游788B4尚未执行。
存储故障已定位并处理：Git4979b5d提交成功后自动geometric-repack临时tmp_pack_2p7EvU写满C，后续git add/index写失败；4979b5d已先成功私有推送。关闭本仓maintenance.auto/gc.auto，将该410517504B单个失败pack原文件保全迁G并SHA256校验，receipt=G:/apple-research-generated/20261214/git-failed-repack-preserved/migration.json；未删除用户目录/资料，C释放至821858304B。后续只重新提交此前未成功的归档/文档。
下一从真实72A4C→788B4 pending接新增32-word CTRR setup prefix，加本侧原72440 DT lookup服务，预期查询/chosen/lock-regs后实际缺node诊断78C50→94A44，或在78904未覆盖处停；不填CTRR值、不替换ADT，原/C保留完整上下文，旧10502词不重跑。
CTRR setup新scope904原词/309访问/33actions通过，2695576B全RAM/knownCPU/source一致；原72440查询/chosen/lock-regs返回缺node，原78C50→94A44 diagnostic pending。固定DeviceTree实际有该静态572B子树[20904,21476)与6节点，仅name/phandle、无flag长度，当前analysis input构建漏选；原bytes已保全fixed-lock-regs-source.json但未注入当前ADT。新增C32词/完整函数268词其余未实现，下一先定位amcc runtime字段再从producer补节点，避免跨scope移植。
恢复包20261214-ctrr-setup-and-lock-regs-source.tar.gz固定源9cb5ac4，12文件/429955B原文/199155B压缩，接region-page-loop/static-sgx两包；含904词setup/DT查询原/C、原固件572B静态lock-regs尚未发布的字节/属性、32-word编译绑定准备及Git磁盘故障保全receipt。
后续268词仅离线定位，0guest：补lock-regs骨架后788B4先78920找amcc，再78958查aperture-count（4B、<=16、A51B8）；其余aperture-size/plane-count/可缺plane-stride/count*8B aperture-phys-addr及cache-status和四组CTRR寄存器记录全部需runtime DT，固定firmware全树无这些key。原m1n1 hv/amcc.py:17..38、adt.py:266..270均为consumer，不产生字段。精确查询/长度/诊断/发布PC已写现有sptm_boot_region_transition.md；下一不能把572B静态骨架当runtime配置。
新goal turn：上一轮为progress，831b1d5已私有推送staticSGX/main链、11406词区域/CTRR原C以及完整新G盘现场。下一并行补788B4完整body与78CE4/78EE0 register parser，root接原DT/property/copy/format服务；另定位first-DT前的静态lock-regs输入producer。预期现有runtime缺值仍精确保留，新增代码用真实原词/本侧source发布来验证，不把旧成功scope重跑。
假设：把 J717AP 原始 lock-regs 六节点在首次 DT 解析前纳入两侧独立发布，旧 245 词复制的物理访问与 ADT 保留区无交集，可复用各自 72924 快照。预期两侧首次初始化返回 73698，phase 3，六节点字节完整，保留 BootArgs 对和五项总线属性。任一旧访问重叠、发布差异或新轨迹分歧即排除。
原始72924返回73698，981词，发布3304B，lock-regs [1864,2436) 逐字节吻合。下一独立函数ABI在两侧各自首次 DT 返回上调用配置解析，预期两个节点查询均成功，首个缺失属性为 aperture-count，进入对应缺项诊断。若节点查找失败、字段意外出现或访问/状态不同则排除。
首次DT原/C通过981词、330访问，phase=3。新树的原始独立解析到首个缺失属性诊断，1984词、592访问。下一从各自首次DT返回继续真实main，经header、entropy、workspace和描述符到layout；预期两侧在88A78一致，若新增子树引起访问或RAM差异则以首次分歧为界。
新树首次DT后的独立AMCC属性查询原/C通过1984词、592访问、59架构操作、92164B，确认首缺aperture-count。真实main从73698到88A78通过76523词、258032访问。下一由该布局自有producer继续表构造，预期新分支能以自身读取证明复用已知片段，到89094库存、RAM和表一致；任何依赖旧树布局的读取需在新分支执行。
第二次发布原先从旧版汇总读取 analysis_ADT_bytes，新树已改为各自首次发布的 adt_bytes。先用新树各自首次返回的快照做无guest序列化试验，预期附加SART/ANS/SGX/CPU/defaults后六节点起点与原值不变、两侧完整输出一致。后续896A8实际接入仍由新表、上下文和重定位产物提供。
新树第一次返回的序列化试验通过，两侧由3304B生成20564B，10个CPU，lock-regs仍位于1864，guest 0。证据Q/sptm-boot-region-transition-live/prepare-ctrr/lock-regs-serializer/checks.json。已将--lock-regs-root贯穿SGX/ANS入口，选择对应树、layout、tables、context和relocate现场。下一经真实重定位及第二次DT解析后检查原六节点、CPU0和SGX输入是否由同一分支继承，任一旧树来源或状态差异排除。
新树表分支原码到89094，库存539780词/475534访问，随后47段中46段凭1672445次有序读复用5903175词，第3号提交段因旧日志中BootArgs地址不同执行172344词。原码共2577598次表访问，参考C独立运行中。
C库存输出已独立落盘，先用现有compare_inventory核对，再由原码自身89094继续区域合并、排序与序列化。预期区域展开后每页与输入描述符一一对应，BootArgs和AVAILABLE相邻，任意重复、丢失或翻译差异即排除。
新分支inventory原/C已过539780词、475534次访问、858918B。原码并行完成regions-sort/phase/ordering共5498词，展开16375页、11区，首区7137页，止于893A4。表C比较仍在进行，随后经sptm_io_source_sgx_check.py --lock-regs-root ../../sptm-boot-region-transition-live继续本侧CPU和I/O。
上轮为progress，b09d655已推送，WSL会话76324在继续独立C页表计算。新实验从本侧首次DT输出独立调用四个AMCC子节点解析器，按本侧已发布序列化树定位父节点。预期各自找到子节点并在page-size-shift缺项处停止，原/C的访存、翻译和寄存器一致；若指向错误子项、发生记录发布或执行分歧则排除。
四个AMCC静态子项均由本侧DT找到，page-size-shift均缺，目标记录0写。原/C依次548/786/1024/1262词，共3620词、1254次访存、128次架构操作。下一独立调用cache-status属性解析器，预期使用原始格式串拼出cache-status-reg-offset，调用属性查找后停止于缺项诊断；若格式串、目标字段、返回栈或读写轨迹不同则排除。
同一解析器另选可选字段enable-reg-offset，输入来自首个静态子项，预期缺项时原/C正常返回、栈复原且记录保留。两例只执行独立属性读取，任何后续字段访问或记录写入即排除。
表会话76324已正常结束，原/C对上2577598访存、149518事件、1039198B、13287个不同物理页。实际重定位后继续第二次DT与CPU查找，预期仍为10个CPU、启动CPU0，lock-regs六节点原值完整；若子树移动或两侧原码/状态分歧则排除。
新分支区域、页表安装及7项重定位通过。第二次初始化982词/330次访问，CPU0查询6243词/1334次访问，原六节点保持。两次独立属性读取原/C通过：必填cache-status-reg-offset缺项诊断969词、可选enable-reg-offset正常返回959词，合计670访问/51架构操作。下一沿同一来源继续CPU栈和存储、GPU设备枚举，预期前序输入完整继承，停在缺失的运行时GPU属性；若来源回退、节点丢失、访问不一致则排除。
新增%s格式化单独三例（offset/mask/value）原/C一致，共2169词、762次访问。静态AMCC首次查询和六个独立解析例覆盖主体50/268、寄存器解析57/127、子节点36/99、包装器15/15个不同指令地址。
当前I/O输入描述写死为SART/CPU/defaults，无法表示继承的lock-regs、ANS和SGX。下一在范围表消费与UAT回调出口用每侧实际地址翻译读取各子树，与上传时的序列化内容逐字节比较；若任一子树丢失、变动或两侧位置不同则定位第一次分歧。
10核栈已返回，115712词/142272访问/1185架构操作，64次分配。随后两侧从当前DT wrapper各自读出20564B、88条I/O范围。原始静态节点偏移/长度为lock-regs 1864/572、sart-ans 3304/284、ans 3588/1836、sgx 5424/1264。证据lock-regs-io/cpu/after-stacks-adt.json。
上轮为progress，已推送890f9c3，WSL会话64880继续存储枚举。下一把现有受长度检查的内存复制与设备树服务接到同侧Bus，用已发布DT中的实际非敏感字节作显式普通复制输入。预期8B和128B两种路径的访问、RAM、已知寄存器与原码一致，目标使用本侧栈下独立工作区。若返回、长度或内存分歧则排除；静态输入缺少的运行态配置保留缺项。
新增组合C入口直接在第二次DT返回的两侧软件现场调用配置解析。预期沿同侧新页表读到相同AMCC节点并停在aperture-count缺项。普通复制只取该节点所在子树原始字节，工作区位于本侧栈下。两者均作为独立调用记录。
dt-config-services三例通过。第二次DT上的独立组合入口1984词、592访问、59架构操作，同样首缺aperture-count；实际DT子树内容复制至独立工作区8B/128B各22/41词，目的地址、字节、返回及全RAM一致。主流程范围表216891词及SART查找、转换、映射、返回通过。
APFS文件名格式化新增独立实验。已有文件名查询使用的sample与格式化的名称来源不同；预期在实际snprintf及_doprnt/putc中，缺省名NO-NAME和给定UTF-8名均与/..namedfork/rsrc按原字节拼接，正确返回字节数及末尾NUL。若读取未声明输入、字符变化或回调/写入分歧则排除。上游metadata分配及B-tree仍独立待接。
APFS 新增独立 A70938C 入口。预期从 X25 所指源 inode 的扩展字段表选择首个类型 4 且长度大于 1 的名字，之前各项长度按 8 字节进位；无字段、缺项或空名回落 NO-NAME。对照真实 snprintf 调用寄存器、栈上参数、初始化写入与完整 RAM，任一差异排除。另以格式化器各自产出的返回现场验证名称长度及 vnode 参数写入。
NVMe队列发布、ring初始化与owner派发已通过。UAT owner 1868词，回调5959词、1270访问、202架构事件，缺gfx-shared-region-base。复用三个已有比较结果校验CPU/范围表/UAT两侧四棵子树偏移长度及内容全部一致。
APFS写回继续复用已验证的注册生产者各侧实际AE14880写入和现有独占锁实现。预期挂载点、VREG、操作向量、资源名描述符及锁状态在原码与C侧一致，最终到达vnode_initialize入口；若读取不同向量或参数、锁状态分歧则排除。
A70938C选名5例首轮通过，原码18/31/27/28/46词，83次有序访问，完整RAM及snprintf调用ABI一致。首个空名称即回落NO-NAME；两个先行字段3和9字节分别占8和16字节，UTF-8输入取数据区+24。证据apfs-name-select/checks.json。
选名与格式化器合并实验从各自 A709410 调用记录及栈字节继续。实参、被调用者保存寄存器、栈及各自写入均须一致；易失临时寄存器按独立函数ABI统一显式初始化。预期两例真实返回A709414，名称长度24和27字节，参数及锁写入后抵达81A9158。若地址、写序或字节数不同则定位首处分歧。
XNU xnu-10063.141.1 bsd/vfs/vfs_subr.c:6981、7318 和目标81A9158/81A350C吻合。独立传入一个已分配的空vnode软件对象和上一阶段新写入的参数。预期清空调用者槽，取得并释放锁，清VL_DEAD，随后在81A3F8C/94/9C分别发布v_op、VREG、v_data。任一字段、访问顺序与目标分歧则排除。阶段到81A3FA0截止，原生空vnode分配和完整返回另计。
snprintf独立默认/中文样例936/1188词已通过。两条选名衔接路径在真实LR返回A709414，格式化936/1020词、长度24/27；写回各71词/33访问。按各侧81D0458及构造器原写入接通向量和新锁，参数区传到81A9158。显式空vnode上再各62词/20访问，取走输出槽、清VL_DEAD，v_op=93007E0、v_type=1、v_data=本侧fsnode，停81A3FA0。证据apfs-name-handoff、apfs-vnode-publish。
下一从81A3FA0两侧保存现场继续普通文件分支，对照vfs_subr.c与本KC的参数消费。先检查后续调用实际需要的mount或vnode字段，若缺失保留准确边界，禁止将软件对象的填充字节视为已初始化状态。
上轮8d0a3de已推进到81A3FA0。本轮延续各侧真实参数，显式声明空vnode的v_ubcinfo为NULL，保留实际未发布的三个zone指针。预期首缺84AED38读7A852A8；从三个独立分配后ABI接收空存储后，依次由84AED48写UBC、84AED90写pager、80EEF7C复制232字节对象模板。若名称、文件长度、各侧访问顺序/架构事件/公开RAM不符，或使用CC填充字节作为有效指针则排除。分配区发布与实际内存分配仍为独立前驱。
新增命名对象闭环假设。经原始KC template与format8 pager ops，原码应真实调用引用、属性更新和锁操作，pager引用1→2→1，UBC flags 2→3→7，control指向新对象并回到81A4010；预计缺mount+928。原父级两例保留文件大小0，另设显式非零文件大小0x5234软件ABI验证对象创建读取旧UBC大小0，返回再写新值。若借入任一完成态、目标提前离开、可见访问或状态不同则排除。
三例首次对照均通过。各32/14/39词抵达三个预期zone槽，随后746词、196次公开访问和10次架构操作从内联对象分配后入口返回到81A4014。pager引用1→2→1，UBC flags=7，control指向本次构造对象，非零长度0x5234只在UBC返回尾部写入。证据vnode-ubc-initialize/checks.json。
挂载构造器81A2254实际写mount+928。现有短例线程号A1B2C3D4超出802CA18普通互斥锁owner字段；下一从A709414调用者改用已有普通VFS线程/CPU输入，沿用同侧命名、空vnode ABI和UBC结果生成流程。预期新地址上的已初始化挂载提供默认I/O标志、队列与锁，随后发布输出槽并进入insmntque，实际取出资源名和长度到8189944；若改写已完成对象、消费填充值或任一公开访问/队列不符则排除。
首次组合把vnode_initialize入口也暴露给了上游writeback，导致尚未声明空vnode时进入下一ABI。恢复该调用边界后，普通VFS线程输入从A709414起跑通。挂载初始化353词/116访问，随后138词/45访问，输出槽及双向挂载队列已发布，挂载计数与hold均为1，实际读取UTF-8名称长度27，停8189944。证据vnode-mount-handoff/checks.json。
上轮e2d4630已把27B中文资源名送到8189944。本轮预期从nchinit实际循环生成ABEC3D8处256项CRC表，和vfs_cache.c:2990标量余数逐项一致；按各侧写入接入vfs_addname，用此前同侧字符串和实际长度计算同一哈希。若使用未初始化BSS、任一项/访问顺序/实际哈希有差异则排除。
目标格式8重定位将AC72160的启动记录绑定至87303B4及AC6A210，后者给出strtable锁、组和属性。预期真实启动函数与818D598内联初始化发布2048桶mask、指针和1024个互斥锁；保留818D594实际分配依赖。以原始挂载队列的27B名称验证空表插入、已有项再次查找及vnode+0xB8写回。每次分配保留首个缺失读，后续仅给显式原始空存储。若重复查找再次分配、引用计数不为2、未释放锁或任一可见访问/RAM差异则排除。
CRC真实2448词、134次访问，256项与标量公式全等。字符串表启动至写回和二次查找共9220词，哈希F44C60E4、桶228、引用1→2、占用1。命中解锁时CASL不匹配也写回旧值，已修正C并仅复测保存的命中现场，98次可见访问和锁恢复一致。
从vnode-publication各侧现场进入8090AF4，复用thread_ro软件输入和同侧UBC/对象。预期目标配置7A67C70=2，VREG使对象+AC位25置位，驻留数为0则计数不变，最后由原调用栈返回A70949C且X0=0。对照进程、线程快速老化条件；若标志、访问、锁或返回现场有差异则排除。
普通/进程/线程快速老化各202/201/205词，返回A70949C，X0=0，SP恢复，VM对象0xC0080→0x20C0080，零驻留，进程标志会短路线程检查。下一实验按原调用者X4→X22、A70947C锁地址及X28恢复显式APFS调用ABI，预期清除两个临时槽，设置VT_APFS=25并把vnode写到fsnode+20。若与v_data不互指、槽未清空或访问有差异则排除。
A70949C→A709694执行12词、6次访问，VT_APFS=25，SP+A0与显式外层X22槽均清零，vnode+E0与fsnode+20互指。X26/X28由同侧参数阶段恢复，fsnode+20初值由构造器A708E50/54提供，证据apfs-vnode-link/checks.json。
从上游A79E658保存的同侧调用帧和明确提供的查询记录，在A79E76C进入实际结果写回。预期flags=2把fsnode+98位37置位，走内嵌长度；flags=1读取48字节流记录，另把其中40字节写入类型8的xfield。两者应经真实ubc_setsize写入本侧vnode的UBC尺寸，增长才查监听者；比较完整可见访问及后续调用参数。若读取CC填充充当状态、长度来源混用、分配首缺或写入顺序不符则排除。
现有选名组件的X27为空，SP+3C/4C是CC。上游保存了A79E658真实栈及A709100、A709290、A709294访问。先从A79E6DC显式提供原始键存储，预期实际生成类型4、同侧objectid及含终止符名称，经分派表到A79E804首缺AE14D28。若键、原子记账或查询槽写入不同，排除该承接方式。
键产生段163词，生成类型4、ID 0x12345、7字节名称，停A79E804读取AE14D28。构造器退栈LR的7个差异字节在输入中已经存在，限定为原SP−8单槽并要求本次没有访问。查询返回显式样本的0/11字节与65539字节流均到A79BE74，流分配16/40字节各保留8026C78首缺，新增类型8标志0x20。
A715F7C经A7835E0发布fsnode桶及掩码，hw.ncpu成功分支以2倍核数设置锁数。预期原码与C产生相同的清零表、锁向量和组计数，再把同侧产物接到A79BE74，空桶应进入注册记录分配。若使用镜像未启动的零掩码、补入已构造锁、空桶命中或访问不同则排除。
设备树9个CPU节点作为显式hw.ncpu输入，既有有限vnode容量100产生16桶、18把锁，1067词/287次可见访问。真实空桶查找89词/19次访问，持锁13停802711C读取7F6D970。接下来从A79BED8给出32字节原始存储，预期注册阶段把fsnode发布到桶13且回指桶地址，退出初始化后清除临时持有者、标志和锁；如前后指针不互指或两侧锁深度不一致则排除。
A79BED8原始32字节存储后160词完成桶13链接，173词使节点标志0xA→8、owner→0，锁与线程深度恢复。下一段A709984预期释放fsnode锁，把vnode写回外层X2传入的槽并清空构造器发布槽。取A708C8C及A708DB0真实指令传递X2→X19→X6→X23→SP+68，若任何一侧写入不同输出地址、仍持锁或v_data回读不一致则排除。
外层X2经X19、X6、X23写入SP+68后，原码与C在A7099C8归还相同vnode，A7099D0清空构造器槽并从v_data读回fsnode。四段共169词/43次可见访问，停A709528。外层栈槽按相对偏移传递，源inode回指由软件输入。证据apfs-vnode-output/checks.json。
- 2026-12-15 APFS 源 inode 收尾：在各自输出快照上用同一线程执行 RW 初始化与 A709248 加锁，再接 A709528；预期 inode+144 增一、线程深度回到挂载锁基线、转 A70980C，任一写入或分支不符即否决拼接。
- 源 inode 三段原码 25+32+87 条与 C 一致，当前线程持锁深度 1→2→1，源 +144 增一后转 A70980C。
- APFS 资源回收：先保留现有快照的首缺，再给出独立的双 zone 与已计费 type4 记录输入。预期 A70980C 顺次清零两块、各入本 zone 的第一个缓存槽，退回 A709840；任何写入、事件、计费差异都否决该路径。
- 回收首缺 808C2EC 读取 79D3AB0；显式双 zone、已计费 79 字节记录与软件 CPU 下，582 条指令、997 次访问、14 次 DC ZVA 匹配，APFS 余 512 字节。
- APFS 双层返回：补上 A708C8C/A709054 栈保存，在已回收状态按帧接入两侧的原始保存区。预计 A709840 返回 A708DE4，外层读到三个清空槽并返回 0，X19–X30 与 SP 应完全恢复，否则排除该连接。
- 双层保存 55 条/45 次访问、返回 28 条/27 次访问一致；X0=0，X19–X30、SP 恢复，外层输出槽指向原 vnode。证据 apfs-vnode-return/checks.json。
- APFS 外层前驱：用已保存的 A708CD4 帧、源 vnode 与挂载现场追踪卷、inode 和属性名称。预期 sample 走未命中，SP+38 为空进入 A708DF4；若命中或缺少来源，按原码首个分歧定位。
- 原准备样本 inode+68=0x3f008，A708D64 检查 +69 的 bit7，预计直接返回 0x5d。分别验证原样本、该位清零的 sample 和镜像字符串 com.apple.ResourceFork；后者应走 A79B7B8 共享锁、空桶、解锁，深度回到起点。
- 原输入在 A708D64 分流且外层返回 0x5D；普通 sample 略过查桶，com.apple.ResourceFork 读桶13并释放共享锁，均到 A708DF4。
- 空 vnode 与新 fsnode：预期 A708DF4 清槽、释放列表锁后进分配器首缺；在独立的空 vnode 与原始 fsnode 存储输入上续接 A708E0C，预期写入 23 字节 tag4、对齐到24并经二次查桶转 A708DB0。若计费、指针或锁深度不符则停在分歧点。
- 新 fsnode 通过 A8163B4 分两次请求 16/24 字节，原始存储续接后写入 23 字节 tag4 与一字节填充。二次查桶实际到 A708DB0，内层 X3、X4、X6 指向各自槽，计费 464 字节。
- 继续同一外层栈到查询键。当前 A7090B4 的活寄存器与栈应产生源锁、空 vnode 和 47 字节键，计费 464+1024+47。旧输入中 7F64F38 保存的是链式编码，按 format-8 解析后应读取 AB8D200。任一地址或计数不同即停止。
- 空池原始请求到 8089564，SP+38 仍零；同侧显式空 vnode 接续的构造器栈通过内层源锁到 A79E804，47 字节查询键与 1535 字节计费一致。7F64F38 按 format-8 指向 AB8D200。证据 apfs-{empty-vnode,outer-lookup,outer-name,outer-key}。
- ResourceFork 的 47 字节键：从 A79E804 衔接 zone 申请和初始化，按实际访问判定 AE14D28 所指对象职责。并行用同侧 tag4 名称表验证 type8 数据追加；预期名称 23 字节保持、数据从偏移 24 开始、总占用 64 字节，否则查首个分歧。
- A79E804 / 8088EB0：使用显式非空本地缓存和已有线程，经真实取槽返回 0x1220 字节工作区；对照空缓存、空返回路径。预期 A79EB64 将 47 字节键打包为 33 字节，记录容量 0xEE0，随后按卷缓存选择树，任一访问、架构事件、字节差异均排除。
- 4,640 字节工作区实际从单个缓存槽取回，APFS 共计 6,175 字节，打包键长 33。缓存树引用字增加 1<<40，未缓存路径首缺 7F64EF8。
- 接 A79E8A0 到普通叶节点二分查找，以显式小型变长键叶页验证空叶、目标存在和缺失；预期命中时索引与布尔输出一致，缺失保留插入点，比较器必须由树上函数指针实际调用。
变长键叶页的空、缺失、命中结果分别为 (0,0)、(2,0)、(2,1)，后两例均经实际比较器调用两次。
命中后从 A7E13A4 继续，以显式资源叉记录检查树返回的对象和工作区。预期索引 2 对应的 33 字节键、52 字节值与两处输出长度逐项吻合，出现不同偏移、字节或返回值就定位首处分歧。
完整值与 19 字节缓冲区均返回键长 33、记录长 52，错误码分别为 0 和 34。
A7E1014 到 A79E8CC：预计成功时写入 inode 查询提示，短缓冲区保留原提示，二者各释放一次共享锁和内部树引用；若计数、返回状态、内存访问不符就排除。
A7E1014 返回至 A79E8CC，成功写入叶标识与树指针，错误 34 保留原提示，读锁归零、引用 2→1。修正 80282D4 的 MRS 目标为 X8。另有缓存取槽四例，已有名称表扩至 64 字节并追加 40 字节 type8，原 32 字节区已清零释放。五组共 21 段，7589 条目标指令、8151 次纳入对照的访问。
- A79E8CC 外层归还：先沿用原根节点定位首次缺失，再显式补根对象类型 13，预期最后一次引用经线程持有态回到空闲，成功和短缓冲区分别进入 A79E914 与 A79E8DC。并行沿短缓冲区归还工作区，预期缓存收回 4640 字节并扣账。任何目标/C 访问、状态或返回分歧都先定位。
- 外层原现场在 802DCD0 缺 owner+0xfa。显式根类型 13 后引用字 1<<40 → 0x1234 → 0，成功转 A79E914，短缓冲区转 A79E8DC，后者已归还 4640 字节并恢复记账 1535。
- A79E914：按机器码三张跳表和 __kalloc_var 视图接缓存分配及解码。预期请求 24+23+48=95 字节，字段 type 4、标识 1、长度 95，名称和 48 字节流来自工作区；清零归还工作区后记录仍应可读，任一差异定位首次分歧。
- 机器码 A7A0404 在解码入口还读取值内长度，接入该校验后，实测请求 95 字节，显式 data heap 起点 100 下取得 96 字节槽、发布至 QUERY_SP+8，记账 6270。
- A79E92C 接同侧记录：预期销毁工作区和原 47 字节键，保留 95 字节记录，记账依次降到 1630、1583，A70938C 取得同一指针。对照错误 34 时清理后不发布记录。
- A79E92C 清零工作区后回到 A79E73C，成功和错误 34 均清掉 48 字节键槽。成功发布 95 字节记录到 A70938C，记账 1583；错误跳过发布，记账 1488。
- 接入本次查询自己的源 inode 与已有空 vnode，预期源 inode 无名称时选择 NO-NAME，格式化返回 24，进入 vnode_initialize 后发布同一个 fsnode，并保留源锁和数据记录。核对两侧调用参数、原码及 C 的格式化帧和可见写入。
- 同侧记录从查询返回到 81A3FA0。源名回退 NO-NAME，格式化 24 字节。8036188 重用 QUERY_SP+8，按构造器 FP−0x68 核对全部记录字节，v_op/VREG/v_data 和线程双锁一致。五组 16 段共 4131 条目标指令、18918 次对照访问。
- ResourceFork 81A3FA0 接 UBC、pager、VM object 与 insmntque。逐段保留同侧查询结果与调用栈，复用同侧已执行的挂载初始化，保留 mount+8F8 原值。预期 pager 引用 2→1、源与新 fsnode 的锁深度 2、单节点挂载队列和 24 字节名称，任一访问或指针分歧即排查。并行检测 type8 的 64 字节缓存扩容。
- 同侧 UBC、pager、VM 对象及单节点挂载队列已经到 8189944，pager 引用 2→1，源与新 fsnode 仍由线程 0x1234 持有。
- 8189944 接 24 字节名称缓存：复用同侧已初始化的字符串表，显式补充两个缓存槽。预期原码与 C 各消耗两个 32 字节槽，按逐位 CRC 定位桶并首插，XNU 返回后原空 vnode 与同一 fsnode 双向关联，原记录的 48 字节流传给 type8。
- VFS 名称 CRC 0x7313b4c9，桶 1225，两个 32 字节槽各取一次。XNU 正常返回 A70949C，沿实际 SP+38 槽完成双向关联。流记录经 A816844 取 64 字节新槽、归还旧 32 字节槽，UBC 和 fsnode 大小 65539，原查询桶为 13。
- A79BE7C 接已有第 13 桶、锁向量与两个 fsnode 锁，预期登记在同一链表，解除临时持有，输出槽得到本次 vnode。核对目标和 C 的桶、临时槽、锁深度和返回指针，沿用原现场到首个分歧。
- 第 13 桶登记与输出通过。声明缺失时两侧停 802711C；显式 203 号 zone 返回 32 字节 gate，登记标志 10→8，按源 vnode 补 inode+20 反向指针，输出 VP、临时槽归零，锁深度 3→2→1→0，到 A70980C。
- A70980C 复用查询时已消耗的 96 字节槽和同侧栈，预期释放 1024 字节 scratch 与 95 字节记录，APFS 余 536，IO 余 80；两层返回 errno=0、X19–X30 和 SP 恢复，以首次轨迹差异判定。
- apfs-query-unwind 的两次返回与计数均符合预期。五组接续现场 22 段，4330 条目标指令、1893 次对照访问。另有三组独立扩容样本 1251 条、252 次访问。
- 复用 apfs-query-unwind/outer 的两侧内存，从 A708C8C 发起同一 ResourceFork 请求。预期第 13 桶命中、vnode 临时 hold 先加后减、iocount 增一，输出原 VP 且 APFS 记账不变。用同桶不同完整对象号对照，预期走 A708DF4。观察首次缺字段或读写分歧。
- 同侧 vnode 的 +74/+64/+5B 仍是空对象填充值，卷 +370 缺挂载回链。显式给定 VID、初始 iocount=1、访问次数 0 和挂载回链。对照过期 VID 退锁返回 2、访问阈值及重复登记 EEXIST，预期均不产生第二份 fsnode。
- 二次查询从 A708C8C 命中原 vnode，原码和 C 均返回 0，hold 1→2→1、iocount 1→2。首缺 ABED448，补显式值 1。第 32 位不同走 A708DF4，重复登记 17，过期 VID 返回 2，普通第 25 次和脏页第 6 次访问归零。
- 在同一张已登记表中为第二个对象号执行 A79BE30，预期消耗额外 32 字节槽、修复旧头反向链接。发布完成后重新查询原对象，预期穿过链头并复用旧 vnode，所有后向链接、锁深度、计数及可见访问在两侧相符。
- 三组同桶新头分别改变对象号高位、卷号和具名状态。完整 A79BE30 消耗第二个 gate 并修复旧头反向链接，查询穿过新头命中旧 VP，iocount 2→3。修复续接 C 返回帧只取 X0 遗留旧寄存器的问题。
- 复用 apfs-empty-vnode/native-refill 输入并提供 200 号 zone 的一份库存。预期 A708DF4 经缓存取槽、nanouptime 推导 v_id、初始化 iocount=1 与死 vnode 状态并发布到 SP+38。用两个计数器值独立验算时间，再以同侧产出的三个字段和释放策略重放查询。
- 空 vnode 取槽及两组跨秒 VID 通过，23999975/24000001 tick 对应 999999958/1041。整块 256 字节对象与释放策略在 81A9158 接入同侧参数，首次返回、再次查询后 VID 1041，iocount 1→1→2，访问次数 0→0→1。四组 64 段执行 12124 条指令、3496 次对照访问。
- 从 APFS mount A78101C 的已具容器分支进入，接已有的同侧空挂载队列和两份显式类型库存。预期分配 0x22e8/0x150 对象、写入 volume+370 与 mount+8f8，按设备 vnode 选择卷号，遍历空队列后解除两锁。对照 X22 直传和 SP+350 回退、全部可见写入与后续 ResourceFork。并行定位普通源 inode+20 回链。
- A78101C→A7811D0 直传及回退各 1773 条目标指令通过，卷号分别 0x12345678、0x22446688。普通源 inode A742D54 经 15 条指令写回，vnode tag=25。
- 将同侧卷、挂载与源 inode 写入接到已持有查询记录的 insmntque 前，保留已取得的树指针。预期首次返回、再次查询均不再写入回链，卷新增的 9272 字节加上文件路径 536，余 9808；检查两条真实读回路径和状态。
- 同侧绑定回放通过。A709510、A79B944 分别读到已写入的源 vnode 和挂载对象。81A4698 读 MNTK_LOCK_LOCAL，81A46A8 写 v_flag 0x800→0x80800，两次返回均保留，记账 9808。
- 从 A780E94 接容器查找成功返回，沿 W21 低位为 1、SP+300 为零路径进入 A78101C。预期两例都给容器的设备 vnode 增加一次 usecount，X22 仅改变选入的 rdev；若计数落到直传对象、锁未释放或卷号不符则排除。
- A780E94→A7811D0 两例各 1885 条，容器设备 usecount 均 0→1，直传设备保持 0，卷号分别 0x12345678、0x22446688。直传例接入源回链与入队，连续返回两次 errno=0、VID=1041、v_flag=0x80800，记账 9808。三组含对照 32 段、8830 条指令、4667 次可见访问。
- 假设普通文件 A7429BC 由卷和 inode 生成 vnode_fsparam，已有空 vnode 从 FP+10 交给 81A9158，81A3F9C 写 v_data，待 UBC、挂载、名称和输出槽发布后由 A742C64 接至 A742D54。检查普通名、双向关联、锁及挂载队列；另对照 A742D04 和临时名称恢复，出现跨侧补值或返回槽不符则排除。
- A742C64 和 A742D04 的正常返回、名称恢复及 errno=5 共六例通过，错误在 A742C80 停止。A7425CC 起始栈帧实长 0x1e0，FP=SP+0x1d0。验证创建前将 SP+68 临时节点插入桶、A742D58 将该槽移交给普通 inode。预期门释放，桶锁和 inode 锁均归零，同一对象再次查询返回已创建 vnode；中间 A79D774 取 inode 到 A7429BC 暂用已有 inode 输入。
- 初次拼接到 A7429BC 的查询可二次命中，但向前追到 A742800 得到新约束：旧 inode 链接数 0 会走 A742964，不能作为上游成功输入。复用 reserve，补 A742774→A7429BC；预期保留零链接样本走清理，用明确的单链接记录走普通创建，比较门、回链和二次命中。
- 真实 A742774 分流通过。链接数 0 在 A79DAB8 停止，单链接普通文件从参数生成接至 XNU v_data、UBC、入队、名称、APFS 回链和 13 号桶替换，两次 errno=0，VID 999999958、iocount 1→2、锁归零、记账 9304。三组 25 段 4168 条指令 / 1072 次访问。A79D774 仍为显式 inode 读取边界。
- 接 apfs-source-vnode/replace 首次返回。假设同一对象号和设备号的普通文件与 ResourceFork 由 flags 位 8 区分。预期有源文件时首次命名查找未命中，第二 vnode 追加到挂载队列、同桶头插，两个名称/UBC/gate 各自独立，随后普通及命名查询分别取回原 VID，引用计数独立，锁与记账平衡。
- 共享挂载与哈希桶已走通，普通与资源的 iocount 分别为 1→1→2 和 1→2→2。向前移到 A70938C，假设源 inode 无名称 xfield 时会自行选择 NO-NAME；比较格式化后的全部内存和寄存器与已通过的 params 输入，若不同就从变化处续跑。
- 同卷串联通过。A70938C 选择 NO-NAME，格式化后的寄存器及每侧 101952 字节与已执行 params 输入完全相同。桶 13 与挂载队列均为分叉→源，VID 1041 / 999999958，UBC 65539 / 0，复查 errno 均 0，线程锁归零、APFS 9840 字节。apfs-shared-replay 共 33 段、6586 条指令、2458 次访问。未命中→取锁及取锁→已解码记录仍为拼接。
- 从 apfs-shared-replay/first/miss 的 A708DF4 续跑。预期复用现有普通 vnode 和同卷分配器，第二次查询跳过普通 inode，构造 47 字节键并从显式根叶解码 95 字节记录。若同名全局、计数或栈不一致，从首个实际访问处修正。
- 第二个空 vnode 已由同一挂载线程经 342 条指令产生，计数 1→2，库存按两个 256 字节槽记账。下一步检验 A708E00 的 fsnode 分配：给 zone view 和单个清零槽，预期 8088EB0 返回的 X0 直接进 A708E0C，完成 424 字节初始化和挂锁，省去原先手填 X0 的断点。
- A708E00→8088EB0→A708E0C→A708EEC 共 282 条指令通过，432 字节显式槽和 424 字节 APFS 记账分别核对。24 字节 type 4 名称实际消耗 32 字节槽，名称缓存同一数据 zone 累计分配 96、释放 32。
- apfs-shared-lookup 从首次未命中经二次查桶、A709248、47 字节键、显式根叶、解码及工作区归还进入 A70938C，再到两层返回和两个独立复查。55 段 12158 条指令，13163 次对照访问。余额 APFS 9840、I/O 80，锁归零。剩余显式分配边界为描述符、临时区、键及 UBC 等。
- 续接 apfs-shared-lookup/empty。预期增加 16 字节描述符、1024 字节临时区、47 字节键的分配库存后，三次目标调用均经 8088EB0 返回各自地址。临时区和键复用原 zone 归还，统计分别 1024/1024、48/48，I/O 仍归到 80；对照首个实际停点和写入。
- 描述符、临时区、键三处缓存分配和归还联跑通过。继续用本轮 resource/vnode 的状态接 UBC、pager 和 VM object，预期三个 zone 缓存依序消耗，81A3FA0 一次抵达 81A4054，前一普通 vnode 的对象、挂载计数和引用不受影响。
- apfs-shared-stock 从原 empty 续接。目标与 C 各自消费描述符、临时区、属性键。I/O 16→40→1064，键按 47 字节记 APFS，原 zone 分配/释放 48/48、1024/1024，归还槽全零。
- apfs-shared-ubc 从上段 resource/vnode 续接。81A3FA0→81A4054 通过 1130 条指令、349 次对照访问，三个独立缓存各消耗一槽，pager 引用 2→1，普通文件原对象逐字节相等。旧 profile 7 四个入口的 C 状态和访问与存档一致。
- 合并同一路径 51 段、12631 条动态指令、13378 次对照访问，含清零展开。挂载数 2，回查 UBC 大小 0/65539，APFS 9840，I/O 80，线程锁归零。下一步用已有普通文件首次查找的缺失现场定位 A79D774 所需的 inode 输入，以实际返回的对象号与已有 vnode 回链能否对应判定。
- 从 apfs-source-vnode/reserve 的同侧未命中现场开始，删除回放输入中旧 inode 的内存副本。预期 A79D774 用低 60 位对象号、8 字节键和 0x200 标志选择挂载卷的缓存树；用 4096 字节根页预计请求 912 字节临时区。独立编码 type 3 的普通文件记录，核对回调产生的对象号、模式、链接数和返回后 vnode 回链。以首次不一致访问或停点判定。
- 普通 inode 首轮：位于索引 1 的 type 3 键与未带类型的对象号不完全相等，mode 3 采用插入位置。回调分配 432 字节槽并从 92 字节记录解码，写 424 字节 inode；返回后挂载并回查正确，APFS 9728。912 字节查询临时区仍用显式分配和归还。
- 续用 request 现场尝试接入原 IOMallocZero 和 IOFree。预计 912 字节按 zone 111 的 1024 字节槽统计；归还后 I/O 回到 0，APFS 只保留 inode 增量 424，最终 iocount 为 2。以同侧统计和实际槽指针为判据。
- 已接入 912 字节临时区的实际分配和释放，原槽 1024/1024，I/O 和树引用归零。下一实验复用同侧分配返回，将叶页中间记录换为下一对象，预期仍定位索引 1，跳过 type 3 解码，释放临时区并由 A79D804 写 ENOENT，APFS 回到 9304。若得到任何 inode 或下一对象被解码则排除此模型。
- 缺失对照返回空 inode、errno 2，未创建节点，APFS 回到 9304。继续从 A742774 追踪调用方，预期剩余的空 vnode 从 X22 传给 81A1B24，持有计数加一后进入 vnode_put_internal_locked 形态的 819E554；此时临时哈希节点仍在桶内。
- 缺失回放 A742774→819E554 共 49 条指令通过。空 vnode 持有数升至 1，iocount 仍为 1，临时节点在桶中。两条路径加名称表缺项对照共 31 段 7628 条指令、3695 次对照访问。原 ResourceFork 的分配、树选择、下降、查找、读取、返回六个 C 入口对照旧现场通过。下一接 819E554 与 A79C178，再将新普通 inode 与命名流共用树和分配库存。
- 从 apfs-inode-stock/absent/put 恢复 819E554。沿用此空 vnode 对应的 apfs-empty-stock/before 的同侧队列和线程元数据。预期 819F6B0 头插到 vnode_dead_list，计数 0→1，819E1B4 解除临时 hold，A742CBC 前 iocount、锁和线程深度归零；随后 A79C178 摘除临时节点，归还 32 字节 gate 后 APFS 为 9272，外层返回 ENOENT。对照首个不符的访问或停点。
- ENOENT 回收从 819E554 到 A708EEC 通过，4 段 688 条指令、185 次对照访问。失效队列 0→1、iocount/hold 归零，桶 13 清空，gate 先归还 zone 203 再扣 APFS 32 字节至 9272。外层 X0=2，锁计数归零。证据 apfs-inode-miss/{recycle,unlink,free,return}/checks.json。
- 混合根叶实验沿用 apfs-inode-stock/scratch 已分配的 912 字节现场，按 OID、类型、名称顺序编码普通 inode 与同 OID ResourceFork。预期位置 1 的 inode 被解码，位置 2 的 type 4 触发 A7A0CF4，回调返回 2，迭代器将其归一为成功，A79D81C 跳过设置 bit 33。随后从命名流已有搜索 ABI 读取同一页的 33/52 字节键值。若首次访问、回调状态或 inode 标志不符则以目标执行为准。
- 同一混合页已通过 14 段 3368 条指令、1641 次访问。回调返回 2 后上层成功，inode+0x98 从纯 inode 对照 0x100200000000 变为 0x100000000000。独立命名流搜索现场在位置 2 精确读出 33/52 字节。下一从混合页 finish 挂载并查回该 vnode，预期命名流首次查桶未命中，第二个空 vnode 的 VID 为 1041，普通文件记账仍为 9728。
- 首次挂载反驳了直接查桶预期。A708D64 读到原始记录内部标志 0x8000，从 A708F44 返回 93，未进入 A708D90。补接此分支的返回。另从 A79FD24 首次解码内部标志前分出 0x4000 对照，预期经正常 vnode 发布、ResourceFork 查桶、复用 fsnode 分配统计到第二次查桶，统计 864 字节。
- 0x8000 经外层 A709020 正常返回 93。0x4000 对照在原始记录首次读取前设定，已发布 vnode 并两次经桶 13 到 A7090B4；两次 fsnode 分配共 864 字节，第二个 vnode 的 VID 为 1041。下一沿用普通扫描已释放的 1024 字节槽，预期 8088FD0 交换分配/归还两侧、取回同一地址，命名查询从原根叶位置 2 精确取出 52 字节值，最后根引用归零。
- 0x4000 混合根叶已连通至 A70938C。8088FD0 交换后复用原槽，命名流两次比较命中索引 2，根引用归零，95 字节记录入 96 字节槽，工作区与键已归还，APFS 11311。修正第二次回调 ABI 的 X27/X28，增加 X19–X30 对照，两侧两分支的 release 输出与修正前逐项相同。共 78 段 18438 条指令、15792 次访问，含直接搜索及 0x8000 对照，见 apfs-mixed-leaf/。
- 从 apfs-mixed-leaf/present/stream/publish/publish 续接 A70938C，预期用同一个 1024 字节槽完成格式化与挂载，UBC、pager、object 各分配第二项。释放后累计分配/归还 2048/2048，APFS 9728+536=10264，原文件与命名流各回查一次，iocount 均为 2。旧输入的 AB4D000 重复 8 字节，先消除重复的来源，再对已有现场按同值合并。若停点、访问或余额不符，取首次差异。
- 混合缓存页的命名流构造、独立 UBC/pager/object、挂载、记录与缓冲区归还及两次查桶均通过。APFS 10264，I/O 80，普通文件 VID 999999958、命名流 VID 1041，长度 0/65539。下一从 apfs-mixed-resource/resource/ordinary 对两者各调用两次 81A1B24，预期 2→1 保留在队列外，1→0 经 819F45C 依次尾插 vnode_free_list，freevnodes/reusablevnodes=2、deadvnodes=0、挂载和哈希仍在。参数使用 vntblinit 的空队列、现有 desiredvnodes=2、deadvnodes_low=2/100。
- apfs-mounted-put 的 4 次显式 vnode_put 共 8 段、918 条指令、204 次访问。两者的 iocount 均 2→1→0，空闲队列先命名流后普通文件，free/reusable 都为 2，dead 为 0。接下来从实际 v_references=1 对命名流循环 getwithvid/put，预期第 24 次新增引用即累计 25 时摘链并清零，归还后重新排到原普通文件之后。对照 vfs_subr.c:6733、:2586 及目标 819E104、819E840。
- 无脏标志的命名流从实际 v_references=1 跑满 24 轮，最后一次 get 清零并摘除队首，put 回队尾，72 段 8029 条、1544 次访问。补充一个不同的分支，从同一 ordinary-last 给队尾普通文件显式置 VISDIRTY，预期累计第 6 次经 819EA2C 修正尾指针，归还后次序仍为命名流、普通文件。阈值见 vfs_subr.c:6628 和 vnode_internal.h:311。
- 队尾普通文件的 VISDIRTY 对照在第 5 轮触发累计第 6 次取用，目标与 C 的反向链接、尾指针、计数一致。15 段 1811 条、364 次。混合根叶 A70938C 经命名流发布、回查、put、两种阈值共 121 段 17215 条、4622 次访问。修改后旧 ENOENT 的 put 与 recycle C 输出均匹配原保存结果。
- 从 apfs-vnode-reuse/24-put 恢复 count=desired=2 的双节点现场，按 vfs_subr.c:2406、5353、5953 预期原挂载缺 MNT_LOCAL 时首节点进异步队列；先实际 get 队首应跳过在用节点选命名流，两者均占用应走空队列退避。显式 MNT_LOCAL 且干净走同步回收，VISDIRTY 恢复异步。比较原始指令/C 的访问顺序、链指针、引用、锁与下一次调用参数，任一分歧即排除。
- 双节点原始挂载和显式 local-dirty 在队首摘链、hold 和异步队列插入后到 8047C54，busy-head 实际 get 后重试，命名流异步入队；both-busy 经过两次拒绝到 7FF83D8(1,1000000)。local 到 87195B8。继续对照显式空全局等待队列，预期唤醒无等待者后 drop 并请求 10 ms 限时等待；显式空策略列表时 local 应从已有动态序号及同一 v_op 派发 VNOP_FSYNC，按实际目标地址、参数块与调用点判定。
- 原挂载、busy-head、local-dirty 都执行 8047C54 的显式无等待者分支，归还 hold 后请求 80442F0(dead_vnode_wanted,1,10000,1000)。local 由各自 ordinal 写入和实际 v_op[25] 到 A74DF50，vclean 的 32 字节实参块一致。后继的 volume+2010 仍为零，预期原样进入共享锁断言；以现有组和属性显式调用 802D334 初始化后，预期空文件无聚类写回，fsync 两把共享锁和线程深度复原，返回 819FAC4。发生额外 I/O 或访问/状态差异即排除。
- 卷锁原现场进 872D078，另从同一调用前状态用 APFS 组与属性显式执行 802D334，锁组计数 6→7；A74DF50 经 A7436D0、81979D8 读取空 UBC 聚类状态，两个共享锁归还，fsync 返回 0 至 819FAC4。压力及 fsync 共 11 段、4288 条、934 次对照访问。改动涉及的旧 under-capacity 时间采样和共享查表，C 分别与已存 before、resource 的 119、43 次访问和结果相同。
- 从 apfs-fsync/empty-file 恢复 819FAC4，依据 vfs_subr.c:3098、3103、3149，vfs_bio.c:1686，vm_object.c:1915。预期原空文件走 buf_invalidateblks(flags=5) 空链和 ubc_msync 空区间，随后清 named、can_persist 及 pager/control，以实际分页计数决定等待或释放。另用显式 clean、delayed-write 缓冲检验两链差异，以另一条已挂载命名流 65539 字节检验 UBC 范围。判据为有序访问、架构事件、队列、参数和下一调用边界。
- 819FAC4 原样双空链到 7FC0C00，分页和活动对照都到 802EDE0；多一个 pager 引用到 80E7F84。独立对命名流调用 84AFB34，空驻留队列返回 0。脏缓冲经真实序号 2 到 81C5FE8，预期返回 45 后复扫并转忙等待。原有 UBC 库存地址低于已声明 slab 下界且 zone handle 在数组外，预期 256 字节清零后拒绝归还；另用显式补齐的 zone 行、元数据和空闲槽对照，预期分别归还 UBC 256 和 pager 32 字节，检查实际统计与槽位。
- 81C5FE8 返回 ENOTSUP(45) 后，原词和 C 都在第二次扫描转 847121C。原库存清零后 8732A50，显式 zone 210/211 各归还一项到 80E7F84。按 vm_object.c:631、1238、1371，预期 ref=1 的无影子、空驻留对象进入 terminate/reap，原样会缺 AB5CFBC。另显式补该计数和对象 zone，预期对象锁组 2→1、归还 256 字节，经 80EBD40 返回 819FC04；以真实访问、对象计数、槽位和命名流保存状态判别。
- VM 回收显式对照从 80E7F84 返回 0 至 819FC04。vnode 的 +F0/+F8 均空；预期两端消费各自 8198400 产生的 VNOP_RECLAIM 序号 42，读取当前操作表进入 A746534，以普通文件 fsnode 取得卷共享锁并到 A79C3A8。检查实际派发、三个参数槽、锁和 pending。
- 80E7C18 原样缺 AB5CFBC；显式计数及 zone 212 后 80E7C78 引用 1→0，锁组 2→1，归还对象 256 字节，返回 0 至 819FC04。v_op[42] 到 A746534，卷锁共享计数 1，A746694 以原 fsnode 调用 A79C3A8。vnode-cleanup、vnode-cache-return、vnode-object-reap、apfs-reclaim 共 13 段、3102 条、1045 次对照访问，较早 dirty 截点不重复计数。
- 从 apfs-reclaim/ordinary 继续，A79C3A8 预期把普通节点 +2C 置 2，当前线程接管 gate，桶锁归还后卷读锁仍在。卷 +C0 为空，预期 A7CC3DC 首缺地址 108。另在显式卷字段对照中按位测试 0、1、8、100，检查不同回调和后续 backing +4F4 读取。通过条件为原词/C 的访问、锁、gate、链指针、调用边界一致。
- 原现场缺卷头，显式 flags=0/100 分别到 A7AC5C8/A7E5B0C；1/8 到 backing 的 +4F4。flags=8 补该字段后，普通文件在 A79C24C 从命名流后面摘下，gate 到 85ECED0。继续复用 zone 203 的双节点分配统计，预期只归还普通 gate，桶解锁后 81A9290 清 0x8000，81D10BC 解除 vnode+E0，再归还卷共享锁并派发 type-3 析构。检查流节点、桶、锁、计数及调用参数。
- 归还 gate 时原现场缺 7F6D9B0，显式共享 zone 203、沿用 64 字节已分配统计后归还 32。81A92E0 清 VNAMED_FSHASH，81D10C0 清 vnode+E0，inode+20 仍指 vnode，卷锁已归还。预期 3 型经 KC 跳转表 A79DF04 销毁三把读写锁和一把互斥锁；旧 fsnode 库存低于 slab 下界，另显式补齐可归还 zone，区分 0x1B0 槽位与 0x1A8 APFS 记账，检查 vclean 返回值及另一节点。
- APFS 3 型析构实测 rw 7→4、mutex 2→1；原库存到 8732A50，显式 zone 213 后归还 432、扣账 424，VNOP_RECLAIM 返回 0 至 819FD4C。按 vfs_subr.c:3174、vfs_cache.c:1112/1224，预计原现场缺 namecache 全局锁，另经 KC 启动描述符初始化后 vnode_update_identity(0x1B) 删普通文件名，最后引用时占用桶 2→1、32 字节项归还，双引用时只减引用。比对有序访问、对应锁与命名流存活。
- namecache 旧现场 802DC30 缺 ABEC3D2。经 AC72100 指向的启动项初始化后，单引用普通名称项归还 32 字节，双引用保留 1，流名称仍可查。下一从 819FD6C 带锁调用 insmntque(vp,NULL)，预期 W1=0 的 vnode_drop 保持锁、hold 2→1、mount 数 2→1，安装 dead_vnodeops 后 vclean 返回 819EDF0；判据为剩余链首尾及锁标志。
- 819FD6C 接 insmntque，单引用路径移除尾节点，mount 计数与 hold 均 2→1，普通 vnode 锁仍在，v_lflag=0x14、v_type=1。vclean 返回 819EDF0。5 入口 17 段共 3840 条、1526 次访问。下一由锁内 vnode_reclaim_internal 继续，观察 v_id、V_BAD 和剩余 hold。
- 从 vnode-cleanup-return/ordinary 的 819EDF0 继续。按 xnu-10063.141.1 bsd/vfs/vfs_subr.c:5420、6843、6854，预期原节点脱链后 v_id 加一、类型置 VBAD，清 VL_TERMINATE 和 owner；process_vp 保持锁与 hold=1，复用计数缺失时停在 81A3CD0。由 KC 原始初值补齐计数后，预期 vnode_create_empty 复用原地址，iocount=1、hold=0、锁归还，命名流及池总数保留；对照旧 VID 和回绕。
- 首轮 819F138 的空链跳过 819F150，C 多读一次 v_lflag，已按分支修正。继承、普通、VID 回绕、等待标志四组对齐，普通返回 A708E00。下一步检查复用的 VBAD 对新旧 VID 是否均在读 VID 前返回 ENOENT，空等待队列能否经 819F180 返回；再从 A708E00 直接消耗 213 的归还槽，预期交换两组槽指针、复用原 fsnode、重建三把读写锁和一把互斥锁，命名流不变。
- VBAD 上两次 getwithvid 都从 819DFE4 返回 2，未读 VID；显式空队列经 819F180 回来，缺表时停 8047C74。A708E00 未补库存即交换缓存、从 zone 213 取回原节点，原始代码与 C 共同到 A708EEC。下一次从 apfs-inode-miss/return 和混合回收后的 VBAD 再创建，预期 dead_list 直接摘头、不重新增长 v_id、池总数或分配库存，保留独立普通空闲链。
- ENOENT 与混合挂载两路均从单元素 dead_list 重新发布原 VBAD，VID 及池总数保留。新增 12 个回放段合计 2634 条动态指令、784 次可见访存。旧的 fresh、local、original 三份目标现场对照新 C 通过。A708EEC 的 X23=0x114 来自显式压力调用，下一步需要真实上层参数。
- 直接调用点 A758170 从 X19 指向的普通 fsnode+0x20 读 vnode，A758178 取 KC 的 799BA38 字面量，A709A0C 包装后由 A708CC0 保存到 X23。用 mixed-leaf 的普通挂载及显式归还的第二个空 vnode 验证未命中路径，用 mixed-resource 的已挂载流验证命中路径。预期两者都把 SP+0x20 作为输出，未命中路径从 dead_list 自行取回 VP，读取原始 23 字节名称并传给 xfield；若原址还有缓存流则直接返回。
- A758170 的分段命中与未命中均已过。原卷头缺 0x108，显式 flags=8 时两条路径回 A758194。未命中经 dead_list 再取 VP、挂载并互绑，读 KC 原名，APFS 10264。下一步从 miss/flags-8 同侧结果整段重入，以单次 C 调用和无中停的目标执行验证缓存回查及 ENOATTR 对照，预期前者 iocount 1→2 且记账不变，后者返回 93 且输出清零。
- 整段首次回查暴露 A738678/A73870C 两组栈保存覆盖后续调用帧。补齐成对保存恢复后回查 881 条、ENOATTR 225 条、未命中 636 条均吻合。下一步用同一总线直接从 A758170 经过空节点再取、fsnode 构造、名称字段与第二次查桶到 A7090B4，要求与分段输出的 vnode、fsnode、源对象、活跃寄存器和记账一致。
- 单次 A758170→A7090B4 共 2335 条，X0、X19–X30、SP、保存区、vnode、fsnode、名称和记账与分段路径一致。62 个分段现场 13811 条、13693 次可见访问，4 个连续对照 4077 条、1087 次可见访问，路径有重叠。更早 A758054 所需卷字段 +1EF0、+1F00 均零。下一步将 A7090B4 至 A79E804 的工作区、键构造接入连续 C。
- 从 A758170 一次连续运行，假设挂载现场与显式分配库存足以把第二个 vnode 的查询键交到 A79E804；对照原指令和 C 的有序访存、保存寄存器、键字节与计费，任一差异即定位首处分歧。
- A758170→A79E804 的单次调用对齐 3242 条指令、952 次可见访存，键 47 字节、APFS 计费 11263。继续以同一初始现场附加查询区库存和显式 DC ZVA 配置，预期打包 33 字节、缓存树引用从零增至 1<<40，A79E8A0 的工作区及寄存器应与分段原指令一致。
- 清零执行器从 A758170 直跑在第 37 条读到不同表示的 vnode 指针，原指令改由已保存的 A79E804 现场接续 1276 条。C 从 A758170 一次到 A79E8A0，与两段原指令共 4518 条、6159 次可见访存一致，DC ZVA 71 次、计费 15903、缓存根引用 1<<40。下一步从此现场接根锁及叶记录定位。
- 从资源叉入口 A758170 全程传递现场。假设已挂载的四项混合叶可直接命中索引 2，复制 52 字节并解码为 95 字节记录，至 A79E92C 两次树引用均已释放。检查根锁、查询结果、寄存器、顺序访存和记账，出现偏差则按首个分歧修正。
- 记录已对齐 6544 条原指令与 6513 次可见访存，四项混合叶命中索引 2，两次持有均释放，回写 95 字节记录。搜索帧已回收，索引以活跃写入判定。下一步从同一初始库存接两个释放和两组保存区恢复，预期 A70938C 的 X27 指向记录、键与工作区均清零归还、计费 11311。
- 单次 C 到 A70938C 已过，7222 条原指令、11173 次可见访存，清零归还两区，实际读取两层保存寄存器。下一步用发布后的完整帧直接接既有格式化和 vnode 初始化，预期生成 NO-NAME/..namedfork/rsrc 并写入 v_data；同时解决构造函数与 snprintf 入口的同名 C 符号。
- A70938C 的两侧实存帧直接交给格式化和 vnode 初始化。名称选择 18 条、snprintf 936 条、参数 71 条、vnode 62 条，在 81A3FA0 确认 v_data 指向新 fsnode，线程锁计数 2。构造入口改名 apfs_resource_construct_reference，已与 snprintf 的 apfs_resource_name_reference 一起完成可重定位链接。下一步从 A70938C 消除格式化和初始化的分段交接。
- 基于资源叉 A758170 起点把 snprintf 的原词 C 映射和 vnode_initialize 合入同一总线。假设原构造器 X25、X27、X28 可沿真实调用传到 81A3FA0。对照保存的名称与格式化回放，原指令从 A709414 连续进入 VFS，比较槽位、保存区、格式化写入、v_data、寄存器和锁计数。
- 两处原先未写的私有栈已接入，分别为 vnode_create_empty 和两个 inode 锁帧。A758170→81A3FA0 连续 C 已对齐 8309 条原指令，保留 X25、X27、X28。下一步同一总线连续执行 UBC、pager、VM object 三次分配及挂载入队，预期 MP 队首指向第二 vnode、普通源文件仍在、两个对象独立、8189944 收到原 24 字节名称。
- A758170 至 8189944 的 9582 条指令已对齐，UBC/pager/object 已各自绑定，源文件三对象未变，挂载计数 2。下一步共用数据区预置两个 32 字节槽，一次运行到 A709694，要求两次分配按后进先出次序取用、VFS 从实存帧返回、名称入缓存并完成 vnode 与 fsnode 互绑。
- 两槽现场从头执行原指令和单次 C，补齐首次 vnode_create_internal 返回帧后，对齐 10528 条与 12140 次可见访问，A709694 双向绑定完成。下一用已形成的 type 4 名称字段接 type 8 流描述与 UBC 更新，预期 24→64 字节、文件大小 65539、A79BE7C 桶号 13，旧槽应已回收。
- 修正回放循环覆盖停止地址的问题。A79BE7C 两侧对齐 11225 条原指令和 12300 次可见访存，扩容至 64 字节，旧槽清零回收，流号 0x13579，fsnode 和 UBC 均为 65539 字节，桶号 13。
- 从 A758170 预置登记所需的第二个 gate，沿用原始保存区和源文件哈希链。预期 A70980C 时桶 13 为新节点接源节点，输出槽指向资源叉 vnode，线程持锁数为零。若新增库存影响前缀访问，改从头回放。
- 补入卷头字段 8 和释放库存后，从入口重放 12625 条至 A758194，13516 次可见访存一致，桶 13 保留源节点，线程锁清零，1024 和 96 字节槽均已回收。下一次用同一 C 入口直接接两侧返回现场，预期命中同一 vnode，iocount 1→2。另一路恢复原样本空卷头指针，预期在 A7CC3DC 严格报告缺 0x108。
- 同一入口重入命中 881 条、208 次可见访存，VID 1041 与 UBC 保持一致，iocount 1→2，已保留命中分支的返回标志。空指针对照为 861 条、197 次可见访存，在 A7CC3DC 缺地址 0x108 的 8 字节，双方一致。
- 追卷头来源。预期 A7CBEAC 只初始化树类型和格式字段，保留 +0x108。A7CB8F0 从 +0x38 取卷头，经树类型检查与工作区分配在 A7CBA88 发布到 +0xc0。用原词与 C 对照，另从 21G101 系统映像限量取样，只有真实 APSB 才能替换样本中的标志值。
- 21G101 系统卷 XID 423 的 OMAP 把 OID 0x402 映射到块 0x10001。真实 APSB +0x38=8、+0x108=1。初始化器 19 条保留标志位，构造器 1298 条、507 次可见访问发布卷头。下一用构造输出直接供资源叉和 reclaim 读取，预期分别返回 0 和停在 backing+0x4f4。另从 A7CBA98 的真实帧执行锁初始化，预期卷 +0x2010 可直接供 fsync 使用。
- 两侧真实卷头在 A7CC3DC 读到 1，首次与再查各多执行一条，均返回 0。reclaim 在 A746CE0 同处缺 4 字节。锁段 826 条，单次卷构造至 A7CBD9C 共 2124 条、859 次可见访问；合入挂载现场后 fsync 380 条返回 0。默认设备表首两项指向 A6FA598 和 A6FA498，调用号见 xnu-10063.141.1 bsd/sys/disk.h:198-199。
- 设备查询。旧 apfs_pageout 只到空 minor 表的 errno 9 和 512 回退。预期活动 minor 通过 VNOP_IOCTL、spec_ioctl 和 IOMediaBSDClient 将逻辑块大小写入回调栈，A6FA778/77C 发布该值，回收路径再从 +4F4 读取。用相异的媒体样本排除常数，跟踪上下文分配和归还。
- 两监控器的诊断数据。将 SPTM 发布的 DEBG 表交给镜像信息消费者，预期可读三项并与 SPTM/TXM 固件标识一致。TXM 从 207B8 进入日志初始化，比较分配、首条日志、计数和重复初始化出口。
- 物理现场联接。预期同一 SPTM phase 的 DEBG 发布和 12 项区域表足以定位两份监控器、BootKC 和设备树。在原指令与 C 各自保存现场中取 TXM 实际加载字节，按已发布地址执行日志初始化，比较日志、描述符和 DT 发布。若缺字节即停，禁止用磁盘镜像补页。
- 结果。当前物理 slot 合并 BootArgs 与相邻空间，区域数为 11。SPTM 两份现场的 DEBG、镜像标识和 AP 目录一致。TXM 两侧重定位执行各 6790 条，日志及 DT 范围发布一致，DT 仅有 3664/311296 字节。独立 TXM 13 例覆盖 777 个不同指令地址。设备上下文 8 例、两路分派、两个有效媒体与 inactive 边界通过，回收各 593 条至 85ECED0。
- TXM 冷启动与第二个分配。预期 2077C 入口自建调用帧并发布 +60 字段，零数组输入沿 207F0 进入 18B38。用两个不同表长验证 16 KiB 取整、清零和累计字节，复用 SPTM 两侧的镜像现场，遇到外部服务显式记下请求。APFS 并行接 40086419，比较同媒体的块计数、块大小和写回，遇到尚无实现的驱动调用停在其入口。
- 新证据。215F0 指向 41E30，按版本导入描述字段。21620 指向 42218，自行读取计数与 24 字节区域表。将 11 项原表地址作为启动描述输入，预期不再注入日志和后续表的地址解析结果；若两实例的访问轨迹或地址不同则保留差异。补查 3664 字节的 DT 是否完整序列。
- 机型诊断。保存现场 3664 已知字节实际包含一棵长 1888 的完整分析树，但根缺 model。预期 TXM 原机型调用记录缺字段并返回默认类 1；独立的 j717ap 模板只清属性长度标记后应读到 iPad16,3 并返回 2。比较两份已有 SPTM 现场、实际 DT 读取上界与日志内容，在调用者 1B258 处停止。
- SPTM 同现场输出。复用 76024→760F0 原指令及独立 C 发布器，预期各侧自产版本和 24 字节表指针可经显式启动描述传给 TXM。比对全部 34 个有序访问与实际写入。只接已观察到的字段，无完整控制流跳转假设。
- 结果。SPTM 同物理阶段后分叉执行 51 条，34 次访问与 C 一致。经显式 144B 描述复制，TXM 9170 条到 20894，两次分配均自行查表。独立冷启动 10 例含不同版本、计数和错误边界。已知 3664B 里序列化分析树长 1888B，6 节点 33 属性，机型调用 4401 条返回默认1；j717ap 模板 371 节点 4576 属性，86 个长度标记清理后机型调用 4133 条返回2。APFS 块计数 6 例通过，默认回调发布 +510。
- 继续 TXM 20808 的常规非空列表与 APFS A6FA798 第三个回调。预期每个启动记录有独立工作区，初始化后表分配按实际游标顺延，比较完整记录、按序写入、原指令与 C 的分配结果。外部页面操作保留服务边界。APFS 追踪设备回调实际输出与首次消费，缺输入时在读取处停。
- 新输入。使用 CPU 栈分配后 debug-publish 各自的保存 RAM，保留同一阶段的 DT 与 DEBG。实际池计数为 100，按已分配范围之后的空白区选取独立软件存储，避免覆盖旧现场。验证 TXM 分段调用前后的记录与游标，外部服务状态不作推断。
- 设备属性。公开 XNU IOService.cpp:455 及 IORegistryEntry.cpp:201 表明 IOService 注册平面来自 makePlane。预期目标原程序生成五个键。显式区分符号、对象构造、注册与工厂返回，单独用发布指令产生的全局恢复 APFS 属性查询，核对实际键、选项和首个属性方法入口。
- 分离共享字段与列表。保留 SPTM 发布的常量 10，TXM 启动列表只给 1 项。预期 TXM 配置保留 10、实际只写 1 份记录。接 20894 的启动元数据读取，用同现场设备树与 SPTM 的镜像描述交叉对照范围及长度，停在下一服务调用前。若字段改变、记录多写或查得范围不一致则排除。
- SPTM 槽表交接。由同现场导出末尾的指针和数量回读各自 RAM，预期可还原 10 份预留记录的三个字段，与原分配阶段的写入一致。读不到任何一项就保留缺口，不从历史记录回填。
- 结果。SPTM 共享表固定 10，两个保存现场各 40 次读取重建 10 份记录，与分配阶段逐字段相等。TXM 独立列表 1/10 项各写 4/40 个字段，服务前后分段，最终占用 80/224 KiB。单项在数组后连续执行 1599 条，97 次设备树读取、48B 初始状态及下一调用参数与 C 相符，范围 65536B 与 SPTM 描述的 4 页一致。APFS 第三回调 8 例通过，服务平面三段 509/6/2 条，三个属性调用各 43 条到 OSSymbol 入口。
- 由 SPTM 共享区域表接 TXM 设备树范围的后续描述。预期 4 个外部页面请求后，TXM 自行查表返回 24B 记录；与源镜像的描述地址、实际文件长度 62976B 和登记长度 65536B 分开比对。仅读文件已有字节，任何对未知尾部的读取保留缺口。同步接入页请求的原包装函数，记录各次外部调用，禁止以调用个数替代页状态。SPTM 另查共享前段的实参来源，APFS 续接符号名称。
- 新来源交接。使用 new-source-abi 构造器两份已保存 RAM 自己发布的 Args 和 DEBG，禁止借用旧的 11 行表地址、手工发布寄存器或跨现场设备树。预期 TXM 从完整构造器结果导入 144B，依新现场的已用页计数选取软件工作区，并能单独从上一阶段产生的 BootArgs 读取命令行。若行表、DT 地址、命令行读取或原 C 结果不一致则保留差异。APFS 继续从 85FA910 读取空字典及父节点依赖。
- 由 j717ap 上 75E3C 的真实调用者输出接 10 项 TXM 样本。预期每项通过共享表把输入记录地址反向转换回各自所在的页，与加载侧独立映射相等。对照原指令及 C 的读取序列、下一个服务入参及栈，不把观察请求算作完成服务。
- 构造器至文件读取组合。按 SPTM 当场发布的 40B 描述记录和名字定位 BootArgs、DT、TXM-ro 及文件，取消按最高地址反推 BootArgs 的选择。预期 133 页现场能由各自的描述接入记录及文件消费，文件目录差异在同样的诊断参数处重现，若地址或文件来源不同则分开保留。
- 结果。SPTM 75E3C 入口读取已发布记录，X19 由 75E48 产生，2653+51 条到 760F0；两套现场各自 22 个镜像描述和 11 行区域表。TXM 的 133 页现场十项反查及后续写入分段一致，共 27777 条、18 次外部请求；100 页现场空列表 11085 条、8 次请求。二者读取文件头 8B 后同报 25。blacktop/ipsw 的独立 v2 布局与 Apple XNU 目录类型解释了差异，单模块 2623 项，无原生目录。APFS 符号与空字典到 802711C，仍缺迭代器类型分配区。
- 共享配置跨消费者实验。以交接快照的实际 X1 与 X2 为输入，预期 XNU 复制后传给 libsptm 的描述，与同一现场的 TXM 启动输入在所有已发布字段一致；若首个差异落在指针、首个可用物理地址或区域表，保留双方读取来源并停止接续。
- 交接实测。原指令与 C 的 AP 复制、libsptm 调用、VM 前缀分别 442/56/163 条，公开访问 406/36/46，根地址依据本现场的 11 行表转换成功。TXM 启动 9202 条，四次外部请求，两边顺序一致地读版本及 124B 字段、置就绪位。X1 与命名 BootArgs 分址，前 736B 相同，AP 的 +478 属软件尾。
- 平台型号交叉消费。让 AP PE 和 TXM 从同一份序列化树分别查询根名称、型号和机型。预期软件树只给出缺失项路径，固件模板能给出真实的根型号。逐条比较 AP 的原始读写与 C，在实际未提供属性处保留缺失，TXM 的默认值与命中分开。
- 平台型号实测。PE 发布 149 条，两次根查找在 18832B 软件树上执行 821 条，两个缓冲区均未写，TXM 给出缺失日志及 1。在 299284B 原模板的私有长度投影上 AP 执行 2590 条写 J717 和 iPad16,3，TXM 仅发表 2。两种树都在已提供字节内读取，AP 时钟调用与 TXM 诊断分段。
- 启动文本投影。复用保存的 r2 描述、r3 启动源及 r3 已写前缀的各自地址，预期 TXM 的发布和向量长度读取只需要已写的命令行前部，短拷贝仍不足以读出末尾的容量字段。若对齐载入超出已提供字节则准确报告首次读取。输出只保留长度和范围。
- 结果。r2 命名载体、r3 实际源与 r3 已写前缀各运行 TXM 发布11条和读取42条，13个公开访问一致。对齐读相对区间分别 [96,128)、[96,128)、[104,136)，长度均16。r3源1152B、SPTM已写1096B，AP完整源37条后缺SPTMArgs指针，前缀24条在814FF3C缺+478的8B。APFS 空父迭代器三例已还槽。
- SPTM 到 TXM 的 C 输入。让 C 直接从各自的监控器内存读取 40B 镜像记录、名称、区域表和 DEBG 链，替换 Python 预先挑选的两行描述。对照三套现场构造出的启动输入、文件头身份和实际 TXM 公布的配置，要求不读取 SPTMArgs+180 的外部计数器。
- 结果。三套各自的 22 行镜像表均由 C 选出 BootArgs、DeviceTree、SPTM-ro、TXM-ro、BootKC-ro，五项 PA→VA 与 DEBG 链一致。SPTM/TXM 镜像头 1848/1936B 与文件相同，版本 194.140.9.0.1 和 89.120.2.0.0。原指令与 C 各自启动到 20894，均 9202 条。
- TXM 稀疏读取实验。预期型号诊断只访问根节点、相关键和值以及比较时的向量窗口，无需把剩余设备树交给 C。比较两种有证据的输入上每次设备树读的地址、宽度、指令和日志数据；在首个缺失载入停止。
- 型号诊断结果。软件树 15 次树读取与 10 次镜像读取，模板投影 162 与 137，位置、宽度、指令及顺序一致，分别读取到132/1008B，日志和计数均一致。
- C 组合运行。只开放保留的物理字节读取和区域表最初两个来源位置，让 C 解析 24B 行、交接镜像、TXM 日志和设备型号。预期同一现场状态与已通过的三组阶段结果相符，声明的记录入口仍应停止；不得从 Python 接受已解析表、整树和完成状态。
- 结果。C 组合接口以物理读取回调接三套现场，各自从 11 行区域表取得启动输入，空列表完成日志、表与型号诊断，非空列表停 20808。调用者现场从 95 次已退休的物理写入恢复，整个过程无 Python 地址换算。
- 固件投影整合。仅在私有回调中用 j717ap 原模板的长度投影作为树源，和独立原指令使用相同显式调用参数。期望 C 从物理字节直接得到型号 2、日志和完整启动缓存，所有公开状态、整表和未使用字节与原指令保持一致。
- 结果。投影侧 419 次物理读取，248B 输入、576B C 状态与独立分段对照一致，81920B 日志和表与目标内存相同。原始入口 9202 条，独立诊断 4133 条，型号 2 及一条日志。AP 时钟调用另跑 2425/26262 条，软件树缺 arm-io/device_type，投影缺运行时输入，均先于名称查询。
- 物理内存续接。预期 SPTM 的槽位发布由物理字节独立读出，TXM 的首条记录仍由调用者列表决定。用已有的 1 项、10 项列表和缺失列表对照，比较列表读取、记录位置、原始服务入参与未修改缓存。若必须用槽数代替列表长度或伪造服务结果，停止。
- 结果。原程序 6925+113 条，1/10 项均仅读一个列表字、四次区域数据。服务入参、帧与 C 一致，未消费记录为 16384/163840B，缺列表保留 20808，已读停 22890。
- 交接实验。在原 CPU 记录入口重新计算 95 次普通写入，用同一份私有内存直接启动 TXM。预期 587 次有序访问、144B 发布与已存原始执行相同，零项和非空列表各自到达记录过的状态。运行侧不得读上次的写入轨迹或完成快照。
- 结果。C 重新计算 95 次写入共 701B，顺序与 2704 条原指令的 587 次访问一致。新视图同时供槽位和 TXM 消费，空列表到 20894，10 项到 22890。三套现场 10 槽各自完整，缺失第二槽时保留首槽及缺失范围。
- 构造器整合。在两个留存 75D50 软件入口上，直接复用已有构造器与外部架构输入，比较 595 次数据读写和 144B 共享区。预期新视图由各自 103 次写入形成，TXM 均可自行读出 133 个已用页。若需要从上次输出取 CPU 参数或补计时器，则该入口仍缺条件。
- 结果。两套各 2715 条原始指令、595 次读写、83 次既有外部动作、17 个已知通用寄存器和 392B 参数全对齐。前 8 次栈保存与后 95 次写入同一内存。TXM 各自产生 133 已用页的入口，槽位 10，空列表到 20894，非空首项到 22890。
- TXM 型号后续。使用现有软件树和固件模板两个已知型号，预期原始映像按不同分支选择各自的 64B 表并写入两个关联指针。对照 1B258 后的读取、写入和停止位置，未知型号及缺失表数据保留缺口。
- 型号后续结果。默认类 1 和 iPad 类 2 分别命中 10A98、10AD8，各 24 条原指令、69B 读取和 80B 写入，384B 状态对齐，停 1B324。缺第二对末半时只保留首 32B。
- 单入口实验。只给构造器原始输入、两处区域起点、外部动作与 TXM 明确的 ABI 参数，由 C 产生发布视图、设备树实际长度、CPU 记录、XNU 配置、TXM 日志及型号表。用保存的原始端比较字段和树，检查调用者阶段、两个长构造器和非空列表分支。
- 结果。三套入口运行均成功，C 自行读出 12420/18728/18832B 的树、CPU0 和槽0。XNU 与 TXM 发布的 125B 匹配原始端；空列表完成型号表，10 项仅读一个列表字，缺列表保留 20808，CPU 和 XNU 继续完成。APFS 另一路表 512 的父属性查询和清理已通过，见 apfs-parent/checks.json。
- 计时器续接。两个 75D50 输入均附有明确的软件计时器元数据。继续使用构造器自己保存的 64B 栈和同一个私有视图，预期新增 1 次 8B 写和 8 次栈读，恢复到 75D54。检查参数尾部、栈、已知寄存器和两侧配置。无外部计时器的默认入口仍停在 760F0。
- 结果。两个输入各增加 7 条原指令、9 次访问，八个栈字均来自本轮开头，18 个已知通用寄存器及 SP 对齐，成功到 75D54。总访问 604 次，计时器为样本明确提供的软件值。
- 固件型号并排对照。保留主路径的 SPTM 树、CPU 与 XNU 结果，在 TXM 型号诊断的独立视图使用原始 21G101 j717ap 文件，只映射实际长度标记。比较两种型号日志、表、指针及未触碰的缓冲。若主树发生变化、模板影响非诊断阶段或需要额外设备数据，拒绝该组合。
- 结果。修正原指令检查器 X21 对空列表地址的固定假设。原始文件 299284B 只投影 86 处长度标记。独立执行启动 9202 条与型号 4157 条，对照第二份日志、81920B 缓冲和 64B 设备表均一致。主树无型号走 1，模板 iPad16,3 走 2。另一路 IOMedia 286 条至缺单例输入，证据 apfs-media-features/checks.json。
- TXM 冷启动后续。把 20894 后的设备树元数据查询接回同一物理视图，核对两套普通输入访问过的节点、键、读取顺序和调用前的 48B 初始状态，目标止于 1CF9C。只取运行时树已有的范围描述，不读其目标内容。
- 结果。两套原指令各 1635 条，给 C 的树字节限制为实际读取的 230B，101 次访问顺序、48B 初始值和 64KiB 范围一致。最后 8B 缺失时保留长度并停在该次读取。见 txm-startup-metadata/checks.json。
- 单次启动交接。用本轮 SPTM 生成的视图在 20894 先查询 TXM 启动范围，保留型号诊断的独立结果。AP COPY 从镜像目录和本轮参数地址接收数据。对比两套已保存的范围调用及 handoff 的 1152B 和 392B 接收区，检查尾部计时器写入。若依赖 exit 输出或混用固件模板即排除。
- 结果。constructor 和 handoff 的同次 TXM 查询均到 1CF9C。handoff AP 的 200 次源读生成 1152B、392B、32B 全局和 16B 栈，前两区逐字节吻合。更正检查器遗漏的 4B 版本读取，XNU 自己从本地副本读 128B、发布 125B，和 TXM 对齐。见 monitor-session-metadata/。APFS 补齐布尔单例生产和消费，见 apfs-boolean/checks.json。
- SPTM 返回后的普通 CPU 记录。保留两套输入的构造器帧和各自的 CPU 读取来源，仅读到三次内存写完成。比较原词运行的写入顺序、地址、记录归属与保留字段。若当前 CPU 读数缺失则在该处停，禁止用退出现场补充。XNU 的 VM 前缀分别限公开 736B 和显式软件尾，预期前者首缺 +478 的 8B。
- 结果。两次构造器返回后各 6 次读取及 3 次写与原始记录一致，全部落在 CPU 0 的同一记录。写后独立读回为 4、5、0，SP 未变，至 75DE8。共 107 次存储、607 次目标数据访问。见 monitor-current-fields/。XNU 独立 VM 公开边界 24 条，软件尾对照 163 条，见 monitor-vm-prefix/compact.json。
- 本轮视图接 VM。使用前面生成的 AP 接收区、XNU 125B 配置和本轮 SPTM 区域表。公开分支必须在读取软件尾之前停止，并且不读取监控区；另一路显式使用软件尾，预期初始 17 个全局和根地址查表通过。匹配两套输出共有的写入和独立原词记录。
- 结果。单次 handoff VM 公开范围停 814FF3C，缺 8B，初写 136B，未读配置与监控区。独立软件尾分支至 8150028，读配置 3 次、区域 15 次，初写 248B，17 个全局、双方共有字节及根记录均匹配，见 monitor-vm-session/compact.json。
- TXM 的 1CF9C 调用者。沿用既有只记录请求的独立软件 ABI，从两份镜像各自加载启动计数，比较四次请求、逐次计数写和 24B 描述符，停在 1CFA0。保留 1CF9C 主路径停止点，不引入实际页服务效果或模块内容。
- 结果。两套原始调用各新增 249 条；4 次请求的实参、0→16384→32768→49152→65536 的计数、15 次区域读和 24B 返回描述符对齐。两套的 22 项目录及 11 区域中各唯一匹配 TrustCache 4 页，终点一致。见 monitor-account-session/、monitor-range/compact.json。
- 21G101 TXM 日志状态分离。当前组合入口在冷启动的同一缓冲里写入型号诊断，导致 20894 返回态出现后来的两条记录。保留原始冷启动实现，运行时树与固件模板各取独立副本。预期三份计数为 2、4、3，主路径的 576B 状态及 81920B 缓冲保持与原指令冷启动一致。SPTM 十槽、TXM 长度查询均在各自读视图中接入，不读取日志文本作输入。
- 结果。PASS_MONITOR_LOG_BRANCHES。一次原始冷启动分别进入两种诊断，冷启动 2 条、运行时树 4 条、固件模板 3 条。冷启动 576B 状态与 81920B 日志及表逐字节匹配，两种诊断的计数、日志、设备表和指针也吻合。见 monitor-log-branches/handoff.json。
- 取 TXM 正常启动全局字段的写入顺序。按原执行记录冷启动、设备树范围查询、独立请求计数这三段的普通数据写，检查是否能从当前 C 运行的输入、配置与计数独立产生中间值。限定在日志、表及启动描述符，保留未写字节，排除正文及日志内容。SPTM 入口改用自身发布信息，验证缺 TXM 镜像时 AP 能否独立得到配置及设备树。

### 2026-12-18 · 同轮启动状态组合
假设：SPTM 自己的元数据可独立供 AP 和设备树读取，同轮三次 CPU 写入能绑定十槽字段，TXM 三阶段全局写入保持原始顺序。实验：新增 --state 组合，比较两份已捕获的 51 次原指令写入，并对 TXM 独有头部缺读确认 AP/树不被连带阻断。预期各新状态成功且逐项一致，未知字节读回被拒绝。
- 结果。两套输入均为 PASS_MONITOR_GLOBALS，51 次原始写入顺序和值一致，318B 存储覆盖 267B，余 113B 拒读。组合结果为十槽50字段、3条当前写证据、511来源掩码及16B长度。缺1B TXM头的 handoff 为 PASS_MONITOR_STATE_INDEPENDENCE，仅TXM失败位4，AP完整复制、XNU发布125B、树18832B及CPU字段仍完成。见 monitor-globals/compact.json、monitor-state/txm-header-gap.json。
- 同轮状态继续执行。假设冷启动发布的全局字节足以恢复日志、表和区域读取字段，供后续树查询、型号诊断、命令长度及计数共用。两套输入对比已有原词记录，缺一个已发布字节时停止对应读取，禁止从启动输入补值。另取设备树全部 CPU 声明及两条独立型号诊断的普通数据写入，按各自证据界限处理。
- 旧模型先记录四个请求，最后集中生成计数写入。用一份 handoff 原指令的新增顺序观察点验证冷启动、普通设备树读取、初始化与逐次计数写的相对位置。若顺序交错，则按观察点推动 C 的后续状态，并使独立诊断保留本轮已发布的命令指针。
- 结果。两套均 PASS_CONNECTED_STATE，15 次读取转交 98B，命令长度直接沿用冷启动槽，读数变为 5 次 65B。handoff 的 51 写、101 读、8 次软件请求返回按类别交错匹配。两套普通型号诊断的 97B/89B 写序匹配，缺一个指针字节则保留接收方原状态。见 monitor-connected/、txm-boot-timeline/、monitor-diagnostic-writes/。
- CPU 声明来源。直接比较固件模板与两套留存树的 /cpus 子树和节点属性，检查 6E/4P 与 waiting 是否直接来自固件；仅对声明相符的字段记一致。另截断最后一处元数据地址读取，预期 47 次已发生的写入仍存在，计数尚未开始。
- 结果。constructor/handoff 在 original 与 C 共四份快照的整个 /cpus（10532B）均与 j717ap 原模板逐字节相同，零长度标志改写。cpu-id 0..9，reg 0..5 与 256..259。最后一次地址读取缺 1B，保留 47 次先前全局写和 65536B 长度，后续计数未开始，见 monitor-cpu-inventory/、monitor-connected/。
- XNU 首条 CPU 拓扑记录。使用本轮 AP 副本中的树字段和 SPTM 视图中的 /cpus 字节，仅用 21G93 KC 留存冷声明和全选软件掩码启动行构造器。预期 CPU0、E 类别，boot_cpu 仍空，注册前的 1456B 输出与已保留的独立目标快照一致。
- 结果。两套均 PASS_MONITOR_FIRST_CPU，AP 经该轮树解析出 CPU0 / 物理0 / 簇0 / E，1456B 拓扑区及配置字节与 16883 条原指令的独立留存结果一致。boot_cpu 与 boot_cluster 均未选定，停在第一条 CPU 注册之前。见 monitor-first-cpu/compact.json。

## 2026-12-19 · XNU 未指定启动核的设备树
- 假设。公开 XNU machine_routines.c 的最后槽位保留规则也适用于本轮全 waiting 的 J717AP。由已保存的第一行开始，独立执行原 KC 的后续普通行和簇偏移计算，与两套交接现场各自生成的 C 输出逐行比较。预期访问 10 个节点，生成 6E＋3P 共 9 行，末槽保留初值，两个启动指针均为空。若目标生成第 10 行或指定启动核则排除。每个注册边界单独停下，注册调用及返回不计入本实验。
- 首次 row-01 多执行了注册调用指令，停在外部函数入口。object_lock_check 已读 return_sentinel，旧适配器的文本替换失效。改为直接传入 stop_pc，保留原失败于 monitor-waiting-rows/target。新目标逐条断言注册调用未进入 trace，成功结果存 target-v2。
- 结果。PASS_MONITOR_WAITING_ROWS。新增原指令 109813 条、17332 次访问。两套 C 各 10 个检查点的 1456B、配置字节、掩码、访问序号、簇映射和 AFF0 上限逐项匹配，16B 偏移为 0/6。第十节点 reg 259 经过但跳过，末槽保持冷值。两个启动指针均为空。证据 monitor-waiting-rows/compact.json。
- 后续假设。将各自目标交接快照中的 AP BootArgs 和完整原树直接送入 PE 初始化及 XNU 解析器，检查其实际选择的 cpus 限额和掩码、查找所得 /cpus 起点及首行。若命令选择不同、树范围不足或目标停止在首行之前，保留实际分歧。启动命令、整树和 RAM 保留在本地。
- 结果。目标 COPY 各442条、PE 各149条，解析器 constructor 17768条、exit 17796条。两棵树已知18728/18832B，原容量均311296B，实际 /cpus 在 +4852/+4956。各自命令长16B，原指令读取全选掩码，限额10，首行物理号0。下一步将 C 的固定参数换为 AP 副本解析，以公开 XNU 原函数和同轮目标状态对照。若参数或受控掩码下选行不同则保留分歧。
- 结果。PASS_PUBLIC_CPU_ARGUMENTS，固定源码原 PE_parse_boot_argn_internal 与 C 的 18 组参数一致，未写到终止符时 C 停止。PASS_MONITOR_AP_ROWS，两次完整原树分别有 128183 和 128200 条分段原指令（含 COPY/PE/首行和后续普通行）。各自 1152B BootArgs、两项参数、10 个拓扑检查点及偏移匹配。两个实际原树的后续普通行分别执行 109824/109813 条，均 17332 次访问。仍缺运行树的启动核声明和实际注册结果。见 Q/sptm-boot-region-transition-live/monitor-waiting-rows/ap-rows.json。

## 2026-12-20 · AP 平台初始化与 XNU 拓扑发布
- 假设。C 应能从本次 AP COPY 的 BootArgs、目标冷声明和已发布内存，执行 PE_init_platform、SecureDTLookupEntry 及子树边界计算，自行得到 /cpus。预期两条完整树的 PE 公开存储、非栈访问序列及 /cpus 位置逐项匹配原内核，保留 311296B 容量但仅从实际序列化树读数据。若需要旧 inventory 的节点地址、额外填充或目标返回其他位置则排除。
- 假设。目标 815C240 开始的修订号发布先于 815C304 读取 boot_cpu。无 running 的原树仍应产生修订号、arm-io 查找结果和搜索游标。两套原始 offsets 末态与各自 C 结果比较，若需借用启动核或提前结束则排除。
- 结果。PASS_MONITOR_AP_PLATFORM_REVISION。PE 208B 和每套45次公开访问匹配，/cpus 查找234/236次、独立求界各3811词310次访问，原输出地址与源树一致。两个原树的修订号前缀2309/2391词，发布0xff并到815C304；112B信息及 arm-io/游标相同。见 monitor-waiting-rows/ap-platform-revision.json。
- 后续假设。PE 时钟路径可复用同一软件声明的 SecureDT 输入并接入机型读取。以 21G101 的 J717AP 模板独立投影和完整等待节点树做正例，预期时钟返回并发布默认时基与两项平台名称；用实际交接树保留缺 device_type 的停点。对照原内核的 64B SoC、200B clock、48B名称和查询顺序，有未提供的字节则停在首缺。
- 结果。PASS_MONITOR_AP_CLOCK_NAMES。原交接树 18832B 在 arm-io/device_type 断开，未写名称。J717AP 模板 299284B 清除 86 个长度标记后，原内核时钟 45053 条、名称 2590 条，C 的 64B SoC、200B 时钟、48B 名称、8B 游标及 417 次有序非栈访问一致。全部 waiting，默认时基 24MHz，AP 的 J717、iPad16,3 与 TXM 的 identity 2 同源。见 monitor-platform-clock/ap-helper/compact.json。
- 后续假设。公开 pe_init.c:406–515 的新鲜 PE 调用从 COPY 后直接进入，沿时钟、两项根名称、/chosen 四项查询到本版本尾部。预期一段连续原指令重现分段的时钟和名称，/chosen 只发布实际存在的字段。保留读不到的输入。若完整调用需要先前未提供的寄存器、其他树或运行时状态，则记录最早分歧。只导出属性存在性及汇总计数。
- 结果。PASS_MONITOR_AP_PE_CHOSEN。目标用同一 PE 帧从入口到尾分支共 56436 条，内含 /chosen 8637 条及帧恢复 7 条。C 至恢复帧之前，四项属性的 144B、节点地址和 1077 次有序非栈访问全部一致，固件版本 256B 源截至 128B，末字节置零。见 monitor-platform-clock/ap-helper/pe-chosen.json。
- 后续假设。公开 pexpert/gen/pe_gen.c 的 pe_init_debug 通过同一 AP BootArgs 上的三次选项解析和根节点查询完成。预期固件投影的 PE 帧能恢复后进入尾调用，最终返回软件调用者。以原内核实际寄存器、写序列、根查询和调用结果为准。若尾调用依赖未声明状态，记录真实停点，不补造返回。
- 结果。PASS_MONITOR_AP_PE_RETURN。目标从 PE 入口连续 58852 条，尾调用 2416 条，三项参数均缺省，根节点没有 target-is-fpga，发布 mask 0、factor 1。C 的 158 次尾调用外层访问、8 个恢复寄存器与 SP 一致。原解析函数对照新增24例通过，改用共享解析函数的18例拓扑参数通过。见 monitor-platform-clock/ap-helper/pe-return.json。
- 后续假设。arm_init.c:371 的调用点紧接内联 BootCpuData 初始化。沿同一原始 COPY 入口、58 条初始化、三条调用点、PE 与 libsptm_init 连续执行，预期 X19/X20 来自本次 COPY，返回 814F824 后由 X20 读 SPTMArgs，125B 写入与独立接收端一致，并在后续寄存器操作之前停下。任意重置帧、移植指针或读取未提供字节均排除该假设。
- 结果。PASS_MONITOR_AP_COPY_PE_LIBSPTM。目标在 J717AP 私有模板投影上只进一次 COPY，442＋58＋3＋58852＋56＝59411 条，PE 真实返回 814F824，通过恢复的 X20 完成 libsptm_init 到 814F82C。C 的 1544B 双副本、1072B BootCpuData、8 个恢复寄存器、SP、36 次库访问和 125B 配置对齐，写掩码与独立读者相同。原 18832B 树未从 PE 进入该库。见 monitor-platform-clock/ap-helper/arm-init.json。

## 2026-12-20 · arm_init 计时器与 WFE
- 假设。目标 814F82C 后的两次 Apple 定时器写入在公开 configure_timer_apple_regs 里为空实现，必须显式区分未提供的硬件和软件寄存器模型。后续 wfe_timeout_configure 应由同轮 AP 参数和 PE 时基产生 arm64_eventi。24MHz、默认每秒一百万次时预期为 4。核对原指令的访问、寄存器事件、返回状态及公开 C 结果；保留缺寄存器的首个停点。若模拟器不支持架构寄存器则只对明确提供的输入继续。
- 结果。PASS_AP_ARM_INIT_WFE。私有模板投影＋软件计时器累计 59843 条，新增 432 条，4 项字段访问和 5 个寄存器/屏障事件与 C 一致。24MHz、24 ticks→索引 4，软件旧值 0→0x4f，独立非零例 0x320→0x36f。无设备模型停在 814F830，只记录厂商写入时停在 814F850。公开源码 75 例和目标指令 8 组对照通过。见 monitor-platform-clock/ap-helper/wfe/compact.json。
- 后续假设。按 osfmk/arm64/sptm/arm_init_sptm.c:646–680，定时器之后以启动 CPU 标志调用 configure_misc_apple_regs，再选页面大小。先辨认目标函数和读写来源，判断它是否能消费当前状态独立返回。遇到新硬件输入时保留精确停点，另列软件输入。
- 补充判据。目标两条诊断串及源文件串把首读标为 AMXIDR_EL1，紧接返回的是 enable_sme 参数解析。用缺首读和显式软件特征位两条路径，核对优先级、两个 32 位结果、可选 MPIDR 读取、栈恢复和 SME 选择。Unicorn MAX 实读 PFR1 的 SME 字段为 0，单独的非零字段分支只能用显式软件输入和记录器。以原始指令和未改动的 AP 命令行作主样本。
- 结果。PASS_AP_ARM_INIT_MATRIX。定时器之后新增 437 条，累计 60280 条至 814F8E0。软件 AMXIDR 0xF 配 Unicorn 自身架构寄存器读数时两个结果是 4/4、SME 字段为 0，C 与目标 9 个动作、5 次字段访问、SP 和返回一致。19 组独立对照覆盖 5/4、未提供输入、诊断分支、单字节参数和独立 SME 写记录器。未提供 AMXIDR 在 815E2F4 停止。见 monitor-platform-clock/ap-helper/matrix/compact.json。
- 后续假设。保持同一 AP 软件 CPU、固件投影和未改动的启动参数，矩阵配置后的默认启动路径应直接到达已有 ml_parse_cpu_topology 入口。对照真正的 PE 指针、当前 SP、调用关系及芯片版本读取，确认既有独立模型能否接入连续调用；若需要缺失的 DT 或硬件状态则在读取处保留边界。
- 结果。PASS_AP_FIRST_REGISTRATION_INPUT。目标从 COPY 连续 84164 条（新增页大小与默认参数 1182 条，拓扑入口至首次注册调用 22702 条）。两处页移位 14，5 次 PE 指针读取和页移位写入一致。固件投影 /cpus 偏移 22024，原交接树偏移 4956，子树均为 10532B。修正旧 1456B 观察窗口中第 1432–1435 字节的所有者为定时器，连续路径保留事件索引 4。初始掩码与已消费一位的游标分开。全窗口、配置、16B 簇偏移、映射、迭代、SP、实参 CPU0 匹配。815B890 等待首次注册，尚未到芯片版本读取。见 monitor-platform-clock/ap-helper/registration/compact.json。
- 后续假设。以连续路径刚形成的首行物理编号、SP、FP 进入现有 CPU 注册入口模型。原指令和 C 各自用同类型的 Unicorn CPU 执行两个栈帧的返回地址操作，比较六次有序栈写入、两层帧和下一个未提供的 CPU 输入。严格路径停在首个线程寄存器读，软件路径只读模拟器自身有实现的标准寄存器；不为未提供的 Apple 寄存器设置值，不补注册返回。
- 结果。PASS_AP_CPU_REQUEST_PREFIX。814F6D8 起连续 84180 条。CPU0 行指针、逻辑编号、物理实参和 FP 来自本次拓扑，XNU 发起调用后保存六个 64 位字，原指令与 C 写序、地址、值、SP 和 FP 一致。严格模式新增 14 条止于 TPIDR_EL1；软件 CPU 自身读取的线程寄存器为零，新增 16 条止于 7FC537C，缺 GXF_STATUS_EL1。未进入监控器，未取得注册返回。见 monitor-platform-clock/ap-helper/registration/request/compact.json。

## 2026-12-20 · APFS 可写性返回
- 假设。沿同侧 apfs-media-return 的 A15997C 检查点，只接受 IOMedia 初始化产生的可写性字段，随后 getter 返回、ioctl 写出 32 位值、specfs/VFS 退栈和 APFS 首次消费应连贯。分开明确的只读、可写软件对象和缺字段的原现场，记录首次实际分支与首个缺失输入，不借用载体中的零。
- 结果。PASS_APFS_MEDIA_WRITABLE。初始化九例，首次构建分别停在 A159B74 分配前或 A159BAC 父类初始化入口，等几何缺旧字节停 A159B48。显式重新初始化变更块长，各运行 40 条写出六字段。只读、可写分别接回同侧 A15997C，各 43 条和 29 次有序访问抵达 A6FA344，SP+28 为 0 或 1、errno 均 0。继承的 SP+10 槽有七字节差异，期间无访问。缺字段的原现场仍在 getter 停下。

## 2026-12-20 · APFS 固态介质查询
- 假设。沿 A6FA344 发出的 DKIOCISSOLIDSTATE 复用前次调用保留的设备、上下文和 IOService 父边，首键为 Device Characteristics。只接入 KC 常量和已有构造器生成的同侧符号，明确区分原父表空缺与显式空父表；到达首次真实缺值或 A6FA348 后记录 SP+24 与 SP+28 的独立读写，不设定查询结果。
- 结果。两个样本各从 A6FA344 执行 3575 条，在 85F7970 首缺 parent+18。用原堆上的字典构造和初始化各 199、207 条补入独立空注册表。恢复各 2313 条到 A6FA348，Device Characteristics 两次查找，符号引用回到 1，A15DE4C 写 SP+24 为 0，SP+28 保留 0/1。空注册表关联为软件输入。

## 2026-12-20 · APFS 设备服务匹配
- 假设。沿 A6FA348 的成功返回，vnode 的 specinfo 提供设备号，APFS 调用 IOMedia 服务匹配。复用现存堆、注册表、上下文和 KC 只读成员，首个新运行时输入必须精确停下，禁止预填服务或伪造四项输出。
- 中间结果与下一个实验。两个入口各 30 条从 vnode_specrdev 取到 0x01000000，匹配方法各 249 条抵达 85C19F4，符号池无 IOMedia，缺 ABA1968。单独执行 85C03C4..85C03DC 七条派生元类指针发布，用同侧写入恢复匹配。应进入真实符号分配入口，保留首次库存缺失。
- 纠正。与 AVD、SEP 已有生产者对照后确认，7A92E04 是 startup_phase，7A92A78 是 OSSymbol 分配区指针。二者均为运行时状态。旧通用常量读取器错误接纳了磁盘初值 0，首轮 85BFEA4 的零地址读作废。原现场应先在 85C1998 停下。分别以 EARLY_BOOT=16 和 LOCKDOWN=0xffffffff 作为 dispatcher 尾部 ABI，经 8730D08 的实际 store 接入。前者预期抵达符号分配区缺口，后者预期进入另一分支。
- 修正结果。A6FA348 起各 30+242 条，原始状态首缺 7A92E04。实际 store 产生 EARLY_BOOT=16 后各 7 条首缺元类指针，独立执行派生指针发布 7 条，恢复 13 条在 85BFEA0 首缺 7A92A78。LOCKDOWN 分支各 7 条到 8726990 调用入口。两种阶段均为显式软件输入。
- 后续假设。只在 EARLY_BOOT 软件分支，按 85C03BC 指定的 32 字节规格提供独立分配区，延续当前 CPU/堆，原分配器应取出真实槽位、内联构造器设置 vptr/引用并读实例计数。保留缺计数现场，独立按本对象图上两个已构造的符号提供计数，预期消费一个槽位、计数加一、返回给 withCString。
- 结果。PASS_APFS_SERVICE_SYMBOL_ALLOCATION。两份软件现场各执行 94 条，库存 8→7，在 85BFEE0 首缺类计数。用已构造的两个符号代表本对象图的实例数，各 4 条产生 2→3 并在 85C1A18 返回。对象 32 字节，引用为 1，字符串仍空。
- 后续假设。沿 85C1A18 非永久符号分支使用现存对应堆和 KC 类型元数据，观察 8 字节分配、7 字节复制和符号池插入，若还缺类型描述符或运行时库存，保存第一个读缺口。
- 结果。PASS_APFS_SERVICE_STRING。两组各 18 条后在 8026C78 首缺数据堆头 7AD5E74。显式数据堆起始区 720、首类 16 字节，各执行 195 条，8 字节请求返回独立数据缓冲区，字符串为 IOMedia 加终止零。85C0BAC 入口实参为池、栈内对象指针地址、KC 字符串、长度 7、非永久标志 0。
- 后续假设。复用当前软件 CPU 的 SMR 状态和已发布的 8 槽表进入 insertSymbol，只按有序内存访问判定哈希桶写入。分别记录对象标志改变和实际表头写入，缺少池计数或同步状态时先停下。
- 结果。PASS_APFS_SERVICE_INTERN。各 53 条至 85C0C24，Hashed 标志已置位但 8 个桶均未修改；独立空闲锁输入后 65 条至 85C0DCC 缺计数。按现有两条单元素链和未扩容输入继续 43 条，依次写计数、链指针、第 0 桶及释放锁，计数 2→3，withCString 将相同对象交回 861F5E4。

## 2026-12-20 · IOMedia 服务匹配字典
- 假设。沿 861F5E4 继续，withString 应保留刚插入的同一符号；空表参数触发容量 2 的字典构造，随后读取 IOProviderClass 的全局符号。保留元类、键和资源首缺值，只有按目标实际发布取得的字典才交回 A71D8C0。
- 首个新依赖。withString 走同一 OSSymbol 的保留分支，随后 861F6AC 缺 OSDictionary 元类指针。目标 858A2E4 的 7 条产生该指针。容量 2 要求两个 16 字节表项，现存默认堆只有 600、602，8088EE4 首缺 601 区 +40 缓存指针。保留该现场，以 KC 大小表的第二规格和独立干净库存继续。
- 结果。PASS_APFS_SERVICE_DICTIONARY。各 87 条保留原符号，容量 2 字典的请求与初始化各 323+115 条，861F600 缺全局键。单独执行 861A2E4 的真实键初始化 671 条，同桶链变为 IOProviderClass→IOMedia。恢复 327 条后 A71D8C0 收到容量 2、1 项字典。键在 858884C 写入，值在 85888CC 写入，858893C 发布计数。见 apfs_service_dictionary_check.py。

## 2026-12-20 · APFS 主次设备号匹配
- 假设。APFS 继续以 0x01000000 分别构造两只 32 位 OSNumber，值为 1、0，以 BSD Major 和 BSD Minor 为键设置第二张字典，并以 IOPropertyMatch 接回第一张字典。保存分配区、类状态及全局键的首缺值。只以真实容器写出和匹配调用实参确认，不预置服务返回。
- 结果。PASS_APFS_SERVICE_DEVICE_CRITERIA。每组 465 条进入 OSNumber，再经 7 条元类发布和 14 条找到分配区缺口。以默认堆软件分支执行 2654 条，产生主号 1、次号 0 两个 32 位 OSNumber。真实 IOPropertyMatch 键生产 643 条，挂接及释放 257 条。861ED24 收到完整的两层字典。

## 2026-12-20 · IOKit 服务查找
- 假设。沿 861ED24 执行 copyMatchingService 应先读取 gNotificationLock；独立从 861AC8C 执行初始化器时首先依赖 IOLockGroup。保留两处原缺口后，用独立静态组和类型分配区软件库存让实际初始化器发布递归锁。若能够接上，服务查询应获取该锁、用先前的字典及 4/1 参数进入 copyExistingServices 并读回原 IOMedia 对象。
- 结果。PASS_APFS_SERVICE_LOOKUP_PREFIX。7 条至通知锁全局缺口，初始化路径 6 条至 85EDF38 缺 IOLockGroup，独立静态组后 15 条至 802711C 缺类型分配区。显式库存下各 121 条构造并发布递归锁，各 19 条首次持有后进入 8610550，参数为前一字典、4、1。45 条读回原 IOMedia 符号后在 86105BC 缺 gIOResourcesKey。
- 后续假设。用 861A524 的实际 IOResources 键生产片段继续。IOMedia 和 IOResources 名称不同，普通路径应转入类名查找。若需要 OSSymbol 的 OSString 父类关系，则从独立的静态构造上下文只取 857D8B8 实写的父类字段，保留当前类计数和派生类型指针。
- 结果。PASS_APFS_SERVICE_CLASS_DISPATCH。两组各 575 条生产 IOResources 键，比较后 82 条至 861069C 缺 OSSymbol 父类。独立构造片段 28 条，仅移交 857D8B8 的 8 字节写入。93 条携原 IOMedia 符号、instanceMatch 和查询上下文进入 857F5E8，再 11 条在 857F614 首缺 sAllClassesLock。
- 后续假设。85B9A60 的三个 IOLockAlloc 使用上一阶段同一个 IOLockGroup，首缺 7AD6FA0 的分配区描述符。提供独立的干净库存，原始发布顺序应为类表锁、停滞类锁、实例锁。恢复消费者应持有类表锁并在 857F634 读到尚未生成的 sAllClassesDict 指针。
- 结果。PASS_APFS_CLASS_LOCKS。每组 19 条至 802760C 缺分配描述符。继承单核库存模型，三个 IOLockAlloc 共续行 324 条，85B9A78、85B9A84、85B9A90 依次发布三个独立对象，组计数从 1 到 4。原调用继续 8 条在 857F634 缺 sAllClassesDict，通知锁与类表锁由同一线程持有。

## 2026-12-20 · 类表初始化与未登记查询
- 假设。独立的 postModLoad 首建片段 857E988..857EA48 按 KC 启动初态进入容量 40 的字典构造，在默认堆的 610 区缺库存；接入 768 字节软件槽后应实写 sAllClassesDict、开启排序，容量由分配器返回。仅在明确的未登记软件分支让类查找使用该空表，预期释放类表锁，不触发实例回调。原缺表现场单独保留。
- 结果。PASS_APFS_CLASS_DIRECTORY。首次读到 256 字节，定位到把 29 档固定类型表当作普通堆。改用 kalloc_init 已验证的 22 档输出，640 字节落到 768 档。两组各 334 条至缺库存，再 306 条实际发布 48 槽空表并开启排序。查找 35 条至 8610700，结果为空，类表锁和实例锁均空闲，通知锁深度仍为 1。
- 后续假设。仅在新建空表分支，继续到 8610740 应缺 gIOCompatibilityMatchKey。用 861A5B0 的初始化代码产生键，预期查询未命中，释放通知锁，A71DA3C 收到空服务。继续清理两层匹配字典和上下文，观察 APFS 能否把四项查询结果写到上层对象，以及两种可写输入是否实际改变控制流。
- 结果。PASS_APFS_SERVICE_MISS。两组各 75 条缺兼容键，784 条生成 IOCompatibilityMatch，72 条返回空服务并释放通知锁。析构 2044 条至 8027364 读取单独的数组释放描述符 7AEF500+48；KC 标志与无私有统计的软件分支接入后 958 条回到 A6FA400。上下文释放和回调返回 178 条，A6FA7C0 收到 0、可写位、0、0。
- 后续假设。按原始对象指针核对两个分配区的归还顺序。为 A6FA7C0 手写四字段提交逻辑，分别对照两组挂起现场及改变特性字的独立控制。预期先写 +4F8、+4FC、+500、+504，再按可写位和特性位 4 决定后续路径。
- 结果。两个现场按地址逐个核对，32 字节区依次归还主号、次号、内外表数组，48 字节区归还内表和外表。PASS_APFS_LIMITS_PUBLISH 共 7 例。原只读现场 10 条到 A6FA960，可写 28 条到 85ED478，请求 16384 字节。显式特性位 4 控制在可写时到 85ED4C4，527 向下对齐为 512。4096 和 8192 两个块大小控制请求 16384、32768。缺固态输入时前 3 个写入已完成，第四字段保留原值。

## 2026-12-20 · APFS 写缓冲区与锁初始化
- 假设。只读现场跳过两次分配，首次缺 AE14CF0。可写样本以 16 KiB 请求进入 85ED478，应命中数据堆起始区 720 后的第 19 档。先保留缺区和计数器现场。沿用独立的软件库存，用 A6FA6A0 的实际设置恢复 X25 和 0x568 的对象记账，预期原循环成功返回两个不同缓冲区、两套统计各增加 32768，再抵达同一锁组读取。
- 后续假设。AE14CF0、AE14CE8、AE14CE0 按相同执行端从 apfs-volume-sync/construct 投影，同组原计数 mutex=24、rw=19。两个设备样本都应在 +38 初始化一把读写锁，+48、+58 初始化两把互斥锁，组计数分别为 26、20。随后按默认表的实际 +50 修复项进入下个回调。
- 缓冲区结果。PASS_APFS_DEVICE_BUFFERS。构造片段 3+1 条恢复 X25=AE14DE0 及独立的 1384 字节起始值。可写样本经 73 条在 739 区缺缓存，2380 条在 85ED4B4 缺 IOKit 分配计数。独立零基线后 2486 条完成两轮，+68、+90 保存两个不同地址，两处长度都是 16384，缓存余量从 8 降至 6。IOKit 和 APFS 的增量相同，均为 32768。两条路径各 2 条至 A6FA968，首缺 AE14CF0。
- 锁结果。PASS_APFS_DEVICE_LOCKS。两个样本都经过 66 条实际初始化，锁组计数 (24,19)→(26,20)。默认表 7F64FF0 的 +50 槽在 A6FA9A0 首读，取 KC 的修复项后再执行 5 条进入 A6F866C，第二参数为 SP+60。
- 后续假设。A6F866C 应复用前一回调归还的 VFS 上下文，通过 VNOP_IOCTL 发出公开的 DKIOCGETENCRYPTIONTYPE（bsd/sys/disk.h:279）。查找空软件注册表中缺失的 Controller Characteristics，预期驱动实际写 0，回调成功让调用方写到 +508。按独立错误控制区分成功返回零和调用失败后的清零。
- 反例。原八槽软件库存的最后一项被 Controller Characteristics 临时符号占用，退回后在 8088FD0 直接交换到分配端，8089000 发现内容仍在。OSSymbol.cpp:400,593–635 使用 SMR，原软件缓存的 +30 未设置。另外 720 起始数据堆的 721/722 与锁区重叠，第一次 27 字节名称请求从锁区取了对象。
- 修正假设。由 85C03E0 的 zone_enable_smr 路径实写域及回收回调，沿用原单 CPU 库存。两种锁的独立区移到 750/751。预计 32 字节数据堆请求首缺 721 的独立库存，符号分配端耗尽时走 8089050 补充路径，已归还的符号应保持排队。
- 已修正。33 条至 8090420 缺启动 CPU 数，显式 1 CPU 续跑 41 条，实写缓存 +30/+38。两套现场重建到 A6F866C，27 字节属性名在 8088EE4 首缺 721 区。独立 C 的 216 条缺服务平面对照、101 条驱动分发、16 条返回和 5 个状态选择用例通过。
- 补充实验。缓存耗尽进入 zalloc_cached_import 时先保留缺 zone_caching_disabled 的现场。软件样本提供一页 16 KiB、32 字节元素，位图第 0 项已占用，预期从第 1 项开始取 8 个，空闲数 511→503，先前排队的符号保持原顺序。
- 结果。PASS_APFS_DEVICE_PROPERTY。两组均复用已归还的 VFS 上下文。174 条到 VNOP_IOCTL，206+11 条经第 14 项进入控制器属性分支。596 条至缺数据区，补入后 3027 条至 8089EC8 缺缓存运行态。按原指令补充 493 条，连续装入第 1–8 槽，空闲数 511→503，四个延迟对象顺序不变。再执行 3705 条，A15DF34 和 A6F8708 均实写零，W0=0，最后 4 条发布到设备 +508。

## 2026-12-20 · 设备构造的真实调用帧与返回
- 假设。APFS 中三个直接调用点之一 A7EB124 使用 X19 的同一请求描述符，实际出口在 FP−F8。从 A7EB034 的空可选参数分支进入，恢复构造函数保存的寄存器、设备申请与输出槽。保留路径指针 +10 的原缺口。独立空路径应由 A6FA738 写设备 +560=0。复用前段已计入的对象，不把 0x568 再加一次。若能返回，A7EB2F0 应从同一槽读出设备指针并按块数换算 4 KiB 单位。
- 结果。PASS_APFS_DEVICE_CALLER。两组的调用方均 38 条到缺平台信息，选择软件 CPU 信息字节 +13 位 2 后 25 条进入 A6FA650。30 条至分配描述符，给出独立的 0x568 字节空闲对象后 280 条完成分配。描述符 +10 缺值现场已保留，空路径 3 条实际写 +560，输出槽指针由 A6FA8E4 写入，保存返回地址指向 A7EB128。24 条到 80374A4，收到 dev_init 第 303 行的格式串。
- 后续假设。日志包装器在 85CC6FC 首读 CNTVCTSS_EL0，其结果与线程指针必须分开。以明确的软件时间、静态日志模板和初始控制台状态执行两次实际输出，核对两个参数表、消息缓冲区与调用方的下一条指令。
- 返回路径判据。两次日志后由 A6FAB28 将对象写回栈槽，A7EB2F0 应读到同一对象。手写 C 与原指令分别走 512、4096、8192、3000 及缺块数输入，核对寄存器、栈、余数分支与实际读写次序。换算时保留 X27 的原整块字节数。
- 结果。PASS_APFS_DEVICE_LOG，原指令与 C 分别执行 27 条到缺时钟，再执行 14491、16229 条。消息缓冲区读回第 303 行与第 306 行，时间间隔 1 微秒，第二行是块大小 512、块数 8388753、features 0、internal。PASS_APFS_DEVICE_RETURN 七例，正常各 35 条。+4F0 保留 512，+4F4 变 4096，+510 变 1048594，X27 保留 4295041536，换算余 512 字节。3000 和 0 走 A7EB444，缺块数停 A7EB310。
- 发现旧载体的 0xCC 填充值被整段复制回新分配对象。改为只移入实际写过的字段，未写区域沿用清零分配结果。预期两组消息与七例结果相同，下一次申请 4096 字节后由设备方法表 +18 进入第 0 块的读取。
- 结果。改成字段级移交后，两个构造现场、两组完整日志和七个返回场景均通过。后续代码从空白分配对象读取未初始化的缓存范围长度，两个长度应为零。
- 首块实验。默认设备表 +18 应为 A6FA140，首次冷读将一个 4096 字节请求换算成八个 512 字节单位。保留冷路径第一缺口。独立把 21G101 恢复镜像的容器第零块放入已有可写缓存，并提供有效长度，预期原拷贝与锁释放后到 A70EBC0。该例观察块头消费，保留原软件设备容量，单列与镜像容量的差别。
- 并行验证。A70EBC0 按 4096 字节读取普通 NXSB，在对象检查及字段判定后返回状态。使用同一份镜像与独立 C，对照可接入的调用帧。
- 对象校验判据。A70E9F8 调 A6E97B0 计算普通 APFS Fletcher 存储校验。以第 0 块为输入，对照原指令和独立实现能否从真实调用帧返回下一个块头检查。
- 结果。PASS_APFS_DEVICE_FIRST_BLOCK。两组各 73 条至 735 区，后续 669 条由 IOMallocData 分配、计费并通过 +18 进入 A6FA140。两组缓存长度均为零时，各 239 条进入同步请求 A6F9DB4，X23 与 X28 均 8。独立的可写缓存命中例从原镜像取到 XID 423 的 NXSB，1209 条经 LDNP/STNP 拷贝 4096 字节至 A70EBC0。恢复镜像容量为 1708544 个 4 KiB 块，软件设备为 1048594。
- 后续判据。冷读沿 VBLK 进入 XNU 的 buf_getblk，预期参数为块号 0、大小 4096、BLK_META，空表选取新缓存。另用镜像分区长度经原 IOMedia getSize、块数回调重新导出几何，移入第二次日志之前的现场，应打印 13668352 个 512 字节块且换算无余数。
- 结果。PASS_APFS_BUF_GETBLK。两组由同步请求 54 条进入 buf_getblk，18 条到缺 bufhashtbl，64 桶空表与未占用锁输入后 48 条到 8187AA0。镜像容量对照 PASS_APFS_DEVICE_IMAGE_GEOMETRY，getSize 路径 530 条，第二次日志 16383 条。6998196224 字节整除为 1708544 个 4 KiB 块。原缓存样本 A70EBC0 前缀 24 条、Fletcher 1367 条、字段判断 180 条均通过并返回 A7EB3A4，X0=0。
- 外层容量判据。原样本应以 6998196224 大于 4295041536 转 nx_dev_init 诊断，等容样本应走 A7EB520。入口 X1 为空的分支在 A7EB614 再次读入参 +8，保留该缺口。另执行具有独立选项参数的 nx_mount 入口和保存寄存器指令，检查其能否到 hw.memsize 查询。
- 结果。PASS_APFS_NX_MOUNT_CAPACITY。小容量对照 20 条到日志入口，实参携带 nx_dev_init、781、6998196224 和 4295041536。等容 26 条到 A7EB614，X23 为空，缺地址 8 的两字节。PASS_APFS_NX_OPTIONS。两组非空参数分别执行入口 87 条，区别在 0x100 对应的第 1 个从零计数的半字掩码。移交构造器保存区和父栈后，实际返回指令恢复 X23。零标志样本经完整对象检查后 39 条到 8477470，名称 hw.memsize，长度槽为 8。
- 下一个实验。单独提供一个带第零块的 XNU B_DONE 元数据缓冲，保持 APFS 两个本地缓存均未命中。预期 buf_getblk 经 incore_locked、bremfree_locked 交付同一对象，调用方能读取 4096 字节，并观察释放/归队。同时保留原镜像尺寸现场实际进入 hw.memsize 查询的首个未提供运行态。
- hw.memsize 暂以未注册 sysctl 树为单独对照。先保留原锁和根链表缺口，再验证返回 ENOENT 后的真实诊断、512 MiB 回退及下一次 apfs_obj_cache_size 查询。不同于这里的返回路径，容量公式单独用明确输入比较，预期小于 768 MiB 取 2500，否则按 57 和块大小整除、至少 4096、向上对齐 1024。
- 结果。PASS_APFS_NX_MEMSIZE。从 8477470 经当前线程、进程和名字长度读取 147 条到缺锁，显式空闲读写锁后 20 条缺 sysctl 根。空根 93 条返回 ENOENT，日志和缓存路径 11435 条到 apfs_obj_cache_size。PASS_APFS_NX_CACHE 九例，包含 768 MiB 门槛及 4096→5120 对齐边界。8、16 GiB 的 4 KiB 块软件样本分别为 36864、73728。
- XNU 2236、2577、3592 确认 4096 字节元数据采用 KHEAP_VFS_BIO。首次命中 165 条，发现临时存储未带 B_ZALLOC，改由 allocbuf 申请后再消费；释放时应先清空 b_datap 和 b_bufsize，再归还缓冲并从有效哈希摘除。
- 新证据推翻了旧软件区号选择。第 0 块已复制（1142 条），清除数据和长度后进入释放（57 条），再走 79 条到 87326D0 “zone … isn't in the zone_array”。8027314–31C 要求 (zone−zone_array)>>7 小于 0x40b；旧区号 735 在这条路径上无效。保留原失败结果。将 OSBoolean、OSSymbol、22 档数据、两锁与设备区统一放进不重叠的有效范围，按依赖重建。判据是原分配和原释放消费同一个区，失效哈希和空队列收回头，APFS 得到真实 NXSB。
- 系统卷读取。用本地镜像缓存中的六个 4 KiB 对象作只读介质。C 实现从第零块独立选活动检查点与 OMAP 映射，预期 0→14678→14679→65539→65540→65537，复原卷 OID、XID、卷名、树类型和 APSB 整块。阻断读取应报告首个缺失物理块，不发布半成品。
- 结果。PASS_APFS_RESTORE_VOLUME。独立 C 只接收读块回调和卷索引 0，六次读取依次为 0、14678、14679、65539、65540、65537，卷名 DawnG21G101.J717J718J720J721OS，事务 423，4096 字节全部相同。六个逐块缺失和空槽 1 均保持输出原值。
- 对象缓存第二步。初始计数在 A7EB858 后还会受块大小和标志影响。以空命令行执行 PE_parse_boot_argn 和日志，预期不覆盖 2500，散列表 1024 桶。分别对照阈值上下、4/8/16 KiB 以及另一标志路径。
- 端到端接续。第零块与活动检查点的第 984 字节不同，必须各自经过原始 NXSB 校验。从有挂载参数且容量为 6998196224 的 read 现场走 APFS 冷读、XNU 已完成缓存、释放，用返回缓冲作 C 读取器唯一第零块。预期容量比较到 hw.memsize，C 再读取五块到系统卷，若原缓冲或检查点不匹配则排除此接法。
- 结果。PASS_APFS_BUF_STORE / INCORE / RELEASE / VOLUME。原 allocbuf 792 条后第 655 区从 7 个可用槽降到 6 个。buf_getblk 165 条，复制、摘数据、释放和归队 1142 / 57 / 511 / 98 条。4096 字节清零，统计各 4096，回收槽 0→1，头入 invalhash 与 BQ_EMPTY。全容量现场第零块与活动检查点各自通过 A70EBC0 全程，容量检查 39 条到 hw.memsize，C 交付整块系统卷头。
- 结果。PASS_APFS_NX_CACHE_SETUP。命令行指针缺口 870135C，补显式空命令行后 33 条到 A7EB858。10 例对照中 4 KiB 无标志的 5032 与 5033 分别落到 5032、10064。回退现场输出 2500 对象、1024 桶，到 A7EFFB4。
- 下一步。对照 A7EFFB4 单实例路径，预期已有实例立即返回，空槽走 0x1b0 类型分配并再次读取 hw.memsize。另从已保存的持锁根查询出发，给 hw.memsize 提供公开 OID 的软件注册实例，预期写回 8 字节并走非回退初值。
- 已确认新输入。8737184 按启动表登记 sysctl、hw、name2oid、memsize 四项，原始和 C 双侧分别为 30、44、42、42 条。name2oid 分配并释放 11 字节，8027384 首次读取第 640 区标签为 1，80273AC 从实际数据堆得到 2，于 802740C 进入类型诊断。该 16 字节档此前继承默认堆的标签。改在库存创建时读取实际堆 ID，保留诊断，按改变过的输入接续；预期 8476640 首缺 max_mem。
- 分支接续。单独给 640 区送入上游的同一数据堆标签 2 后，name2oid 自行读出两级名称，第一次遇到 8476640 读取 max_mem。消费旧 arm-vm-offsets-composed 输出与 8 GiB 软件样本，各 200 条返回成功，14 / 25 条至配置查询。完整版按同一更新从数据堆创建处重建。
- 正常对象管理。用同一返回现场请求空命令行下的对象数和第二次 hw.memsize。预期两种输入各自复现查询值，+28 保存内存，+30 保存除以 50 的字节预算，初始化锁并在 A7F0210 后发布，计时与命令行用已有机内软件输入。若二次读失败或先行发布会排除此路径。
- 结果。PASS_APFS_NX_MANAGER 两组在第二次查询各执行 1783 条后返回 0。原互斥锁数 26→27，A7F0210 比较交换发布对象，再 16 条回 A7EB8FC。512 MiB、8 GiB 的预算 10737418 / 171798691 字节，最终分别为 2500 对象 1024 桶、10064 对象 4096 桶。
- 缓存实体。预期 0x510 字节的类型分配产生两把读写锁与一把互斥锁。按 8 字节指针向可变类型堆申请桶数组。分别跟踪 8192 和 32768 字节请求，检查最后一桶、全部地址的写入顺序和 +2B0/+2B4/+2B8 的发布值。
- 结果。PASS_APFS_NX_CACHE_INIT。0x510 字节实例 469 条完成三把新锁，桶表分配 1225 / 4681 条。逐次核对了 1024 / 4096 次 8 字节写入、桶掩码 1023 / 4095 和缓存字段。空树对照第二次 ENOENT 已清退设备、首块和两个缓存，日志 6986 和 1279，返回 2，IO 归零，APFS 计数保留未发布的 432 字节。
- 缓存交接。A7EBA68 的时钟调用后预期写入对象/字节容量、独立 2048 字节数组和八个空双向尾队列，原始调用 A7F46C8 应收到容器大小、设备、标志和空输出槽。用两种内存参数比较，并跟到第一个新对象请求。
- 结果。PASS_APFS_NX_CACHE_HANDOFF 两组样本均已提交 2048 字节辅助表、8 个空队列和正确的指针链；容器字节上限 10240000 / 41222144，依次经 A7F46C8、A7F4D60。空树对照已回 A708EEC，锁计数 24/19，IO_BYTES=0，剩余 APFS_BYTES=432。
- 2026-12-29 继续。A7F4D60 的 type 1 路径预期先解开缓存锁，再申请 4096 字节数据、0x4a8 字节对象与 8 字节引用状态，回锁后把同一对象交给上层。用原现场与 C 比较两套计数及各字段，任何首次缺失的启动库存先留原始停点。
- PASS_APFS_NX_OBJECT。两个现有现场分别经 157+3 条指令至 APFS_4K_OBJS 缺区、1018 条到 site.nx_t、271 条到 kern_apfs_reflock。各用独立软件库存后 196 条返回 0x4A8 字节对象、再 95 条完成共享引用，初始 OID/XID 均为 1，锁总数 28/23。
- 2026-12-30 继续。按类型描述符的两个固件函数执行，预期形成临时 NXSB（XID 1）、设置 nx_t 关联设备/缓存、初始化空管理结构、发布到桶 1 与首队列并返回 nx_mount。此处与镜像 XID 423 是两个缓冲，需观察后续实际转移。独立手写 C 对照缓存状态非锁字段和两张表。
- PASS_APFS_NX_PUBLISH / PASS_APFS_NX_CACHE_STATE。两组经类型回调生成 XID 1 的临时头，144 条完成桶 1、队列 0、输出槽发布，另 11 条进入 XNU 回收注册。独立 C 对应 11536 / 36112 字节，原镜像块 XID 423 仍在另一地址。
- 继续。空回收表预期接收回调及 nx_t，满表应返回 ENOMEM 且锁释放。跟随 nx_mount 的设备反向引用、虚拟介质查询与首次完整复制，以源块和目标 4096 字节一致、XID 由 1 转为 423、缓存链接到同一实例为判据。
- PASS_APFS_NX_GC。两种容量均从 nx_mount 注册原始回调，空表写第 0 槽、16 槽满返回 12，锁均释放。可选服务给空指针后对象与设备互链，调用 DKIOCISVIRTUAL。
- PASS_APFS_NX_MEDIA。两组 206+41 条，驱动写回 DKIOCISVIRTUAL=0，服务查询经 8569 条到全局策略字。给独立的零策略输入，17 条至复制前，1046 条后两块各与 21G101 的 4096 字节相等，容器头 XID 1→423；缓存 +180 指向 nx_t，+188 为 41579。
- 路径实验。保留无路径原现场在字符串读取的首个缺失。用已有构造帧和当前库存执行 A6FA6B0 的命名分支，预期 /dev/ 被去掉，分配字符串长度计入 IO 和 APFS，并由挂载调用方把名称拷入缓存。随后 A7F98D8 应将缓存接入管理器，更新计数和预算。
- PASS_APFS_NX_NAME / PASS_APFS_NX_LINK。原无路径样本停在字符串的首次读取。组合现有构造寄存器与各自库存，有路径输入 /dev/disk0s1 形成 disk0s1，IO/APFS 各增 8。实际执行 49 条挂链、167 条重算并解锁，回到 A7EC318，两个环长 60 / 5648。
- 检查点实验。从返回后原始分配器接到 A7E9C98。预期申请两块独立 4096 字节暂存，检查点扫描首个读取为描述符基址 14676，扫描 60 块后与离线卷对象解析出的槽 3、XID 423 比较。若缺失原始块，先停在实际读取请求。
- PASS_APFS_NX_FIRST / PASS_APFS_NX_SELECT。手写 C 首对象两组分阶段匹配 20600 / 45176 字节。标量选择器在完整环中选槽 3、物理块 14679、XID 423，另有 16 个合成对照。
- PASS_APFS_NX_SCAN_SETUP / RING / SCAN。原调用两块各 4 KiB 分配、第一次读取 14676。离线 21G101 UDIF 单段 892 字节解出完整 60 槽。两容量原执行及 C 各按 8 个缓存窗口读 60 槽、4 次 Fletcher、返回槽 3 和 XID 423，并各释放一个扫描暂存块。
- 继续。预期 A7EC444 之后读取刚选中的 14679 到调用者保留的另一个暂存区，执行严格 NXSB 检查、与块 0 的身份及几何比较，进入容器已占区间登记。比对扫描、独立选择器与读取实际参数。
- PASS_APFS_NX_CHECKPOINT。两组从 A7EC444 的 53 条请求定位物理块 14679。1213 条重读到挂载暂存，1579 条完成严格头检查，再 341 条比对同一容器及环位置，首次登记 [0,1) 的入口是 A770AC0。
- 范围树实验。A770AC0 先验证 [0,1)，nx_t+118 为空时预期由 A7E1C40 用 8 字节键和 16 字节值创建一棵临时树，再走已有缓存分配器。观察模板实际回调、分配对象与树根发布。另将手写 C 的全环选择与卷 OMAP 读取接通。
- PASS_APFS_NX_RANGES。两组先经 60、143、118 条构成创建请求，再到 0x110 大小的树节点区。软件区 679 启用后，节点持有 4096 字节数据页。缓存 +190 由 1024 变成 1025，镜像 next_oid 保持 41579。接下来预期固定长键值格式建根和发布到 nx+118，核对空槽容量和回调结果。
- PASS_APFS_NX_RANGE_ROOT。两回调 52+230 条后空根 flags=7、TOC=576 字节、空闲=3424 字节，177+131 条后 nx_t+118 发布；A7D8530 实参为 0 键与 (0,1) 值。跟原插入及区间检查，预期根页依键排列块 0、数据环、描述符环三条区间。
- PASS_APFS_NX_RANGE_INSERT / PASS_APFS_NX_VOLUME。实际树依次插入超级块、描述符环和数据环。叶表按 (0,1)、(8866,5648)、(14676,60) 排序，余 3352 字节。独立 C 完整 66 次读取与 6 块接口的 APSB 相符。接 A7EA178，预期从先前装入的同一 16 KiB 窗口取 14678，核对五条 40 字节记录并释放临时页。
- PASS_APFS_NX_MAP。14678 的 5 条映射逐条通过，临时页记账归还，进入 A7EA4B0。两次检查点描述符指向相邻的 8866..8874。取同一原始 UDIF 段，看 422/423 是否均能按映射得到匹配对象，比较对象所属事务和校验。旧卷实测发现 422 复用事务 419 的 OMAP，按此修正手写 C 等号。
- PASS_APFS_NX_PREVIOUS / PASS_APFS_NX_EPHEMERAL。旧检查点链为 422 → OMAP 419 → 根叶 419 → 映射键 419 → APSB 419，卷头块 65782。新取两个 Apple 原始压缩段 204848 和 15413 字节，两组映射的 9 个临时对象事务分别为 422 和 423。下一步手写 C 未分裂根叶，逐次对照四张完整 4 KiB 页，特别核对中间插入时仅 TOC 移位。
- PASS_APFS_NX_RANGE_LEAF。独立 C 在每个容量样本上各匹配初始、插入块 0、描述符环、数据环的四张页，共 16384 字节。接 A7EA4B0，预期再次读取 map，按数据环游标依次取得 8870..8874 的对象，在类型回调后按 OID 入桶并交还检查点。
- PASS_APFS_NX_LOAD。两组均按映射读取并发布 8870..8874，再复制 14679 全页。A76D9C0 的 UMULL 在 C 中过早截断乘积，改为相乘前扩宽，空间管理器成功生成 53 个 0x03008000。接 A7EC800，预期按 NXSB +0x98 取得 OID 41576，再按三条队列描述符解析 41578、41577、0，前两条命中已有树对象，第三条保留空值。另用独立 C 从两代映射读取 9 个临时对象。
- PASS_APFS_NX_QUEUES。A8036B0 取得并保留 41576，三次 A8013E4 将 8874、8873、空槽交给上层，两组各执行 573+1492 条，设备读为 0。继续模式 2 处理与释放，预期 A76E12C 后从检查点头 +0xa0 查找块 65539，若转到其它块则排除同一路径。
- PASS_APFS_NX_OMAP / PASS_APFS_NX_EPHEMERAL_C。两组都清掉空间管理器和两个队列对象的标志位 37，取到 65539 的真实设备请求。类型参数为 0x4000000b。手写 C 读回两代映射共 36864 字节。下一步让同一设备窗口提供 65539 和相邻的 65540，依据调用轨迹区分读取 OMAP 与取根叶的时机，观察回收对象及列表能否直接从缓存取回。
- PASS_APFS_NX_OMAP_READ。至 A76E82C 单次读 65539，回收器与列表复用 8870/8871，发起 OID 1026 查询。下一段验证在卷查询中实际读取根叶 65540、取出 65537 映射；当前数据页和引用对象的两个软件分配池都已耗尽，补有限的空闲库存，保留已有对象与计数。
- PASS_APFS_NX_RESOLVE。A76E82C 经 A7FBFBC 实际请求 65540，两组的物理读都落在保留窗口第二页。接 A7F78E4，预期叶搜索将目标地址 65537 写回卷对象 +0x80，输出键事务 423，随后设备读到与独立 C 相同的 APSB 全页。
- PASS_APFS_NX_APSB。两组在 A7F78E4 得到 (1026,423)→65537，实际读回 4096 字节，与独立 C 的 selected-APSB.bin 全页一致。下一步从 A7F6D20 接真实卷构造器入口，把该对象及同一缓存交给原指令和手写 apfs_volume_start_reference，比较锁、五次分配及构造器对外写入。
- PASS_APFS_NX_CONSTRUCT。来自挂载的卷对象直接进入 A7CB8F0，两种容量的构造前段各 2119 条、854 次可见访存，现场计数增量为 2704 字节、22 把互斥锁、13 把读写锁、1 把自旋锁。继续 A7CBD9C，预期按计时器取整到小时并分配 192 字节，按已有软件设备名和卷索引生成 disk0s1s1，构造器返回 0，卷查询获得同一对象。
- PASS_APFS_NX_CONSTRUCT_RETURN。两组 A7F7D58 及 A76E830 均返回 0，+0x21f0 为 disk0s1s1，时钟结构增加 192 字节，后段再建两把互斥锁和一把读写锁。APSB +0x80 给出卷 OMAP 块 65550。下一步取现有 UDIF 本地段，预期只需读取这一页便可检查剩余空卷槽并回到 A7EC820。
- PASS_APFS_NX_VOLUME_MAP。APSB 423 引用 XID 419 的卷 OMAP 块 65550，根块字段 65604。两组均只实际读 65550，检查 13 个空槽后回到 A7EC820，返回值 0。构造器前段相比独立样本少 5 次 8026D7C 的统计指针读取。下一步从已保存现场继续 A7EC854 分支，核对空间管理器给出的物理范围及后续临时对象释放。
- 从 A7EC820 的 mode 2 成功现场继续。预期 A77092C 接收 8872 页给出的两组范围，两次发布均保留原有 3 项；若发生合并，则按实际叶记录修正。跟随 A7ED000 交接，记录两张临时页归还次序与计数。独立 C 并行复原这两次插入及卷构造器尾段。
- PASS_APFS_NX_SPACEMAN。两次插入登记 [14736,16] 和 [14514,162]，相邻记录分别保存，叶剩 3304 字节，空间管理器引用恢复。接 A7ED000，预期打印最大和最佳事务均为 423、槽 3，容器头只读兼容特性为 0 时进入 /chosen 查询。用此前已建树现场或实际固件 DT 验证普通路径，不注入返回值。
- PASS_APFS_NX_STABLE。日志给出最大和最佳事务 423、槽 3。J717AP 的 21G101 固件模板给出 24 个根子节点和 74 个 chosen 属性名，预期 XNU 路径查询选中第二个节点、临时符号归还时轮换 8 个已占槽位。接着检查缓存链、稳定索引及下一事务的参数，若旧头与工作头同时清空则排除双份头部独立维护。
- PASS_APFS_NX_CHOSEN、PASS_APFS_NX_INDICES。模板路径命中及释放、满仓八项换入 depot、缓存 6 个对象及索引 2/4 均由原指令执行。XID 423 原始头保留 2/2/4/5，工作头四个字段归零。下一步从 A80C1FC 的 424 请求建立 232 字节事务，预期非只读路径分配 4 个 144 字节节点与 8 张页，核对返回前后的索引及计数。
- PASS_APFS_NX_TRANSACTION。事务 424 默认 60/5648，返回后改为稳定索引 2/4，实际建 4 个节点、8 个不同缓冲，APFS/I/O 计数增 33576/32768。接 A76A96C，预期 1708544 个块的设备按 1/32 划出 53392 个元数据块并标记第 50 至 52 个分块（从零起），用日志和分块数组一起判断。
- PASS_APFS_NX_METAZONE。A76B120 以字节数右移 34 位，本样本命中固定 512 MiB，修正 1/32 假设。两组均得到 1577472→1643008→1708544，改第 48..52 项，4 个内存槽关联到磁盘页中的记录。下一步 A7CF214 预期主设备创建 134 个 24 字节槽，次设备无分配，回到 A7ED9B0 的空闲空间处理。
- PASS_APFS_NX_SM_TABLE。主设备 134 槽，空闲链 1→133→0，次设备为空。下步跟踪 nx_mount_initiate_free_space_trims 首次同步。离线窗口 65550/8874 的非零长度也能触发输出路径，预期先向 XNU 请求逻辑块 524400、大小 4096、BLK_META=16，并观察是否能复用先前返回 BQ_EMPTY 的头。
- PASS_APFS_NX_SYNC。首次设备同步产生 65550×8=524400，哈希桶 48 未命中。沿 getnewbuf 实际出队，预期复用初次块零读取释放的头，替换 4 KiB 存储，把 XID 419 的页送到 buf_bawrite。检查 invalid hash、空队列、vnode 及实际复制字节。
- PASS_APFS_NX_RECYCLE。原块零缓冲头从 BQ_EMPTY 和 invalhash 同时摘出，接入桶 48、vnode clean list，新分配存储复现整张 OMAP 页。旧 specfs 夹具按未注册的 ioctl 槽 0 分派。接入既有 63 项 vnode 操作序号和内置 specfs 方法表，预期槽 2 进入 nop_bwrite，槽 1 转发 spec_strategy，槽 15 仍进 spec_ioctl。
- PASS_APFS_NX_BWRITE。保存的 XNU 两份 ordinal 表均给出 strategy=1、bwrite=2、ioctl=15。KC 内置 specfs 第三个向量有 36 项。几何 ioctl 仍能分派并返回；写回进入 spec_strategy，v_numoutput 从 0 到 1。沿原 I/O 记账、设备属性查询走到 bdevsw，预期共用 major=1 的同一设备表，不注入请求完成。
- PASS_APFS_NX_SPEC。KC 元类构造器表明旧父对象为 IOResources，其上依次是 IOService、IORegistryEntry、OSObject。两次 ioctl 均返回 0，SSD 及 mask 输出均为 0。spec_strategy 实际转到 A15D1E0。按公开 IOStorageFamily 的 dkreadwrite 计算，预期块 524400 乘 512 为 268492800，长度 4096，构造单段输出描述符前需读取 kernel_task。
- PASS_APFS_NX_DK。dkreadwrite 从缓冲头算出长度 4096 和媒体内偏移 268492800，方向 2。独立接 task_init 的 80590DC 起普通分配段。预期 __data 内 proc 大小 0x740 与 task 0x660 合成 0xDA0；用已有保留区默认现场走 zone_create_ext，再供给一个可分配槽，检查原指令是否在 8059160 写入 kernel_task，是否仍需外部映射。
- PASS_APFS_NX_TASK。两组原分配都产生 proc=0x740、task=0x660、zone 24 的 3488 字节对象。两条独立现场分别停在 task_create_internal 和描述符工厂。沿前者检查 task+0x10 初值，补上 init_task_ledgers 的普通账本模板，再比较原指令的条目、扩容、索引和实例化结果。预期创建同名 zone，若实际不走 zone 分配则排除该路径。
- PASS_APFS_NX_LEDGER_TEMPLATE。从 16 份 SFI 原始登记和 1 项容量开始，原代码增长到 64 槽，产生 62 项、2048 字节、3 个回调。用上述真实请求 2072 接原 zone_create_ext，预期 task_create_internal 先写引用计数，再创建账本，逐字节与手写 C 核对。
- PASS_APFS_NX_LEDGER / REFERENCE。实际申请到 2072 字节，两个独立配置的 KC 与转写 C 各一份，都与手写 C 完整一致。公开源码和 21G93 的静态提取也对齐所有 62 项。将 CPU 监控策略留下的完整寄存器、栈和 max_mem 来源接到合并分配入口，检验是否仍得到相同 zone、3488 字节合并对象及 kernel_task。
- PASS_APFS_NX_TASK_JOIN。带回策略现场原 SP=857ED0、通用及向量寄存器、栈、策略字段后，与分段执行的 3488 字节对象、224 字节分配区及统计和 6 个全局槽相同。以账本返回帧的保留参数独立执行 task.c 的 ledger 发布及 pmap_create_options 普通入口，预期无父任务、64 位、账本引用 1→2、保留区 14 创建 192 字节对象。与计数器、机器任务字段的前序分别留现场。
- PASS_APFS_NX_PMAP_PREFIX。保留区 14 的 zone 由原 pmap_init 片段创建，192 字节 pmap 和 task 分别通过 +28、+308 引用同一 ledger，引用 1→2。接已有 pmap-bootstrap-asid 的 2048 标识符软件配置，预期原分配使用首个可用编号 1，释放锁并转到页分配，校验实际变更的位图与引用。
- PASS_APFS_NX_ASID。继承线程的抢占计数为 3，首次分配 ASID 1，锁内 4，退出恢复 3。启动阶段 16 的页请求原返回 6，可抢占对照另停 DAIF 读取。按 pmap.c:2434–2468，预期错误分支回收 ASID、清空 192 字节 pmap、退回分配区并将 ledger 引用减回 1。
- 首次 pmap 回收在 8088414 发现软件库存使用页首，和 z_elem_offs 冲突。按 zone 24/38/14 实际写入的 0x560/0x698/0x40 修正首槽并串行重跑每条受影响链。另设可抢占输入的 DAIF 两个对照，预期屏蔽中断返回 6，允许中断时按此前真实释放的单页队列拿到一页并进入物理页查询。
- PASS_APFS_NX_PMAP_UNWIND / PAGE_GRAB。修正库存后原释放路径归还 1 个 ASID、清空并退回 pmap、账本引用 2→1。可抢占且开中断时，旧单页队列 qstate 3→4、空闲数 1→0。现在把已构造的真实 counter_alloc 产物作为 pmap 分段的上游，预期失败分支继续正常释放 8 字节计数器、2072 字节账本，返回 task_init 时为 6。
- PASS_APFS_NX_TASK_FAILURE。计数器处于活跃分配状态时，pmap 从永久页再申请 32 字节统计区。失败后计数器、账本均回收并返回 6，模板引用降到 1。用保留的 21G101 KC 直接执行账本模板，已得到 62 项。继续按两种配置回放从 bwrite 到 task 和 mapper 的实际 21G93 分段输入，仅当指令字、执行顺序、寄存器、内存、访问及停止原因均相同时确认跨构建可复现。
- PASS_APFS_NX_BUILD_BINDING。21G101 直接重放 16 段、两组各 71 片，4976 个不同地址、34984 条原指令及 20010 次访问一致。独立模板与空队列唤醒双构建也一致。按 21G93 本地归档缺键投影，原锁与空队列唤醒已跑回 866E92C。实际启动策略待接，描述符等 task+28。
- 旧 VFS 归档 own-vfs-kmem-init-real-kernel-map-publication.json.gz 停在 8733F0C，保留全局 kernel_map、map+34=14。按 task_init 最后赋值块独立投影到已分配 task 的 +28，再接回原描述符，预期 4 KiB 区间算作 1 个 16 KiB 页，并进入保留数据分配。实际初始化返回、临时映射释放前置仍分开。
- PASS_APFS_NX_MAP_RANGE / MAP_RANGE_REFERENCE / DESCRIPTOR_FINISH。两组都算出 48+8+2×40=136，分配完成后实占 48，工厂原路返回 A15CEF4。接入原 prepare 和 wireVirtual，预期方向 2 的单页写回按布局区分静态翻译和动态 UPL 请求。若 vm_tag_bt 或映射缺运行态先保留缺口，禁止用调用结果补齐。
- PASS_APFS_NX_DESCRIPTOR_CLASSIFY。原线程缺 kernel_stack，独立保存栈且当前帧在栈外时 vm_tag_bt 返回 0，IOKit 选择 tag 3。既有 arm-vm-layout 把原 VA 放在静态区，预期走物理查询；另以同一归档第一行 VA 作为软件缓冲，从 dkreadwrite 的 buf_dataptr 之前重新执行，预期进入动态 UPL 请求。
- PASS_APFS_NX_WIRE_LAYOUT。原缓冲到 814519C，动态对照从 A15CD90 经工厂和 prepare 到 80FB0A4，4096 字节、1 个外部页槽、0x1401。先投影已发布空映射的锁和树根，应出现 KERN_FAILURE、kIOReturnCannotWire 及长度回滚；再用明确单页驻留输入对照成功路径。
- PASS_APFS_NX_UPL_MISS。空树的读者数 0→1→0，线程计数 1→2→1，原 UPL 返回 5，prepare 返回 0xe00002de，MixedData 使用长度 56→48。沿用 acquisition_check.py 的单页驻留对象类型，以本次 0x1401 外部页表和 4096 字节请求为判据，验证 map 原查找和锁、对象引用、原 IOPL 参数；不借用旧 0x441 请求的结果。
- PASS_APFS_NX_UPL_RESIDENT / IOPL。单页驻留映射把对象引用 7→8，进入外部列表分支，实际分配 528 字节工作区、UPL 和位图，原始长度 4096。继续核对页号、所有权、工作区回收、描述符 prepare 及磁盘调用方是否把同一描述符和偏移交到媒体写入入口。
- PASS_APFS_NX_IOPL_RETURN / WIRE_REFERENCE / UPL_MAP_REFERENCE。已用同一软件 row 的 VA 和首 PPN 0xc10000 替换原 fixture 编号。两组 528 字节工作区清零归还，UPL 页号、位图、活动计数、只读准备、96 字节 MixedData 和 A158FA8 写入入参对齐。继续保存未提供 IOMedia+0xB0 的原始停止，分别执行首次初始化零值及显式打开模式，前者应回调 NotOpen，后者应向 provider 查询。
- PASS_APFS_NX_MEDIA_WRITE。IOMedia 初始零值经回调送回 NotOpen、0 字节并调用 complete。已打开投影经 getProvider 到 86021E0，缺 registry+10 代数。沿零字节完成回调核对 commit、撤销 busy、位图和 header 归还、首次 descriptorID 分配，目标原 LR A160208。
- PASS_APFS_NX_IOPL_COMPLETE。NotOpen 携带 0 字节，调用 complete(0) 后走 upl_commit，页 busy 与对象 activity 1→0，头、位图和两个工作上下文均回收到各自库存。下一步检查描述符、MixedData、Reserved 和数据区是否实际归还，并保留 IOLog 调用及其后 errno 转换条件。
- PASS_APFS_NX_DESCRIPTOR_RELEASE。IOLog 返回后 EACCES、残量 4096，到 buf_biodone。继续实跑发现原对照按字节平移后没有 zone 归属。改从 BQ_EMPTY 接挂后的 allocbuf 入口投放归档 VA 对应的空闲槽，重走 KC 分配、复制、specfs 和描述符到回收，要求回调删去 65550 且原槽经分配器归还。
- PASS_APFS_NX_DYNAMIC_BUFFER / WIRE_REFERENCE / UPL_MAP_REFERENCE / IOPL_REFERENCE。两个档位均从 allocbuf 拿到软件行首地址，复制出的 4096 字节与静态分支一致，前述冷、热结果保持。第二个窗口若能直接复用回收数据和缓冲头，第二次分配应取首轮归还槽、清除旧 errno，提交物理块 8874 后进入 DKIOCSYNCHRONIZE。对照 8874.block 全部字节，单独核对事务层的最终同步返回码。
- PASS_APFS_NX_BIODONE / SECOND_WINDOW / COMPLETE_REFERENCE。两组内存配置的第二窗直接复用 655 号区归还的 4096 字节及 BQ_EMPTY 头，ID 2，累计分配和归还各 12288。异步返回 0，DKIOCSYNCHRONIZE 返回 13。下一步从事务 424 的 0xC 标志追到冻结失败的清理及挂载后继，用原等待表缺值和无人等待的独立条件分开记录。
- PASS_APFS_NX_FREEZE_RETURN。同步返回 13，事务 424 标志 12→8→0，首次缺 global_waitqs。显式空表配置返回 KERN_NOT_WAITING (48)，APFS 记录 nx_mount_initiate_free_space_trims:929，返回 A7ED9B4。继续验证缓存回收器和列表、56 字节整理状态、卷 1026 复查、两个临时头归还及 nx_mount 返回槽；保留原先组件测试的 LR 边界。
- PASS_APFS_NX_MOUNT_RETURN / BIODONE_REFERENCE / DESCRIPTOR_BINDING。8870、8871、65537 三页与归档全等。nx_mount 在两档下都写出 K+1D59C000，返回 0 至测试哨兵，APFS 记账 −8136。两版同输入 262 段、10017 个指令地址、130938 条执行指令和 100248 次有序访问匹配。独立 C 回调模型 28 个检查点共比较 20450724 字节。
- 从 nx_mount 的真实输出槽接独立 apfs_vfsop_mount 调用段。用软件参数 mode=2 经过跳表选择 W26，假设按设备查容器返回已发布 NX 和卷槽 0。预期 BL A780BAC 调入 apfs_mount，首次成功返回缓存卷，紧接着的独立重入因已有时间戳而返回 EBUSY，原成功调用方应从设备 vnode 取得同一个 dev_t。日历初始缺失与沿用 24 MHz、零历元的对照分开保存。
- PASS_APFS_NX_VOLUME_ENTER。vm、8g 首次返回 0，紧接着重调返回 16，引用净增仅首次的 1。vnode_specrdev 发布 0x01000000。接下来保存原上下文缺 kernproc 和 p_name 的停点，用 task_init 已发布进程单独执行 bsd_init 名称及引用初始化，在进程 0 配置中验证父进程查找的引用收支、卷名日志和 IOMedia 查询。
- PASS_APFS_NX_VOLUME_LOG。两档从 task_init 的进程槽，经两段 bsd_init 取得 kernel_task 和 0x140；父进程引用 0x140→0x240→0x140，日志给出磁盘与卷名。首次 IOMedia 匹配返回空。把原先参数字段升级为真实 VFS 入口栈、324 字节分配和显式 mode 2 软件内容。预期第二次查询在空注册表仍失败，错误 1 清理卷锁、容器计数和参数记账；保留未添库存时的原始停点。
- PASS_APFS_NX_VOLUME_ENTER_REFERENCE / VOLUME_UNWIND。入口改用真实栈及 zone 648 的 384 字节槽。两档再次走到 apfs_mount=0、重调 16，独立 C 20 份状态相同。第二次查找的原库存先缺 8089118 的运行值；给 zone 631 四个 32 字节槽后仍无匹配，资格检查返回 1。卷标志 0x20→0x800，挂载计数 1→0，槽清零并归还，记账 0x24B18→0x249D4。继续在原错误帧执行 A7C84D8，跟到卷/容器释放或第一个实际缺失的运行字段。
- PASS_APFS_NX_VOLUME_UNWIND_REFERENCE / VOLUME_RELEASE / VOLUME_VFS_RETURN。独立 C 对齐 36 个撤销阶段样本。清理同步 0xe00002cd→13，空队列唤醒 48，卷标志余 0x200、时间戳及 dev_t 归零。原词按 NXSB UUID 查 AppleAPFSContainer 后归还 OSString，卷引用字 0x14000000000→0x4000000000。A72E7AC 四次 IOLockAlloc 初始化空表，/dev/disk0s1 退出空表分支，VFS 栈恢复 X19–X30、SP，最终 X0=1 到组件保存的 LR。
- PASS_APFS_NX_VOLUME_BINDING。两版同输入新回放每档 92 段，共 184 段、6851 个指令地址、176554 条执行指令和 81736 次有序访问，包含未补输入的停点。
- 追溯先前作为入口条件的卷槽 0。取模式分派后已缓存的卷名，显式构造挂载来源 /dev/disk0s1s1，运行 A780830→A7822AC→A7836DC。应有 A7837E8 的实际 4 字节写入，容器路径 /dev/disk0s1、槽 0。再将后缀换成 12，预期槽 11，以区别于栈上的初始零。
- PASS_APFS_NX_VOLUME_PATH。按缓存卷的设备名组装 statfs 来源，A7837E8 真实写出槽 0，多位数对照写出 11。继续从 A71C278 的空表分支恢复注册项、vnode_open 框架和回调。假设采用已经持有的普通 vnode，预期 vnode_get 的一次 I/O 引用由 A71CF40 成对归还，A7831C0 对槽 0 通过，再由 A71CFBC 发布之前取得的容器。
- PASS_APFS_NX_VOLUME_REGISTER / VOLUME_LOOKUP / LOOKUP_BINDING。目标代码创建 96 字节设备表项并进入 vnode_open。显式给出已持有的同一 vnode 作为 vn_open 结果，vnode_get/put 的 I/O 计数 0→1→0。独立 nx_mount 输出接回 A71C95C，A7831C0 回调返回 0，注册状态 0x40000000→0x06000001。A780864 真实拿回同一容器，进入 apfs_mount 的参数和 SP、LR 均对齐。两版重放 68 段、3547 个指令地址、21278 条动态指令、10428 次有序访问。新分支的设备表非空，继续检查失败退回时最后一份列表引用的去向。
- PASS_APFS_NX_VOLUME_REGISTERED / REGISTERED_BINDING。保留设备表项后，卷引用退回，最后一次释放将 0x06000001 改写为 0x46000000。关机状态的两次缺读各保留现场，普通运行条件 0/0 进入 nx_unmount，尚带 SI_MOUNTEDON。两版各档 50 段，共 6394 个指令地址、158622 条指令、74480 次访问。继续跟踪先前分配的事务 424，预期 4 个节点及 8 个 4 KiB 缓冲区全部归还，按槽地址与两个计数器分别判定。
- PASS_APFS_NX_VOLUME_DETACH / DETACH_BINDING。两档软件设备的 8 个缓冲区全部清零、4 个节点及管理器归还，含整理对象合计 33632 字节。回收树、两个 16 KiB 设备缓冲区、设备名和句柄后累计 72160 字节。两版 26 段、1596 个指令地址、21644 条指令和 154372 次访问完全一致。接着检查尾调用 A7F1064 的缓存清理。两档哈希表大小不同，预期按各档实际顺序拆除，首次向 zc_magazine_zone 取运行时指针时保留缺读。
- 首次清缓存时标量 C 在 A7F110C 第二个 64 位计数多出 524288。A7F1108 是双通道 SUB，改为分别计算两路；另补 LDCLR。两档计数器均退到零，原库存至 80887C4 需要启动期 zc_magazine_zone。以同一 4 KiB 槽组和一个额外的空组测试 XNU recirculation。预计原组进入全局回收队列，容器、缓存归还后返回 A71BDEC。沿途发现旧 vn_open 输入缺少写引用，原 vnode_rele_ext 进入写计数诊断；改为从零引用运行 vnode_get 及 vnode_ref_ext(0x13)，从打开起重放相关段。
- PASS_APFS_NX_LOOKUP_BINDING（加入打开引用后）。70 段、3609 个指令地址、21452 条指令、10520 次访问。使用及写引用均由原函数生成，I/O 引用 0→1→0。下游 registered、detach 原计数保持，drain 对齐 30 段、1503 个指令地址、58596 条指令、157335 次访问。两档的 OMAP 释放均包括两个对象。
- PASS_APFS_NX_VOLUME_RECIRCULATE / RECIRCULATE_BINDING。供给一个空组后，原分配器把满组的八个地址放入回收队列。两档均归还 spaceman、容器、辅助数组、对象缓存，A71BDEC 拿回控制，清设备标志，再取一份 I/O 引用进入 vnode_close。两版 26 段、1433 个指令地址、18439 条指令、79869 次访问。继续追到 IOMedia 实际需要的客户端。另以两个 d_close 返回输入区分原始挂载错误与关闭错误。
- PASS_APFS_NX_VOLUME_CLOSE / CLOSE_BINDING。specfs 初始化槽 9/41；公开的块设备打开成功尾段生成 si_opencount=1，最后关闭和实际表项分派到 A15AA54。IOMedia 初始化片段创建两把锁，原指令到 A15AC44，软件 minor 0 未提供 BSD 客户端。两档各给 d_close=0、6 时 vnode_close 分别返回 0、6，释放登记项并回到 VFS 组件哨兵，均保留资格错误 1。两版 56 段、2073 个指令地址、58200 条指令、29374 次访问一致。

## 2026-12-31　XNU 文件 I/O 与挂载返回的原始语义

- 假设。由已保存的入口和明确的外部条件可以独立推导打开时的各类引用、零字节写入的完成参数、设备关闭次序以及外层挂载错误。若关盘返回 0 和 6 的两组中存在任一组改写先前的挂载错误，或登记项回收、计数、返回现场与实录不符，即排除该模型。对照已有两种内存配置下的原指令与逐指令 C 记录，驱动停点与条件返回分开。

- PASS_APFS_NX_VNODE_OPEN_REFERENCE / SPEC_CLOSE_REFERENCE / MOUNT_ERROR_REFERENCE。交换文件调用点和公开 XNU 确认 81A50D4 对应 vnode_getwithref。独立打开模型四组对齐 572 次有序访问。256 字节 vnode 和 32 字节 specinfo 接入留存容器栈，清占用后 v_references 1→2，取回 I/O 引用。无驱动返回时停止。给定 0 或 6，vnode_close 原样返回，外层始终返回先前错误 1。归还 96 字节，表头空，计数 2→1，统计字 432→336。交接与返回共对齐 940 次选定访问，详见 apfs_vnode_prepare.md 末节。
- PASS_APFS_NX_MEDIA_BIODONE_HANDOFF。未打开写入先取 b_bufsize 写残量，再分别由 21G93 和 21G101 内核求得 errno 13。每次均将独立生成的 336 字节缓冲头及原始 4096 字节数据传给 biodone，四组七节点持久态对齐，异步提交仍返回 0，后续停在块 8874 分发。其他运行态来自错误写入前的日志返回现场。

## 2026-12-31　BSD 媒体身份、打开请求与 IOKit 匹配

- 假设。正常登记把客户端、媒体、块大小写入同一条设备记录，随后 BSD 打开请求与媒体侧公布的访问值可能不同。用固定版本 IOStorageFamily、两份内核和原有正常请求记录对照。若记录布局、字段来源、访问次序或请求转换与实录相冲突，保留差异并停止跨层交接。客户端、服务发布和下游真实返回需各自独立的来源。

- 结果。21G93、21G101 各用 vm／8g、target／C 四组输入。单次 180 条登记指令，23 次拆分后的有序写入与 80 字节终态均一致。独立首桶有 64 槽；旧几何样本只给一槽，去掉四个对象标识后其余 48 字节一致。两端设备号同为 1/0，类目录 0/48，资格错误 1。打开模式 0x13 导出请求 7，媒体聚合 7，向下级别 3。独立新 IOService 的代数 0、缓存空，旧 IOMedia 缺读保持原样。
- 接续假设。若媒体拒绝首次打开，BSD 撤销临时计数，specfs 不应增加打开次数。若明确提供首开成功与末次关闭的下游结果，登记、打开、关闭可用同一条独立记录交接。把 C 产物传给下一层，逐项对照原分支、对象和返回值；任何不一致都在该层停止。

- 结果。`apfs_nx_media_lifecycle_check.py` 在两版内核四组输入均通过。条件拒绝使 dkopen 返回 16 并完整恢复记录，spec_open 仍持有一份 I/O 引用，未增加计数。给定同意和最后关闭完成时，XNU 与 BSD 次数均 0 → 1 → 0，设备记录恢复，媒体留下待重新登记标志，VFS 保留资格错误 1。`apfs_nx_vnode_decline_reference_check.py` 单独给定 vn_open=16，每组 53 次访问吻合，依次归还 464B、清空输出、归还 416B，返回 16。原始设备发布、真实 provider 和 vn_open 中间路径仍缺。

- 内核接续假设。普通块设备 `VNOP_OPEN` 收到 `EBUSY` 之后应清除 `ni_vp` 并归还查找取得的引用。用失败分支生成的真实计数、两份内核的常规返回片段和同一份包装层分配记录交接。若再试、清理次序、引用来源或回收分支与假设不同，就保留该层边界。

- 结果。`apfs_nx_open_failure_check.py` 以两版内核的操作序号与表重建 VNOP_OPEN 选择，四组条件链从 provider 拒绝传到组件返回。`dkopen` 产生 16，`spec_open` 释放设备锁，`vn_open_auth` 清空路径结果，`vnode_put` 归还最后一份 I/O 引用。保留回收级别缺读，单独交接已存四字节值 0 后解锁，无重试。APFS 先归还 96B 临时项，停在诊断前；给定诊断完成再扣 324B、归还 384B，返回 16 至 A708EEC。原生 VFS 调用方尚无可交接的帧。
