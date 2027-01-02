|---|---|---|
| CVE-2024-44252 | MobileBackup；恶意备份恢复可修改受保护系统文件 | iOS／iPadOS 17.7.1、18.1；不是 IOMFB 内核问题 |
| CVE-2024-44296 | WebKit；恶意网页的 CSP 未被正确执行 | 17.7.1、18.1；不是 CoreMedia／内核漏洞 |
| CVE-2024-44258 | ManagedConfiguration；恶意备份恢复、受保护文件修改与符号链接处理 | 17.7.1、18.1；不据此宣称通用任意读或公开 LPE PoC |
| CVE-2025-24200 | Accessibility；物理攻击可关闭锁定设备 USB Restricted Mode | 当前 CNA 含 15.8.4、16.7.11、18.3.1 及 iPadOS 17.7.5；不是远程无条件内核执行 |
| CVE-2025-43300 | ImageIO；恶意图像触发越界写 | 当前 CNA 含 15.8.5、16.7.12、18.6.2、iPadOS 17.7.10 及 macOS 修补分支；不是仅凭组件名证明 M4 可利用 |

前三项一手对应见 [44252 CNA](https://cveawg.mitre.org/api/cve/CVE-2024-44252)、[44296 CNA](https://cveawg.mitre.org/api/cve/CVE-2024-44296)、[44258 CNA](https://cveawg.mitre.org/api/cve/CVE-2024-44258)，及 Apple [17.7.1 通告](https://support.apple.com/en-us/121567)、[18.1 通告](https://support.apple.com/en-us/121563)。这些内容不能拼成一条未经证明的内核攻击链。

后两项 Apple 有已知被利用相关声明，仍需按通告措辞保留攻击范围；CISA KEV 实际记录日期分别为 2025-02-12、2025-08-21。KEV 收录证明其被列入已利用漏洞目录，不证明任一用户设备已经被攻击。[24200 CNA](https://cveawg.mitre.org/api/cve/CVE-2025-24200)、[Apple 122174](https://support.apple.com/en-us/122174)、[Apple 122173](https://support.apple.com/en-us/122173)、[43300 CNA](https://cveawg.mitre.org/api/cve/CVE-2025-43300)、[Apple 124925](https://support.apple.com/en-us/124925)、[Apple 124926](https://support.apple.com/en-us/124926)、[CISA KEV 原始 feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

“某数据库查到四十多项”只能说明该次查询返回数量，不能证明清单完整、每项针对目标、每项可利用或每项都是内核问题。正确整理过程是先核对 CNA／厂商归属，再记录受影响分支、修补节点和前提，最后才讨论具体目标。这里没有提供利用或复现步骤。

## 9. 实际阅读账目：监控器与架构

“已读”指同任务研究者读取正文或所列章节，本文复用有效回报，不暗示外链、PDF 和视频也全部已读。

**Adam Taguirov：Apple internals #9: SPTM, TXM and memory tagging。已读正文。** 2026-07-25，HTTP403 后由正常浏览器读取；实际目标 Mac14,9／M2 Pro、macOS26.4.1／25E253。大小、selector、地址、段组织及迁移经验不能移植为 M4／17.6.1 参数。[原文](https://sigreturn.com/blog/sptm-txm-memory-tagging/)

**DFFenders：SPTM - The Last Bits。已读正文。** 2025-11-19，Dataflow Forensics／Jonathan Levin，不是 DarkNavy；涉及 iOS26 和 KDK_26.2_25C5031i／kernel.development.t8142。15事件／23状态属于晚期版本，不能填入17.6.1模型。SDK原始头文件未独立取得；matchers仅确认链接，未下载执行，约百个模式与固定地址没有目标可移植性证明。[正文](https://df-f.com/blog/sptm4)、[未下载的模式文件](https://www.df-f.com/s/sptm.matchers)

**Steffin／Classen：Modern iOS Security Features — A Deep Dive into SPTM, TXM, and Exclaves。复用已读固定v1。** 2025-10-10预印本，基于硕士论文，未核实同行评审。主要静态目标iPhone16／18.4，动态SRD／18.5；M4 iPad／17.5.1仅初期Console日志。alphaxiv为发现镜像，未独立读镜像正文；证据使用原始论文。[固定v1](https://arxiv.org/abs/2510.09272v1)、[全文](https://arxiv.org/html/2510.09272v1)

**DFFenders前三篇。复用相关正文阅读。** 首篇为2023-08-08、iPhone15,3／17.0beta；Round2为2023-11-27、17.1.1，修正早期subsystem编号解释，设备／芯片文字内部不一致，不据此建立芯片映射；第三篇2025-02-12连接XNU与iPhone17,1／18.0二进制。历史修订须一起保留，不把早期猜测当规格。[首篇](https://www.df-f.com/blog/ios17)、[Round2](https://www.df-f.com/blog/ios-17round2)、[第三篇](https://www.df-f.com/blog/sptm3)

**Asahi。已读文档首页、M1支持矩阵、设备列表、加速器概览和平台引言相关启动／固件／存储章节。** Linux支持不等于私有源码覆盖，Mac列表不是iPad支持证明；ABI不稳定与OS配套固件经验不能变成所有MMIO模块完全一致，Mac1TR也不是iPad授权流程。AGX、AOP、ANE、AVE、AVD、DCP、PMP、SEP分别承担不同任务，部分名称仍带探索限定，不能去掉限定称为官方规格。[首页](https://asahilinux.org/docs/)、[M1](https://asahilinux.org/docs/platform/feature-support/m1/)、[设备](https://asahilinux.org/docs/hw/devices/device-list/)、[加速器](https://asahilinux.org/docs/hw/soc/accelerators/)、[平台引言](https://asahilinux.org/docs/platform/introduction/)

M4=T8132、M4Pro／Max=T604x是分类线索，不是板级拓扑证明；旧M1SPRR／GXF原始文章只作历史背景。[M4文档](https://github.com/AsahiLinux/docs/blob/main/docs/platform/feature-support/m4.md)、[Sven Peter原文](https://blog.svenpeter.dev/posts/m1_sprr_gxf/)

**Apple：Towards the next generation of XNU memory safety: kalloc_type。已读相关正文。** 2022-10-27，讨论iOS14–16的zone sequestering、数据分离、类型分桶，不是Exclaves论文，也不是每类型独占zone或完整防护保证。SPTM4链接的Exclaves文章来自第三方RandomAugustine，本轮仅确认链接，未读正文，不能称Apple官方文章。[Apple原文](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)、[仅链接确认的第三方文章](https://randomaugustine.medium.com/on-apple-exclaves-d683a2c37194)

Apple当前完整性指南含晚于目标的架构信息；SEP指南解释UID／GID及密钥边界。AP内核控制、SEP代码执行和硬件密钥提取是不同命题，不能用一项替代其余。[操作系统完整性](https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web)、[Secure Enclave](https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web)

## 10. IOMFB、会议与百科阅读账目

**AFINE案例：已读正文、反编译及补丁讨论。** Karol Mazurek，2025-04-22，macOS15.3.2／kernel.release.t6000；作者称15.4静默修补、无CVE、DoS，根因与补丁位置部分推测。selector5不是历史30807或30883，更不是M4／17.6.1 LPE证明。[AFINE](https://afine.com/case-study-iomobileframebuffer-null-pointer-dereference)

**30807：已读HackTricks摘要及原作者。** 历史selector83越界指针读取与entitlement条件，示例iPhoneX／14.4.1、14.6；不证明现代目标适用。[摘要](https://hacktricks.wiki/en/binary-exploitation/ios-exploiting/CVE-2021-30807-IOMobileFrameBuffer.html)、[原始研究](https://saaramar.github.io/IOMobileFrameBuffer_LPE_POC/)

**30883：已读Hawaii摘要及原作者。** 摘要作者FrankWood，日期有11-22和括注10-22冲突；问题修补于15.0.2，不是30807。原始研究为selector78整数溢出，不是完整利用；Pegasus联系带推测性质。[摘要](https://westoahu.hawaii.edu/cyber/vulnerability-research/vulnerabilities-weekly-summaries/apple-io-mobile-frame-buffer-vulnerability/)、[原始研究](https://saaramar.github.io/IOMFB_integer_overflow_poc/)

**BlackHat webcast：ACCESS_FAILED。** HTTP403及正常浏览器Cloudflare阻挡，正文未读，不能确认Habemus Securitas题目、作者、日期和内容；历史SEP会议PDF也未读，不当作M4规格。[指定页面](https://blackhat.com/html/webcast/08272026.html)

**OBTSv8：已读官方talks.json摘要。** JonathanLevin真实题目Make XNU ~~GREAT~~ Little Again，涉及KTRR／APRR／PPL／SPRR／GXF／SPTM／TXM／Exclaves／Conclaves／TPRO／XNU-AMFI；视频与PDF仅确认链接，未观看／读幻灯片。[官方摘要](https://objectivebythesea.org/v8/talks.json)、[仅确认的视频](https://youtu.be/JNHfU2hnlFA)

### Wiki固定revision账目

HTML受阻后通过公开API实际读取以下revision，未使用、验证或重现页面公开列出的固件密钥值；社区索引须追溯原始证据。

|页面／oldid|实际读取范围与限制|
|---|---|
|M4／349204|已读，产品／芯片导航|
|11英寸／313917；13英寸／313916|已读，产品索引，不代替官方身份|
|Keys DawnG21G101／336656；21G93／336652|已读SEP路径及Apple链接，页面公开列出的固件密钥值未使用／未验证／未重现|
|IMG4 File Format／173691|已读IM4P／IM4M／IM4R／DER区别，不证明签名有效|
|SPTM／352341|已读，含macOS27.2KDK／iOS27且缺外引，不作17.6.1ABI|
|Kernelcache／352206|已读，旧例不作现代完整符号证明|
|SEP／291922|页面已读，所链2016PDF未读|
|PUAF／352342|已读，仅符号线索|
|Firmware／351712|已读，仅组织背景|
|Firmware/iPad/17.x／335180|PARTIAL，仅字段搜索，不称全文已读|
|TXM／TrustedExecutionMonitor|API页面缺失，未读正文|

固定入口：[M4](https://theapplewiki.com/index.php?title=M4&oldid=349204)、[IMG4格式](https://theapplewiki.com/index.php?title=IMG4_File_Format&oldid=173691)、[SPTM](https://theapplewiki.com/index.php?title=Secure_Page_Table_Monitor&oldid=352341)、[Kernelcache](https://theapplewiki.com/index.php?title=Kernelcache&oldid=352206)、[SEP](https://theapplewiki.com/index.php?title=Secure_Enclave_Processor&oldid=291922)、[PUAF](https://theapplewiki.com/index.php?title=Physical_Use_After_Free&oldid=352342)、[Firmware](https://theapplewiki.com/index.php?title=Firmware&oldid=351712)、[iPad17.x](https://theapplewiki.com/index.php?title=Firmware/iPad/17.x&oldid=335180)。其余保留revision编号，不猜规范标题URL。

## 11. 二级数据库、媒体与工具补充

CybersecurityHelp指定页面HTTP200、已读正文但分页仅前20行。当前标题43漏洞／3public exploits／4KEV，页脚1–20／43；只能写该站当前列43项，不能称已核完全部或全部适用M4。[指定数据库](https://www.cybersecurity-help.cz/vdb/soft/apple/apple_ios/17.6.1%2021G101/)

Forbes指定文章HTTP403、ACCESS_FAILED，正文未读，不从标题推内容。[用户提供的 alphaxiv 镜像](https://www.alphaxiv.org/abs/2510.09272)正文未独立读取；原始 arXiv 固定 v1 已有有效阅读证据。[Forbes指定文章](https://www.forbes.com/sites/kateoflahertyuk/2024/08/07/ios-1761-apple-poised-to-issue-surprise-new-iphone-update/)

官方工具当前master的kernel_dec.go已读，用法为 `ipsw kernel dec <kernelcache> -o <output>`，这是本地解压，与IPSW成员提取、KEXT导出、符号化分开。工具未安装／执行，默认分支用法是本次读取时事实，不是固定实现审计。[kernel_dec.go](https://github.com/blacktop/ipsw/blob/master/cmd/ipsw/cmd/kernel/kernel_dec.go)

R56 的[实际独立报告](reconstruction/firmware-runtime/verification/sep-ap-reply-r56/REPORT.md)复用作者 12 项并新增一个 fresh normal case；[实现／调用说明](reconstruction/firmware-runtime/sep-ap-reply-r56/README.md)及[API](reconstruction/firmware-runtime/sep-ap-reply-r56/api.py)记录有限输入与证据写入入口，本次未运行。callback x0=0x30 与 engine error=0 不混同；10 个 STOP 不是正常成功返回。

## 12. 实现交接与下一项未知

目前已有目标内核、十二个固件成员及局部可运行重建。后续应针对一条最薄弱关联补证：候选函数边界、外部调用语义或bundle内部格式，分别绑定文件摘要、偏移／地址、命名依据和版本。公开包装器不能替代monitor；诊断字符串不能替代真实入口；文件存在不能替代运行激活。

SPTM／TXM已有实际ARM64e对象，可继续有界恢复局部控制流；SEP和AP启动payload仍不透明，不能虚构解密结果；DCP／Exclave已有bundle，但完整模块和消息ABI尚未重建。VM原型能复核调用、错误和清理，但真实VM生产者、调度、DMA与目标逐指令等价仍在边界外。研究版本不同，不应把现代Mac地址表直接写成历史iPad实现。

本文编写阶段未执行新测试、下载载荷或访问设备；页面公开列出的固件密钥值未使用、未验证、未重现。相关运行检查以原执行者记录为准，不因文档整合重复运行。当前成果是可复核的实物、局部实现和阅读账目，不是完整系统实现完成。















