# M4 iPad Pro／iPadOS 17.6.1：实际固件、内核重建与来源核对

> **当前覆盖说明（2026-12-05，目标 ACTIVE／未完成）：** 以[系统代码恢复索引的当前结论](reconstruction/README.zh-CN.md#当前结论覆盖说明2026-12-05)为准。旧 R39／R41／R42／R65／R48 的 RETAB 错误及旧 R67 继承问题使这些旧版本的广义 ISA 忠实接受结论暂停，历史有限条件观察保留。R48a2 剩余 case 待完成，未冻结；R41a2／R65a2／R67a2 获[有限独立 PASS](reconstruction/monitors/verification/sptm-parents-a2-20261205/REPORT.md)，修正 provider 后仍保留 selector `+0x438=0`／`94a44` diagnostic，`normal_response_ready=false`；新 R39a2／R42a2 也获[有限独立 PASS](reconstruction/monitors/verification/sptm-remaining-a2-20261205/evidence-repair/REPORT-evidence-repair.md)，212 项 fresh 闭包与受监督 exit0 成立；旧受影响版本及 R42 作者历史 exit1 保留。修正 R52 parser a2 获有限独立 PASS；AP run86 仅到严格 opE gate，软件树 count=1／max index=0 不是 monitor admission 或硬件 CPU 数。新 R71 候选获[有限独立 PASS](reconstruction/monitors/verification/sptm-main-r71-20261205/RESULT.txt)，仅证明 persistent cold 经 SART／ANS 返回到真实缺 `gfx-shared-region-base` 的负向诊断边界，main 未返回；作者历史整体 exit1 及限定复用保留。其他未受影响的有限组件成果保留；SEP 正文、完整 VFS／APFS、boot、硬件及其他驱动等仍未完成。下文保留固件与资料基线。

当前权威整理入口；截点 **2026-12-02**。目标为 M4 iPad Pro，iPadOS 17.6.1，构建 21G93／21G101；本轮新增固件实物来自 **21G101**。后来的论文、Mac 案例和工具源码均保留版本限制。[早期综合报告](report.zh-CN.md)保留为研究历史，其中部分状态已由本文更正。

目前确有实际 M4 内核和十二个固件成员，独立 SPTM／TXM 已提取并解压为 ARM64e Mach-O；同时已有 VM／VFS／UPL 局部可运行重建。这些实物与实现成果构成当前研究基线。另一方面，完整启动链、监控器政策、SEP 内部实现及整个系统尚未重建；没有设备运行、固件执行、Apple 密码学签名验证或完整等价性证明。

## 1. 先更正影响判断的旧结论

此前“Manifest 未匹配到 SPTM／TXM key”的阴性结果已被**推翻**，不能继续作为当前结论。现有完整记录覆盖八个 BuildIdentity，均有 `Ap,SecurePageTableMonitor`、`Ap,RestoreSecurePageTableMonitor`、`Ap,TrustedExecutionMonitor`、`Ap,RestoreTrustedExecutionMonitor`，分别指向独立 SPTM／TXM 文件，真实载荷也已取得。早期错误的原因未知，不猜测搜索、分类或命名原因。[实际身份与组件事实](firmware/binaryfacts.json)、[采集和解析说明](firmware/firmware-notes.zh-CN.md)

“Apple 旧引导文档只对旧芯片描述 LLB”与“本包实际有 LLB.j717.RELEASE.im4p”必须同时保留。前者是文档适用范围，后者是实物事实；不能据前者删除后者，也不能由一个文件名断言它在 M4 的执行顺序和职责。实际 AP 启动容器仍不透明，尚未解密或恢复其控制流。[Apple 引导说明](https://support.apple.com/guide/security/boot-process-for-iphone-and-ipad-devices-secb3000f149/web)、[固件清单](firmware/firmware-inventory.json)

五个待核对 CVE 不是五个内核漏洞：三个分别属于 MobileBackup、WebKit、ManagedConfiguration，另两个属于 Accessibility、ImageIO。数据库列出“早于某版本受影响”，不等于已经在 M4 上重现；媒体报道、组件同名和年代接近也不能替代漏洞身份核对。

公开 XNU 10063.141.1 存在；所查 10063.141.2 tag API 返回 404。实际 M4 二进制字符串是 `10063.142.1~1/RELEASE_ARM64_T8132`。不能把近似版本号当成完全相同源码，也不能把 KDK 登录下载页当作已经取得调试符号包。

## 2. 版本和发布来源怎样绑定

Apple 的安全发布列表将 17.6.1 首发列为 2024-08-07，注明没有公布 CVE 条目；这不等于没有安全修复或漏洞。更新说明中的高级数据保护启停问题也不能自动归到 SEP 根因。[Apple 安全发布](https://support.apple.com/100100)、[iPadOS 17 更新说明](https://support.apple.com/118702)

两份直接 Apple CDN 归档的 BuildManifest 均声明 ProductVersion 17.6.1，构建分别为 21G93／21G101，产品集合为 iPad16,3、16,4、16,5、16,6。板集合为 j717ap／0x08、j718ap／0x0A、j720ap／0x0C、j721ap／0x0E，芯片为 0x8132。集合关联有一手证据；逐项 ProductType 到屏幕／蜂窝／板号的对应另有二级 ipsw.me 数据，不能偷偷升级为本轮清单直接证明。[Apple 21G93](https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-58404/A1F1C0B4-F641-48DF-881D-BECCFC063DA2/iPad_Pro_M4_17.6.1_21G93_Restore.ipsw)、[Apple 21G101](https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-69581/A7B9190D-37BE-4446-AF79-0C5C576CFADD/iPad_Pro_M4_17.6.1_21G101_Restore.ipsw)、[ipsw.me 产品元数据](https://api.ipsw.me/v4/device/iPad16,3?type=ipsw)

Apple 官方产品资料支持 M4、容量及内存配置：256／512GB 为 9 核 CPU、8GB RAM；1／2TB 为 10 核 CPU、16GB RAM。这些条件影响实验身份记录，但当前没有容量与利用成功率的因果测量。21G101 的 2024-08-19 日期来自二级索引，不是 Manifest 日期字段证明。[11 英寸规格](https://support.apple.com/119892)、[13 英寸规格](https://support.apple.com/119891)、[机型识别](https://support.apple.com/108043)

## 3. 实际保存了什么：十二个成员

本轮复用已有目录和 BuildManifest，未重新下载整个 IPSW 或 kernelcache。保存 197 条中央目录记录、八份完整 identity 组件信息，并新增十二个实际成员；新增网络 payload 为 **50,377,840 字节**。这个数字是网络采集量，不等于原始成员大小之和。每次范围请求、UTC、长度、CRC 和哈希记录见 inventory；精简成员 SHA-256 见 binaryfacts，不在正文重复整张哈希表。[采集记录](firmware/firmware-inventory.json)、[成员和二进制摘要](firmware/binaryfacts.json)

| 归档内实际路径（均相对 IPSW） | 原始字节 | 当前解析状态 |
|---|---:|---|
| Firmware/all_flash/LLB.j717.RELEASE.im4p | 1,808,948 | IM4P；内部 payload 不透明 |
| Firmware/all_flash/iBoot.j717.RELEASE.im4p | 1,808,458 | IM4P；内部 payload 不透明 |
| Firmware/all_flash/iBootData.j717.RELEASE.im4p | 261 | IM4P；不据名称推断执行代码 |
| Firmware/all_flash/sep-firmware.j717.RELEASE.im4p | 5,244,155 | 容器／payload 已保存；未解密 |
| Firmware/all_flash/sep-patches.j717.im4p | 21,135 | 容器／payload 已保存；内部未知 |
| Firmware/dcp/t8132dcp.im4p | 16,154,649 | 非起始直接 Mach-O 的载荷 |
| Firmware/dcp/t8132dcp_restore.im4p | 16,199,705 | restore 实物；不等同普通 DCP |
| Firmware/image4/exclavecore_bundle.t8132.RELEASE.im4p | 50,594,026 | 实际 bundle；内部未完整恢复 |
| Firmware/image4/exclavecore_bundle.t8132.RELEASE.restore.im4p | 31,850,730 | restore bundle 实物 |
| Firmware/sptm.t8132.release.im4p | 112,073 | LZFSE 解压为 ARM64e Mach-O |
| Firmware/txm.iphoneos.release.im4p | 134,227 | LZFSE 解压为 ARM64e Mach-O |
| Firmware/rt13m0/Release/ftab.bin | 550,196 | ftab；不是 IM4P |

真实容器保留在 [firmware/Firmware](firmware/Firmware/)；可提取的 payload 位于 [firmware](firmware/) 根目录，包括 [SPTM 载荷](firmware/sptm.t8132.release.im4p.payload)、[TXM 载荷](firmware/txm.iphoneos.release.im4p.payload)。本轮没有把 j717 代表成员冒充四块板的全部固件。其他板的 Manifest 路径已记录，但不表示全部成员逐一下载。

这些成员的 ZIP CRC 和长度检查由固件执行者实际完成；本文复用其记录，没有重新运行检查。CRC 与本地 SHA-256 用于传输／身份核对，**没有完成 Apple 签名或 Manifest Digest 的密码学验证**。Manifest Digest 原样保存，不能把“有 Digest 字段”写成“已验证厂商签名”。同一路径的 installed／restore Digest 也须按 identity 解释，不能自动判为损坏。

## 4. 真实二进制目前告诉了我们什么

### SPTM 与 TXM

SPTM UUID 为 `d7b130b0-aa5f-3650-9f39-44c9a423826e`，TXM 为 `fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34`。两者 CPU subtype 的低位和能力位支持 ARM64e 识别。每个符号表只有一个**未命名记录**，没有 LC_FUNCTION_STARTS；当前没有可从真实符号直接绑定的命名入口。不能把 symbol_count=1 写成“找到一个已命名函数”。[实际 Mach-O 字段](firmware/binaryfacts.json)

SPTM 载荷中有源码路径与断言字符串，涉及 DART、AMCC、CTRR 等线索；它们说明编译产物保留了相关名称，不能单独恢复真实函数边界、参数或完整政策。TXM 有栈对齐、重复使用和无法恢复等 panic 诊断；这为后续局部控制流研究提供锚点，尚不等于代码审计完成。正文不整段复制字符串，文件偏移与原文以 binaryfacts 为准。

TXM 嵌入的 Image4 Validator 6.3.0／AppleImage4_txm-257.140.2~44 是**内嵌验证器**的版本信息，不是整个 TXM 的版本。某个 UUID 与其他设备样本一致，可以作为内容比较的线索，仍不能不经字节核对就宣布所有平台配置和运行状态相同。

### AP 引导、SEP、DCP、Exclave 和 RTKit

LLB、iBoot、iBootData 的 IM4P description 均为 iBoot-10151.140.19。这是容器描述，内部 OCTET payload 不透明；不能据此恢复串行启动顺序，也不宣称它们已解密。“不透明”不等于已经证明使用某种特定加密方式。SEP 固件和补丁的 sepi／stg1 非空 KBAG 支持按加密 opaque 正文处理；manifest identities 0/4 绑定 j717ap／8132／21G101。仅 IM4P／PAYP 可读，内部 entry／ISA／load address 未知，未实现或解压 SEP 正文。详见[R53 实物回执](../../.codex-workflow/r53-sep-entry-source-findings.md)。TheAppleWiki 403 与 sepsplit 404 仅是 ACCESSFAIL，不能当作页面内容已验证。[固件解析说明](firmware/firmware-notes.zh-CN.md)

DCP 和 Exclave bundle 的载荷从 `0002001400000000` 开始，不能从文件起点直接认成 Mach-O。DCP 的明文 BUILD-INFO 指向 pitayaOS 147.140.8~2；这是一项实际字符串事实，不是 DCP 全部组件版本证明。Exclave bundle 已有实物，但内部模块、调用图和安全策略仍未恢复。RTKit 的 ftab 不是 IM4P，尝试按 IM4P 解析产生的 StopIteration 是格式不适用记录，不是网络下载失败。

## 5. 组件、公开边界与当前实现的对应

| 组件／问题 | 公开边界 | 已有实际对象 | 当前实现与下一缺口 |
|---|---|---|---|
| VM／VFS／UPL | XNU cluster read／write 调用方 | M4 kernelcache 解码与候选位置 | 有源码重建；真实 VM 生产者、外部调用与目标等价性待补 |
| SPTM | 公开 pmap／SPTM 包装器 | ARM64e 实物、UUID、字符串 | 未恢复完整政策／命名入口；不能以包装器替 monitor |
| TXM | 签名注册、验证、映射关联包装 | ARM64e 实物与诊断锚点 | 私有政策、selector 和函数边界仍需目标绑定 |
| SEP | 官方安全边界、公开通信线索 | j717 加密正文容器与补丁；R56 AP callback 有限独立 PASS | AP 驱动不等于 SEP 正文；内部入口未知，无密钥提取 |
| AP 引导 | 官方引导信任关系 | LLB／iBoot／iBootData 容器 | 执行顺序和内部代码未恢复 |
| DCP／RTKit | 跨代公开研究、消息／固件概念 | 普通／restore DCP 与 ftab | 格式、消息 ABI、调用图未恢复 |
| Exclave bundle | 论文和公开调用方线索 | 普通／restore bundle | 不能由名称推出子系统全部已实现 |
| KEXT／驱动 | IOKit 与开放 XNU 接口 | kernelcache 研究对象 | 全部闭源驱动函数和结构尚未恢复 |

公开 `txm.c` 的存在推翻“所有 TXM 相关代码都不可读”的绝对说法，但并未公开整个 monitor。XNU 的 Mach、BSD、IOKit 与闭源驱动、独立固件也不能合并为一个源码包。内核页读写能力不是 SPTM／TXM／SEP 全部保护失效的证明。[XNU README](https://github.com/apple-oss-distributions/xnu/blob/main/README.md)、[固定 TXM 包装器](https://github.com/apple-oss-distributions/xnu/blob/d8b80295118ef25ac3a784134bcf95cd8e88109f/bsd/kern/code_signing/txm.c)

## 6. VM／VFS／UPL：真正实现到哪一步

[可运行重建说明](vm-vfs-upl/README.zh-CN.md)给出公开源码绑定、确定性调用重放和 C oracle；[目标重建](vm-vfs-upl/evidence/target/target-reconstruction.md)给出 M4 候选汇编和源码引导伪代码。默认公开源码是 `d8b80295118ef25ac3a784134bcf95cd8e88109f`／10063.141.1，修复比较采用 `bbb1b6f9e71b8cdde6e5cd6f4841f207dee3d828`。原文件来源和摘要由 [source/provenance.json](vm-vfs-upl/source/provenance.json)绑定。

这是 `cluster_read_contig`／`cluster_write_contig` 的调用方重建。物理地址作为整数；外部调用回复由显式 tape 提供，不执行真实内核、DMA 或竞态。输入缺失、多余、错名被当成输入错误，避免默认成功掩盖模型缺口。输出保留错误、进度、调用次序与释放过程，使失败清理也可观察。外部合成环境不是 Apple ABI，不能由本地 C 编译成功推出目标硬件语义等价。

原始源码提取、oracle 构建、重放与检查分别见 [build_oracle.py](vm-vfs-upl/build_oracle.py)、[replay.py](vm-vfs-upl/replay.py)、[check.py](vm-vfs-upl/check.py)。实际运行绑定及逐例结果见 [checks.json](vm-vfs-upl/checks.json)，历史无完整绑定记录另存，不拿旧结果冒充当前证据。本文不重新发布检查通过数量，也没有重新执行工具。

模型的关键区别是地址、映射对象、实际 I/O 页不能等同；内容变化不能替代活对象身份；接口探测不能替代长期任意读写；ready 不能替代完整上下文。现有描述模型已经保留这些边界，本轮不是先虚构原模型错误再宣布修好。UPL 连续性修补支持“检查应绑定实际使用页”的部分根因解释，但精确 M4 内核路径仍须以候选二进制和调用关系闭合。

## 7. KEXT、KDK 和工具命令的正确范围

KEXT 是内核扩展研究对象，现代 kernelcache 中的组织、可见符号和可分离程度需要看具体构建。提取出文件不等于拿到完整源码，符号化也不等于恢复全部函数名、结构字段和类型。函数名字符串、断言名称、真实符号表和人工命名必须分别标注，否则后续分析会把猜测重新当成证据。

所读 `ipsw` 工具当前 master 源码中，`kernel extract <KERNELCACHE> <KEXT>` 或 `--all` 面向已有 kernelcache 的 KEXT 导出，不能把它介绍为“从 IPSW 下载内核”的同义命令；`symbolicate <KERNELCACHE|SYMBOLS_JSON>` 及 signatures 等功能也不承诺自动恢复全部类型。这里只核对源码用法，没有安装或执行此工具，也不从记忆拼接解压命令。[kernel_extract.go](https://github.com/blacktop/ipsw/blob/master/cmd/ipsw/cmd/kernel/kernel_extract.go)、[kernel_symbolicate.go](https://github.com/blacktop/ipsw/blob/master/cmd/ipsw/cmd/kernel/kernel_symbolicate.go)

本任务固件采集和 monitor 结构读取的实际工具为 [acquire.py](firmware/acquire.py)及 [inspect-monitors.py](firmware/inspect-monitors.py)。这些路径是复核方法入口，不要求为了报告交接再次运行或下载。它们与 VM oracle 工具承担不同职责，不能把固件解析结果和模型差分结果混成同一项测试。

KDK 下载需要登录，本轮未取得包；因此没有证据声称其中含有某个 `kernel.release.t6031`、完整 DWARF 或“绝大多数函数和结构均已恢复”。后续若合法取得，应先记录包版本、实际文件、架构、UUID 和调试信息内容，再判断与目标二进制是否相关。iOS 与 macOS、M4 与其他 Apple Silicon 之间不能仅按代际近似套用。[XNU 141.1 标签](https://api.github.com/repos/apple-oss-distributions/xnu/git/ref/tags/xnu-10063.141.1)、[所查 141.2 标签接口](https://api.github.com/repos/apple-oss-distributions/xnu/git/ref/tags/xnu-10063.141.2)

## 8. 五个 CVE 的一手纠正

以下归属来自 Apple CNA 与厂商通告读取，核对的是产品级影响，不是 M4 复现。受影响“早于某版本”能提供研究线索，但仍需入口、硬件、运行条件及目标代码证明。17.7.5／17.7.10 的所引厂商页面列出旧款 iPad，未列 M4，不能作为 M4 的升级路径；17.7.1 等其他版本的设备资格须逐页核对，不推广到整个 17.7.x 分支。

| CVE | 经核对组件与影响 | 修补范围与关键限制 |
