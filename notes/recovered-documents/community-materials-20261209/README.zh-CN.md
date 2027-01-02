# 社区补充材料阅读与目标对照（2026-12-09）

目标：M4 iPad Pro／T8132／iPadOS 17.6.1／21G101。用户目标当前为 paused；本次工作为阅读新材料、保存来源及离线对照现有固件信息。

## 直接影响目标匹配的两处修正

1. **目标 ANE 固件文件名使用 h16。** 本地 `../../vm-vfs-upl/evidence/target/BuildManifest.plist` 的 ProductVersion=17.6.1、ProductBuildVersion=21G101，支持 iPad16,3—iPad16,6。八个 BuildIdentity 的 ANE Info.Path 全为 `Firmware/ane/h16_ane_fw_leto_j7x.im4p`，设备类 j717ap／j718ap／j720ap／j721ap。本次抽取见 [target-ane-manifest-excerpt.json](target-ane-manifest-excerpt.json)。
2. **“127”应描述为研究软件栈中的 outstanding-request 上限。** 下述 ANE 论文 §14.9 将其归因于 in-memory model 的 dispatch semaphore；§29 另有固件／驱动请求池说明。硬件物理队列深度需要单独定位，不能根据 runtime 返回字段直接确定。

博客称 M4 目标为 H16G；论文 Table 34.3 则将 T8132／M4 base 列为 h16／H16，将 T604x／M4 Pro、Max 列为 h16g／H16G。这里存在来源冲突，目标固件文件名已经确定；编译器 target、固件 target 与具体硬件代号仍须按各自命名空间核对。

## 实际阅读结果

| 来源 | 原文中的具体信息 | 与当前项目的关系 |
|---|---|---|
| [Asahi 7.1，2026-06](https://asahilinux.org/2026/06/progress-report-7-1/) | AVD 使用 Cortex-M3 控制固定功能解码单元；固件采用不同于 RTKit／EPIC 的接口，固件与配置数据嵌在 AVD kext 中。社区替代固件配合 V4L2 驱动已实现 AVC，其他 codec 的驱动支持当时尚在推进。 | 目标 kernelcache 中 AppleAVD 是寻找固件与 tunables 的明确入口；每个 SoC revision 的固件／寄存器表需分别绑定。 |
| [Fedora Asahi，2024-01](https://asahilinux.org/2024/01/fedora-asahi-new/) | 摄像头段列出约 12MB RTOS、120 opcodes、47 sensors、18 power domains、7 interrupt channels。 | 这是当时 Mac 摄像头驱动的研究规模；M4 iPad 摄像头规格和表项以目标固件为准。 |
| [Inside the M4 ANE Part 1，2026-02-28](https://maderix.github.io/articles/inside-the-m4-ane-part-1/) | 声明实测 M4 Mac mini／macOS 15.x；公开 `_ANEClient`、MIL／E5、IOSurface 与 compile/load/evaluate 路径。H16G 为该博客原说法。 | 提供用户态到驱动的接口定位词。文中未知项仍包含精确 ISA、core assignment、时钟和 SRAM 拓扑。 |
| [ANE 论文 v2，2026-10-15](https://arxiv.org/html/2606.22283v2) | 首稿 2026-06-21；硬件测量为 M1、M5；其余有反编译与预测分类。§27 为 kernel driver，§28 为映射，§29 为固件，§30 为 host-to-firmware protocol，Table 34.3 为 SoC/target 对照。 | 可用于梳理 ANE 的多层接口和待定位字段；目标 2024 固件结构按版本匹配。 |
| [eiln/ane](https://github.com/eiln/ane) | 仓库具有 kernel module、libane、Python bindings。 | Linux 驱动的寄存器、请求及缓冲生命周期是补充实现来源。 |
| [Asahi 2021-08 DCP](https://asahilinux.org/2021/08/progress-report-august-2021/) | M1 DCP 的双向 RPC 具有共享内存序列化、同步回调、嵌套调用和重入。 | 可用于检查当前 DCP 模型对调用栈与 callback 的表达；协议版本跟随固件。 |
| [Asahi 2026-02](https://asahilinux.org/2026/02/progress-report-6-19/)／[2026-08](https://asahilinux.org/2026/08/progress-report-7-2/) | Interchange 共享压缩帧格式有新的一手说明。8月报告记录 GPU→DCP 支持及 AVD 输出适配调查。 | 用户材料将此结论链接到 2021 DCP 文章，引用应改到这些 2026 报告。 |
| [Asahi 平台介绍](https://asahilinux.org/docs/platform/introduction/) | GPU 固件管理 GPU 与固件共用的部分页表，独立上游隔离机制具有例外；UAT 地址转换仍存在。文档面向 Mac。 | 描述隔离时须区分 GPU core、固件 CPU、UAT、上游 IOMMU／防火墙，以及目标系统的实际配置。 |
| [M4 支持表](https://github.com/AsahiLinux/docs/blob/main/docs/platform/feature-support/m4.md) | 本次读取时 T8132 GPU／DCP／DART 为 TBA，decoder 为 WIP，安装器为 no；表中机型是 Mac。 | 该表给出社区移植状态，iPad 的设备拓扑和 ABI 需另行对应。 |
| [Asahi 7.2，2026-08-26](https://asahilinux.org/2026/08/progress-report-7-2/)／[7.3，2026-11-07](https://asahilinux.org/2026/11/progress-report-7-3/) | 已在 m1n1 中模拟 GXF/SPRR、运行 Apple SPTM 二进制，并研究性虚拟化 M4/M5 macOS；第三 VM 容纳 Secure Kernel/Exclave 用户空间。 | 这是本轮对现有 CPU／安全域模型最直接的新实现参考。 |

三 VM 组成还可对照 [Sven 原帖（2026-10-27）](https://social.treehouse.systems/@sven/117513645155935201)：SPTM＋TXM、XNU＋用户空间、Secure Kernel/cL4＋用户空间。

## 恢复执行后可直接使用的源码入口

以下是对现有缺口的应用建议，尚待执行。既有实现与测试结论沿用此前有效记录。

1. **先对照 CPU／安全域切换。** 固定 m1n1 提交 `1c6e5d8914628250709350418546f6bdc426f8cd`：
   - [`src/hv/hv_sprr.h`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.h#L364)：XNU／SPTM／cL4 context、异常寄存器、MMU/PAC 状态。
   - [`src/hv/hv_sprr.c`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1336)：switch_world、GENTER/GEXIT、ERET 模拟；对接现有 SVC save→owner→return 路径。
   - [`proxyclient/m1n1/hv/__init__.py`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hv/__init__.py#L1998)：load_macos_sptm 的组件布局、ADT 与修补流程。
   - [同提交 PAC 说明](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L218)：使用标准 PAC keys 近似 APCTL 附加键行为。现有真实设备 PAC 值的缺口继续保留。
2. **ANE 按目标文件名开始匹配。** `eiln/ane` 本次树 `0dcea9976fae0b500a236a62fca69cd4d39f0809` 中有 `ane/src/ane_drv.c`、`ane/src/ane_tm.c`、`ane/src/uapi/drm/ane_accel.h`。博客配套 `maderix/ANE` 本次树 `d91c9845c0784dec7753048954fc6d0e8411fe29` 的入口为根目录 `api_exploration.m`、`inmem_basic.m`、`training/ane_runtime.h`；博客末尾提到的 `ane/` 已不在该版本目录树。
3. **AVD 定位嵌入固件。** 从已保存目标 kernelcache 的 AppleAVD 相关 kext／数据引用定位 firmware、reset vector、拷贝入口和 revision tunables，再建立 CM3 指令／MMIO 模型。
4. **DCP／图像缓冲对照。** 历史 [ipc.py](https://github.com/AsahiLinux/m1n1/blob/c2c6da3df25c0605894244b4ea9387e882321efc/proxyclient/m1n1/fw/dcp/ipc.py#L367) 的 Call/Callback、[plane.c](https://github.com/AsahiLinux/linux/blob/asahi/drivers/gpu/drm/apple/plane.c#L371) 和 [iomfb_plane.h](https://github.com/AsahiLinux/linux/blob/asahi/drivers/gpu/drm/apple/iomfb_plane.h#L61) 分别提供 RPC 与图像格式入口；它们的目标版本需要分别绑定。

## 阅读范围与保存件

已读原文和上述相关章节／源码入口。`ane-paper-v2.txt` 为全文缓存，本次按目标、队列、驱动、固件和版本段定位阅读。

本目录保存主线读取的 HTML／文本、GitHub 目录树和 ANE manifest 摘录。并行来源核对为只读，通过 Asahi 原文、官方 GitHub 和作者原帖完成。网页检索接口返回 HTTP500，本轮改用直接 HTTP 读取原始站点。

本轮得到材料核对与目标命名修正；现有执行结果沿用原记录。M4 iPad 的真实 DMA／SPTM 权限配置、17.6.1 ABI 和全系统启动仍为后续工作。