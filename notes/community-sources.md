# 社区与官方资料恢复索引

取得日期：2026-12-10。21份原始资料共10,800,158字节，工作副本在外部材料根目录P的 `notes/community-materials-20261210/`，完整内容同时保存在仓库的 [原文恢复包](../recovery-data/20261210-community-materials.tar.gz)（4,288,952字节）。恢复包按原相对路径解压到P即可；精确文件名、来源链接、大小和版本边界见 [来源清单](community-sources.json)。本仓库同时单独保存三份 The Apple Wiki 公开API快照，页面入口对应表如下；API请求串未保留，清单中的Wiki URL是规范页面地址。

## 目标与阅读顺序

目标仍为 M4 iPad Pro / T8132 / iPadOS 17.6.1 / 21G101。原始 BuildManifest、SPTM/TXM/ANE UUID与目标指令绑定用于确定实现；后来的研究资料用于解释机制和提出待核实路径。

| 顺序 | 资料 | 用于恢复什么 | 版本范围 |
|---|---|---|---|
| 1 | [SPTM/TXM/Exclaves论文](https://arxiv.org/html/2510.09272v1) | 安全域、内存页类型、TXM与Secure Kernel的结构线索 | M4/17.5.1是日志设备；主要固件18.4、动态SRD18.5 |
| 2 | [The Apple Wiki：IMG4](https://theapplewiki.com/wiki/IMG4_File_Format)、[M4](https://theapplewiki.com/wiki/M4) | IMG4/IM4P容器、T8132身份和设备关系 | 知识库条目；已保存公开API正文 |
| 3 | [SPTM — The Last Bits](https://df-f.com/blog/sptm4)、[Sigreturn](https://sigreturn.com/blog/sptm-txm-memory-tagging/) | 独立逆向交叉参考、SPRR/GXF/SPTM/TXM关系 | Sigreturn实验为M2 Pro/macOS26.4.1 |
| 4 | [Asahi架构介绍](https://asahilinux.org/docs/platform/introduction/)、[子系统](https://asahilinux.org/docs/platform/subsystems/)、[设备表](https://asahilinux.org/docs/hw/devices/device-list/) | 协处理器、DART/RTKit等实现入口 | Mac平台；具体iPad行为绑定目标代码 |
| 5 | [Asahi 7.2](https://asahilinux.org/2026/08/progress-report-7-2/)、[7.3](https://asahilinux.org/2026/11/progress-report-7-3/) | M4 Mac mBoot锁、SPTM启动依赖和多VM研究 | 2026年的Mac/macOS研究场景 |
| 6 | [Apple Secure Exclaves](https://security.apple.com/blog/secure-exclaves/)、[kalloc_type](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/) | 设计意图、隔离边界和类型分配器说明 | 分别2026-11-12与2022-10-27 |
| 7 | [M4 ANE研究](https://maderix.github.io/articles/inside-the-m4-ane-part-1/)、[ANE论文](https://arxiv.org/abs/2606.22283) | ANE架构、编程与性能线索 | 测量设备和系统版本按原文单独使用 |
| 8 | [Siguza APRR](https://siguza.github.io/APRR/)、[blacktop/ipsw](https://github.com/blacktop/ipsw) | 权限机制背景、固件分析工具入口 | APRR文章和ipsw README已保存；SEP文章尚未取得 |

## 已追回的旧项目文档

[旧社区笔记](recovered-documents/community-materials-20261209/README.zh-CN.md)完整恢复48行。旧总报告保留了R23的前170行读取片段和R73的前32行读取片段；[固件与来源清单前105行](recovered-documents/firmware-and-sources.zh-CN.md.excerpt-lines-001-105.md)及[106—205行](recovered-documents/firmware-and-sources.zh-CN.md.excerpt-lines-106-205.md)为连续读取片段。这些文件均保留历史状态与摘录标记；当前进度以仓库根目录STATE.md为准。

## 代码与原始输入

公开XNU基线为 [xnu-10063.141.1](https://github.com/apple-oss-distributions/xnu/tree/xnu-10063.141.1)，目标内核标识为 `10063.142.1~1/RELEASE_ARM64_T8132`。完整参考源码重新取得于P的 `sources/xnu-xnu-10063.141.1/`。固定m1n1 loader引用仍为提交 `1c6e5d8914628250709350418546f6bdc426f8cd`，此前保存的源码副本在C盘 `sptm-loader-layout/` 结果目录。

同一固定提交的123份m1n1 Python源码及LICENSE现保存在P的 `sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/`，与取得记录、codec结果及接收恢复检查一起保存于 [社区SEP源码恢复包](../recovery-data/20261210-community-sep-codec.tar.gz)；本包相对Q解压。项目已实际执行原始Register64及SEPMessage类，对现有目标切片消息完成43次解码/回编、27项范围检查。具体复用接口见 [community_codec.md](../research/sep_ap/community_codec.md)，ASC硬件及SEP启动部分继续按目标版本接入。

2026-12-11直接读取上游仓库README／目录及论文全文确认的代码入口：

| 上游 | 实际公开内容 | 当前接入与适用边界 |
|---|---|---|
| [m1n1](https://github.com/AsahiLinux/m1n1) | `hw/sep.py`、ASC寄存器、DART、RTKit、DCP协议、GXF代码 | 已直接执行固定提交SEP收发/发现与DART8110完整walker/ioread；DART接既有TargetSegment值接口，真实寄存器/页表仍缺。见research/sep_ap/community_session.py、community_target.py及research/dart/community.md |
| [Asahi Linux内核](https://github.com/AsahiLinux/linux) | 独立编写的Linux驱动实现 | 复用协议/寄存器和硬件行为时须绑定芯片代际，不能直接当作目标KEXT代码 |
| [eiln/ane](https://github.com/eiln/ane/tree/0dcea9976fae0b500a236a62fca69cd4d39f0809) | ANE内核模块、libane、Python绑定 | 原ane_submit及request/UAPI已真实编译接入有限目标segment；社区u32地址边界单列，见research/ane_ap_notify/community_ane.md |
| [eiln/avd](https://github.com/eiln/avd/tree/e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270) | 指令模型、C解析器、固件仿真器、跟踪工具 | 原仿真器经目标向量/SRAM适配实际执行两份reset至WFI，J293硬件默认值未接入，见research/avd/community_emulator.md |
| [maderix/ANE](https://github.com/maderix/ANE) | 私有API调用、MIL图和性能/训练实验代码 | README要求macOS15+、测试M4；用于用户态与编译接口研究，目标iPadOS17.6.1适配未完成 |
| [论文实验exclaves_dylib](https://github.com/Moritz209/exclaves_dylib) | 论文明确链接的corespeechd注入实验dylib源码 | 作者README记录读取仍是全零；此仓库覆盖实验客户端，SPTM/TXM正文中的伪代码按反编译材料使用 |

固定m1n1的`src/hv/hv_sprr.c`现已实际抽取原struct/enum/常量及冷初始化、权限叶表、prepare/MMU handler/activate/deactivate编译执行；9个源码适配case通过。它已接入目标SPTM物理入口的明确软件域，到6B610：63条目标指令中60条由Unicorn执行、3条Apple MSR由原社区模型执行，独立C从raw输入重建前驱并匹配控制流/状态。guest VBAR与host trap VBAR分开，native硬件语义仍未独立验证。见[社区原C适配](../research/vm_bootstrap/sptm_entry_sprr_source.md)与[物理入口组合](../research/vm_bootstrap/sptm_entry_source_control.md)。

同一固定源的完整BootArgs writer、ADT parser/build及原顺序发布已直接执行并接独立C，见[BootArgs](../research/vm_bootstrap/sptm_bootargs_source.md)、[ADT](../research/vm_bootstrap/sptm_adt_source.md)与[原顺序发布](../research/vm_bootstrap/sptm_boot_publication.md)。`HV._remove_oslog:1804–1821`也已执行原method并接独立C，复用现有ADT树处理；见[OS_LOG变换](../research/vm_bootstrap/sptm_adt_oslog_source.md)。上述源实现保留固定版本与原许可证。

输入边界现有实际目标执行证据：`HV.init:1425`通过`self.u.get_adt()`取得运行态树；`adt.py:392–400`将属性长度bit31解释为模板字符串，`tostruct:784–794`原样保留该标志。把IPSW原模板加21个loader字段后发布，实际SPTM在`72654`消费首个`0x80000011`长度，于`7269C→79418`触发范围诊断。原模板需要先完成运行态求值；现有m1n1发布函数保留这项输入依赖。另一份明确声明、无模板标志的软件树已在实际MMU中完成初始化并真实返回主函数，见[同域DT接续](../research/vm_bootstrap/sptm_main_dt_initialize.md)。

[固件恢复工具](../research/recovery/firmware_restore.py)按21G101 BuildManifest从Apple CDN读取指定ZIP成员，恢复kernelcache、SPTM、TXM、ANE、Exclave、设备树和TrustCache。工具固定目标UUID并检查ZIP CRC；原始固件作为外部输入保存，Git保留代码、来源索引、项目文档和上述21份PDF/HTML/JSON等原文的压缩恢复包。
