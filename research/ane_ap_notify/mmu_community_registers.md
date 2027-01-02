# 原始 m1n1 TCR / PTE 离线适配

`mmu_community_registers.CommunityMMURegisters(source_root)` 接受已解压的固定
m1n1 根目录，提供 `decode_tcr(value)` 和 `decode_pte(value)`。参数必须是
uint64 整数；输出包含原值、原类字段、未命名位和固定来源链接。

```python
from mmu_community_registers import CommunityMMURegisters
decoder = CommunityMMURegisters(source_root)
tcr = decoder.decode_tcr(caller_tcr_value)
pte = decoder.decode_pte(caller_descriptor_value)
```

源为 AsahiLinux/m1n1 `1c6e5d8914628250709350418546f6bdc426f8cd`：

- `proxyclient/m1n1/utils.py`：直接执行完整原模块，使用其 Register64。
- `proxyclient/m1n1/sysreg.py:346`：直接编译、执行原 TCR ClassDef。
- `proxyclient/m1n1/hw/uat.py:59`：直接编译、执行原 PTE ClassDef。

沿用已有 community_codec 的 AST 装载方式，避开 sysreg 模块顶层 JSON 资源
加载，以及 UAT 模块的 AGX/hardware imports。生产 API 没有另一份位域定义；
调用原类的 fields、offset()、valid()，不调用 AGX 权限解释/describe()。
依赖与原 utils.py 相同，需要 construct；现成 WSL venv 已具备。

PTE 的 16KiB 地址字段可以离线复用。OS/access_fw/access_gpu 属于
AGX/gfx-ASC UAT 特定权限解释。TYPE=1 在不同层级分别表示 table 或 page，
API 不从一个裸 descriptor 推断所在层级或 ANE 权限。整个模块不建立 CPU
寄存器 bank，也不写入目标 RAM。

## 新输入结果

Q/ane-mmu-community-registers/checks.json：PASS。
7 个 PARange=0..6 的显式公式值
`0x40008000 | 0x800118 | ((PARange & 7) << 32)`，得到
IPS=PARange、TG0=2、T0SZ=24、EPD1=1、TTBR0 输入地址宽度40。
7 个 descriptor 位模式含 0、0x403、0x483、两个非零地址、地址上界及
未命名位保留；另拒绝10个非 uint64 输入。只执行本新增解码器输入。

可运行：

```text
python research/ane_ap_notify/mmu_community_registers.py --source-root <m1n1-root> --check --output <result-directory>
```

## 目标早期两页映射的确切语义

静态原字另存 Q/ane-mmu-community-registers/bootstrap-static-words.json，
包含目标 UUID；该读取没有执行启动代码。

1. `0x284 ADR X0,0; 0x288 MOV X23,X0` 保存**当前执行镜像原点的运行地址**。
   `0x298/0x29c` 置 X13=0；目标 mode1 分支不进入 mode2 在 `0x38c`
   对 X13 的改写。
2. `0x4b0` 准备 descriptor 属性 **0x483**，`0x4b4` 传 X0=X13 到
   `0x720`，后者返回 `X20 + ((X0-X13) >> 11)`，所以这里选择 leaf 首项。
3. `0x4bc..0x4c8` 取 X23 的 `[41:14]` 插入 descriptor 并写 leaf[0]；
   `0x4d0..0x4d4` 加0x4000后写 leaf[1]。在 mode1 中产生
   **VA0 → align_down(X23,0x4000)** 与
   **VA0x4000 → align_down(X23,0x4000)+0x4000**，地址插入受目标28位字段宽度约束。
   这是将链接低地址映射到执行镜像所在地址，只有相应物理页基址为0时才是恒等映射。
4. `0x238..0x240` 从 MPIDR_EL1[7:0] 生产 X26。
   `0x510/0x514` 让非零 CPU affinity 跳到0x648；affinity0继续
   `0x518..0x520`，按 X15 是否等于0x24选择递归布局。mode1 的
   `0x398/0x39c` 确定 X15=0x24，因此走0x524分支。

目标最初两项的0x483与其他建表位置的0x403应分别按原字记录。
