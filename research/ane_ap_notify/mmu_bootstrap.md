# H16 RTKit早期MMU启动

`mmu_bootstrap.py/.c` 从目标 reset `0x228` 实际执行到 `BR X16 → 0x94920`。
目标UUID为 `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`，同既有21G93/21G101 ANE载荷。
本模块从独立冷启动内存开始；旧config/factory及运行时mapping组件的RAM保持各自归属。

## 已执行结果

Q的 `ane-mmu-bootstrap/checks.json` 保存 **55,224条新原指令，四组输入全部PASS**。

|代码执行基址|data delta|明确PARange输入|结果|
|---|---|---|---|
|0|0|2|跳到94920；走目标423c初值0的fallback|
|0|10000000|5|跳到94920；明确loader补丁给出独立data物理地址|
|0|24000000|4|跳到94920；不同data物理地址和IPS|
|10000000|20000000|5|使能后500取指缺有效映射，保存严格Frame|

前三组各自完整32KiB初始/最终表缓冲及14项寄存器/参数/SP输出与独立C一致。
原字Unicorn对照覆盖GPR/SIMD/SP/PC/NZCV、完整本机物理RAM和顺序写字节；
系统寄存器写入及MMIO请求的顺序也单独对照。

## 页表与执行阶段

- MAIR由目标literal690生产；文件初值40位/mode1及显式CPU输入产生
  `TCR=0x40808118 | (PARange<<32)`。实际m1n1原TCR类独立解码TG0=2、T0SZ=24、EPD1=1。
- 物理表缓冲为 `data_delta+[f0000,f8000)`；leaf在起点，middle在 `+4000`，
  root为末尾128B。root与middle的最后16项有意重叠，形成递归布局。
- `0x450..458` 清完整缓冲，原指令写root[0]、middle[0]及最初两个page descriptor。
  mode1的两页是 **VA0/4000→代码运行镜像两页**；仅代码基址0的输入形成恒等映射。
- TTBR0由 `0x41c` 写入 `data_delta+f7f80`；`0x4fc` 设置SCTLR的M位。
  从下一条取指开始，模型的取指及每次数据访问均通过同Bus真实生成的三级页表，
  shift为36/25/14。没有使用旧组件的PAR identity结果。
- 原 `0x524..644` 建立递归别名及完整53页code/271页data映射；
  `linearPTEview=fe0000000`，`rootview=fe1fc3f80`。别名翻译回本机表物理地址。
- 原 `0x648..688` 生产SP和七个入口参数，并跳到94920。94920的运行时函数尚未进入。

## 输入与严格边界

每组都先保存MPIDR_EL1、SCTLR_EL1、warm-status MMIO、ID_AA64MMFR0_EL1的原生缺失Frame，
再沿同机明确软件输入分支继续：CPU0、cache/MMU初始关闭、cold-status=0，
MMFR0设置TGran16支持位及表中PARange。数据只开放目标ECA70/ECA78的文件初始化读取。
loader补丁、raw表缓冲与boot_argument token均有显式来源记录，token在本段未解引用。
`501340008` 的写入保留为MMIO请求，没有设备完成状态。

代码基址改变的输入在 `10000500` 真实取指失败。保留它能排除“提升器仍按物理PC执行，
绕过了MMU”的错误模型；该输入不声称为设备真实启动布局。warm/cache-on、CPU1+、
其他地址宽度/mode及真实设备PARange/物理加载地址仍需相应输入和实现。

Claude只参与物理/虚拟阶段的方案讨论；页表是否重叠及两页映射语义均按目标原字决定。

## 使用与继续

在R根目录，以现成WSL venv运行新增或改变的输入：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_bootstrap.py
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_bootstrap_check.py
```

完整结果存在时主命令拒绝重跑。中途修复checker时会读取已经保存的target现场，
只补原字对照；本轮两次Unicorn宿主映射修正均如此处理，没有重跑已通过的目标前缀。

`restore_checkpoint(payload, artifact_root, case_directory, stage=None)` 返回
`(saved, bus, architecture, Frame, Native)`，不执行guest；stage可选择严格输入epoch。
同Bus继续94920时，应扩展代码窗口并让后续data/BootArgs/硬件输入各自由实际生产者提供。
社区寄存器解码器见 `mmu_community_registers.py`；它不生产CPU寄存器值。
