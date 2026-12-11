# 同一早期MMU后的RTKit运行时入口

`mmu_runtime_boot.py` 继续 `ane-mmu-bootstrap/code-0-data-0-PARange-2` 自己的
reset→94920现场，父guest重放0。TCR、TTBR和递归页表均为该Bus上原指令的输出。
目标仍是 UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167` 的h16固件。

## 本次生产的状态

运行时主调用新增 **120条原字/Unicorn通过**，停在
`95354: MRS X8,MIDR_EL1`。其派生CPU识别函数十组新参数另执行 **251条**，
完整8B分类输出与独立C一致。主调用保留MIDR未知现场，没有消费任何分类测试值。

1. 实际94920 prologue在原SP_EL0栈上保存callee寄存器；raw stack backing为
   DAA70..EAA70，大小10000由目标B0170产生。初始CC不充当已知本机栈内容。
2. 实际94944..94958以EAA70和目标B0174=1000算出exception stack EBA70。
3. 实际9495c/94960/94964建立SP_EL1并恢复SP_EL0=EA9D0，
   后续helper栈在SP_EL0上继续，当前SP=EA990。
4. 首次 `_rtk_patchbay` 读取在94970严格缺失后，另接明确的**文件未patch模板组件**。
   实际memcpy读取8B启动flags和两个1B CPU选项；VBAR由94a04写92800。
   设备AP加载后patchbay值、随机STKG和运输仍待真实输入。

## 未知SP bank的处理

9495c首次选择SP_EL1时保存严格Frame。下一分支保存SP_EL0的真实值，
将未知选中bank标为opaque；仅允许紧邻的94960 `MOV SP,X8` 纯写与94964切回。
该窗口没有用旧SP_EL1做读、算术或解引用，也没有提供它的数值。
IF mask由原reset DAIFSet #3建立；此有限执行不投递异步异常。

临时Frame里的u64仅用于容纳不可观察的opaque占位，不记作SP_EL1输入。
真正已知SP_EL1来自94960的原指令写入。独立C使用每bank known位的符号状态，
核对“选择未知→纯写建立已知值→恢复原bank”的最终SP、选择位和known mask。
Claude只就此未知死值处理咨询一次；实际窗口原字、派生链和mask由本地结果确认。

活动bank当前SP以Frame.sp为准；架构values中的sp_el0/sp_el1在切换时保存，
用于恢复非活动bank。helper的SUB/ADD SP会自然改变当前Frame，不另复制成第二个活动SP。

## 完整CPU识别函数

`95344..95430` 用MIDR mask `ff0f0000 == 610f0000` 和MPIDR Aff2分派。
在十个明确function-ABI输入中，八个正常返回原caller95204，两个走diagnostic A5324。
覆盖四个Aff2分派、part字段特殊分支和不支持输入。C实现返回完整两个u32字段；
这些21/22/23/24是固件内selector，未擅自命名为某个M4 CPU型号。
函数分支各自继承本调用自己的暂停栈/内存，测试结果不写回主调用。

## 检查、恢复与下一步

Q的 `ane-mmu-runtime-boot/` 保存严格stack/SP bank/patchbay/MIDR现场、
全部原字轨迹与CPU函数分支。Unicorn继续执行原普通指令；SPSel采用架构bank接口，
独立C另核对bank语义。初始缺stack的STP在首beat写前失败；完整RAM和已提交写相等。
失败访存的内部walk次数因8B/16B callback粒度不同，只记诊断，不当作架构不变量。

```sh
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_boot.py
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_boot_check.py
```

中断后的 `--resume` 读取已有target/check现场，不重跑通过的前缀。
`restore_checkpoint(payload, artifact_root, directory, stage=None)` 返回
`saved,bus,architecture,Frame,Native`，保留banked-SP和文件输入范围，guest0。
已保留的实机诊断没有给出ANE核MIDR；下一步须取得该CPU输入或其原生来源，
再执行同Bus CPU初始化、BSS与运行时页表生产，原native配置Bus仍独立。

## 非零数据物理布局

后继已接通两个原早期MMU父现场：data delta `10000000/PARange5` 和
`24000000/PARange4`。每组零重放恢复自己的父现场，运行时新增120条、
CPU分类函数另251条，共 **742条新原字/Unicorn通过**。原零偏移输入没有重跑。
代码基址仍为0；非零代码基址的父现场在MMU使能后原样保留取指缺映射边界。

栈的VA仍为`DAA70..EAA70`，raw backing由同Bus实际walk放到
`100DAA70`或`240DAA70`；patchbay文件声明相应放到`100DA860`或
`240DA860`。CPU输出读取也经过实际翻译。未翻译的物理VA别名保持未初始化，
缺失读取仍严格失败。独立C从父32KiB原表做三层walk，核对每组11个栈、
patchbay、CPU输出、异常栈及取指地址，整份父表保持不变。

两组各四epoch恢复通过，当前有效RAM98312B、guest0；layout写入source，
恢复时重建原code/data布局，旧零偏移source缺该字段时按原布局读取。
新结果分别在Q的`ane-mmu-runtime-relocated-10000000`与
`ane-mmu-runtime-relocated-24000000`，主链均保留`95354 MIDR_EL1`未知停点。
