# SPTM main73638入口与真实认证阻点

原SPTM入口的36条已退休原指令完成D0字节prologue和原始fixup metadata分派，然后在`S+73850 PACIA1716`停止。第一节点已经要求APIA签名：slot=`S+58000`，原字`0x801000000006d0d8`，X17=`S+710d8`，X16=`0`。节点还保持原编码。这里的S为`0xfffffff027000000`。

`Q/sptm-main-entry/checks.json`：两个新输入全部通过，共62条新增原指令；正常36条、缺首节点backing26条。31个按8字节beats展开的有序访问、全部适用RAM（20028/20020字节，包括完整私有栈）、GPR/SP/PC/NZCV、SIMD保持、严格停止和架构事件一致。编译使用`-std=c11 -O2 -Wall -Wextra -Werror`。所有target在C编译/执行前保存。

## 原输入与代码绑定

`sptm_main_entry_check.inventory()`直接读取当前原资产`../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload`的Mach-O header和section声明，定位`__TEXT,__chain_starts`：VA=`S+fb24`，file offset=`bb24`，section大小`1c`；format=7，count=1，head=54000，实际链接基址由`73798 ADR`产生`S+4000`。

由原编码next字段静态登记438个节点，其中254个有认证位。fixture仅声明这438个原始8字节槽、28字节原metadata、112字节原诊断字符串和软件栈，不声明任何完成指针。这个438数量是文件拓扑库存；本轮真实执行读取了第一个节点。此前15节点的range-order实验与本轮输入/运行相互独立。

`bind(k)`将`73638..73670`、`7378c..73870`及真实诊断分支原字绑定当前文件，并与已有SPTM word表交叉检查。`source.json`保存section/header来源、逐词绑定、每节点原文件span。证据文件中没有整份固件镜像。

## C与调用接口

独立结构化C实现prologue、count/head调度、格式6和格式7的非认证重定位、next推进、bind/key/addrdiv诊断，以及认证节点的架构接缝。它通过本Bus读取原编码并原位写入，不逐词解释指令。原节点的认证依赖阻断了后续分支的本轮执行覆盖。

公开函数与ctypes字段见`sptm_main_entry.h`、checker的`Result`：

```c
vm_sptm_main_entry_reference(bus, entry, x, sp, nzcv_nibble,
                             7, invoke, opaque, &result);
```

导出`bind(k)->(words,decoded,source)`、`declare_inputs(k,c)`、`abi(c,frame=None)`、`fixture(k)`、`build(out)`、`bindlib(lib)`、`reference(lib,c)`。只需链接`sptm_main_entry.c`。`declare_inputs`逐字节核对既有原文件槽，不覆写已有编码/运行态；函数stack backing由caller声明。`abi(frame=...)`可以消费同Bus前驱Frame。

ABI入口X0是明确软件BootArgs指针，当前不提供其pointee。输入SP减D0；`73640..73654`保存X28/X27、X26/X25、X24/X23、X22/X21、X20/X19、FP/LR，FP=新SP+C0。X1在`7365c`保留入口X0；X19..X28在本次认证停点仍为原live值，其他未改动寄存器也保留。Result完整提供X[31]/SP/NZCV/PC、slot/raw、target/modifier及计数，便于接后继。

profile7的返回地址采用显式opaque-return ABI；原oracle确实执行PACIBSP原字，并检查Unicorn软件CPU的EnIB关闭。数据节点PACIA与返回ABI分开：`VM_SPTM_MAIN_PACIA=16`在PC73850发出，operand为X17，`*result`入口为X16，只有独立架构域成功签名后才能把签名指针写回`*result`。本轮此action始终unknown，严格状态`[3,S+73850,0xd503211f,0]`，零次成功callee服务。

## 缺backing与缓存证据

移除第一槽的8字节raw backing，真实LDR在`737dc`严格读`S+58000/8B`失败。目标异常退出Frame的X15被Unicorn读hook展开写为0，首轮`C/checks.json`保留这一整Frame比较失败；C的有序访问、RAM、strict已一致。

`C2`通过缓存原trace的逐词寄存器写集证明：失败LDR未退休，前26词没有写X15，故它的架构pre-instruction值仍等于入口X15。`C2/*difference.json`保存完整零guest证明与前置Frame，其他GPR/标志/栈逐项比较。C2复用原targets和字节相同的C结果，没有重跑任何原scope或C函数。

## 复现与当前边界

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_main_entry_check.py
```

target存在时只读取缓存；输入、C/header发生变化需要另存输出或reference-name。

下一项依赖是本Bus的APIA签名架构域。完整438节点循环完成后的内部接缝是`73670`；随后`7367c`发布phase，`73690`复制488字节BootArgs，`73694`调用DT发布器，再经过seed/runtime查询才到已有workspace生产器`73878`。本轮停点前只产出真实caller栈帧，完成fixup数为0，workspace前驱尚待签名域推进。

后继证据已在`sptm_main_fixups.md`完成：真实MMU祖先同Bus产出的key/root接入profile8，438节点全部写成，254次PACIA和一次PACIBSP均由实际Unicorn原指令执行，独立C对照7289新原词通过到73670。共享C增加profile8及按实际entry推导image base；旧profile7 Result布局和未知认证严格接缝保留。旧62词scope未重跑。
