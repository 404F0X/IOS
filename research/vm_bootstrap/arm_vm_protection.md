# 同Bus的PE／DT发布与VM保护范围

`arm_vm_protection.c` 实现目标 `arm_vm_prot_init@8151668`，依据公开
`xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c:1212..1345`，具体访问和分支由
T8132/21G93机器码绑定。21G101执行词一致的既有结论沿用，不重跑版本比较。

实现包括PRELINK/TEXT最小地址、KC的RO范围、PE的DT额外数据、TrustCache的真实
libsptm转换、AuxKC两个属性查询及转换、最终kernelcache上下界发布。量产目标省略了
公开源码中的部分assert，按实际目标保留该行为。异常条件调用实际panic依赖并保留
未支持callee；尚未覆盖的输入分支未宣称完成。原有 `arm_vm_handoff.c` 的同一
libsptm转换算法开放8726C8C独立入口，保护函数直接调用，未重复实现或安装转换结果。

## 实际链与输入

`arm_vm_protection_check.py` 先消费上一轮KC／Args／layout的原有序访问证明，
从真实目标callee入口Frame继续。初始新增55词停815174C读取PE head，原始缺口保留。

新软件分支在更早BootArgs输入的+60/+68声明自己的DT地址／长度，仅重跑因此改变的
COPY生产者。其余既有KC／VM／layout原scope全读证明复用。独立C从recipient原输入
重算KC header／292成员adjust／Args／物理前缀／布局，再执行真实PE前缀发布head、
size、video和SecureDT状态，最后执行保护范围计算。PE前缀用明确独立函数ABI，
以8702F60内部边界停止；此组合是同Bus组件实现，不是完整native启动指令流。

有两种原始DT输入：

- `software`：显式软件ADT小树，TrustCache使用现有软件libsptm行的数值范围，
  AuxKC地址为0，并声明五BootKC范围。保护函数正常返回8150E04。
- `template`：固件 `DeviceTree.j717ap.im4p.payload` 的299284B原文，只沿用已有
  `project_template` 清property-length bit31的输入适配，其余字节保持。目标自己
  查询并正常返回8150E04。该模板的chosen/memory-map没有TrustCache、AuxKC、
  AuxKC-mach_header和五BootKC属性。

两条路径均以完整公共有序访问、适用RAM、架构事件和精确strict对照C；新保护函数
还核对实际返回PC、SP和callee-saved寄存器恢复。DT callee逃逸的结果栈槽纳入公共
有序访问比较。C结果、原target、故障前Frame、原输入和读证明保存在Q/arm-vm-protection。

旧layout导出的checkpoint错误选用了BL之前的strict_before_frame，现已修正导出逻辑：
数据／架构缺失用故障前Frame，unknown-callee边界用已退休BL后的terminal Frame。
本轮直接使用已保存target.frame的8151668/LR8150E04，没有补造LR或重跑原layout。
旧恢复包及旧checkpoint保留。

## 接真实BootKC指针生产者

`arm_vm_bootkc_composed_check.py` 把原始804个encoded pointer字段及实际chain metadata
加入更早recipient，再复用完整原指令读证明，独立C则在recipient上执行真实页fixup
算法。未接纳同16KB页中的其他runtime槽。BootKC名称指针由此生成，再接上前述
Args／PE／VM／保护函数，真实继续8150E04到8150F60的范围读取与发布。

软件小树产5个range／7页；原模板按实际属性缺失产0个range／0页。两条组合分别比较
41906／43907项公共有序访问、497403／796107B适用RAM，均到8150F60。此处的物理地址只是明确
软件函数输入，未装DRAM；native_boot_admission=false。软件CPU为Unicorn CPU3、
PAuth inactive/profile7；完整native loader、active PAC、原生BootArgs／物理页库存
及运行期chosen仍待上游提供，未由模板或测试值补齐。

已运行的保护范围分支包括TrustCache成功转换且位于KC之上、AuxKC头地址为0、
以及原模板相关属性缺失。TrustCache与DT拼接、非零AuxKC完整路径和保护函数自身的
panic分支尚未覆盖；源代码中的这些分支实现不作为本轮已验证范围。

```text
python -u -B research/vm_bootstrap/arm_vm_protection_check.py --dt software --reference-name C-composed
python -u -B research/vm_bootstrap/arm_vm_protection_check.py --dt template --reference-name C-composed
python -u -B research/vm_bootstrap/arm_vm_bootkc_composed_check.py --reference-name C-composed
python -u -B research/vm_bootstrap/arm_vm_bootkc_composed_check.py --case template --reference-name C-composed
```

脚本保留原target并复用，改变C时使用新reference-name。已经通过且输入未变的scope
无需重跑。下一条真实主线从8150F60继续。
