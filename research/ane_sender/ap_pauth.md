# AP initializer的可选LAB PAuth后端

`ap_pauth.py`复用现有`sptm/owner_pac.py`的QEMU派生VA48认证及
`txm_pacia/qarma.py`签名原语。调用者须显式提供LAB配置，默认缺上下文仍strict stop。
LAB配置逐项声明QARMA5/base、VA48/TBIoff、EL1、EnIA/EnIB、EL2/HCR.API、
EL3/SCR.API、FPAC/BTI/GCS/PAuth_LR及APIA/APIB各自的有效key作用域。
key是现有SPTM实验的公开图案，APIA沿用已有异或派生图案；软件签名没有硬件PAC绑定。
checkpoint记录控制/作用域及结果，不记录key材料。

只接受这些原PC与原字：

| PC后缀 | 原指令 | key / modifier |
| --- | --- | --- |
| 8eb1308、8eb30a4 | PACIBSP | APIB / 实际SP |
| 8eb18e8 | RETAB | APIB / 实际SP |
| 8eb168c | PACIA X16,X17 | APIA / 实际X17 |
| 8eb3138 | BLRAA X8,X17 | APIA / 实际X17 |

每次调用同时核对map原字。认证失败停在原指令，保留待执行分支；异常投递另需真实架构模型。
RETAB消费真实栈恢复的有签名LR，依照密码计算认证，不用host保存的返回地址判断成功。

## 新连续执行结果

`initializer_lab.py --lab`直接加载`runs/ane-initializer/checkpoint.json`的
**8eb1308**入口，从该完整函数运行至实际缺资源处：

- PACIBSP对真实BL产生的LR=8eb3168、SP=7c2f00计算LAB签名。
- 实际prologue把SP降至**7c2e60**，六条STP产生**12次8B写入**，包含有签名LR。
- **8eb133c LDR X8,[X8,#e40]**严格缺地址 **fffffe0007c26e40，8B**。

该地址是AP组件的`__got`；载荷对应文件offset **c22e40**，原8B为
`0090b40300001000`（原始编码字0010000003b49000）。运行时重定位的GOT及
其后的stackguard值尚无生产者，不能把原始编码字当作运行时指针。
主线在此保存同Frame/RAM；尚未执行1348/134c与13ec，mode半字发布未到。
主线只有driver/栈和显式LAB架构输入，X21/W20不作为分阶段字段输入。
原AP205 Frame仍保存于initializer元数据，+245/+244仍由后继真实路径负责。

`runs/ane-initializer-lab/{result,checkpoint,trace}.json`保存这次唯一的新增native主线执行。

## 新增检查

`ap_pauth_check.py`复用已经编译的QEMU C sign/auth动态库，只检查新AP路径，
不运行旧primitive套件、mode或AFPP案例。`runs/ane-initializer-lab/checks.json`共**9例PASS**：

1. 加载主线保存结果，以Unicorn原字加QEMU C LAB签名对照全部GPR/SIMD/SP/PC/NZCV、
   12次有序写入及完整RAM；native主线不再执行。
2. 独立执行真实18cc恢复块→RETAB，读取主线prologue实际产生的同一栈，
   SP恢复7c2f00并认证返回3168；这是epilogue检查，完整initializer仍停133c。
3. 真实1680..168c自行产生callback=8eb18f0与modifier=bcad，再执行PACIA。
4. 真实caller3130/3134生成discriminator，3138执行BLRAA，与C认证结果比较；
   签名vtable slot是明确LAB检查输入，未作为主线IOKit对象或返回值。
5. 缺上下文、HCR路由trap、未知key作用域、错误SP、错误原字分别strict stop。

Unicorn在实际PAuth原字处采用明确LAB hook调用独立QEMU C；普通指令执行原字。
本轮新增map词0、ISA语义0，新增的是这些AP site与后端的绑定。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/initializer_lab.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-initializer/checkpoint.json --artifact-root "$P" --map-directory runs/ane-initializer/map --output runs/ane-initializer-lab --lab
$PY -B research/ane_sender/ap_pauth_check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-initializer/checkpoint.json --lab-directory runs/ane-initializer-lab --artifact-root "$P" --map-directory runs/ane-initializer/map --sign-oracle runs/txm-pacia-oracle/oracle.so --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```

下一步从保存的133c接运行时GOT/stackguard实际生产者，再沿完整initializer恢复IOKit依赖；
真实AP硬件PAuth上下文保持独立待恢复。

该后继现已由[initializer_got.md](initializer_got.md)实现：真实GOT重定位及guard写者
使同一initializer进入snprintf；默认缺实际guard仍停1340，显式LAB熵输入单列。
