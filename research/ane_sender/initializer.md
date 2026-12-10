# 完整initializer映射与真实caller入口

`initializer_build.py`把完整 **fffffe0008eb1308..8eb18ec**（378词）及
真实caller前缀 **8eb30a4..8eb316c**（51词）接入可执行map。
其中4词已由mode字段块提供，本轮新增425词、复用14475词，unsupported=[]；
PACIBSP、RETAB和认证间接调用沿用既有严格architecture callback，未增加ISA语义。

真实参数传递为：

- caller **8eb30c8 MOV X19,X0**：caller入口X0是driver对象。
- **8eb3160 MOV X0,X19**、**8eb3164 BL8eb1308**：initializer唯一显式参数是driver。
- initializer **8eb1348/134c** 自行计算X21=driver+e0a8，**8eb13ec**自行产生W20=1。

本轮从明确call-block ABI（X19=290000，SP=7c2f00）执行实际3160/3164，
自然进入 **8eb1308 PACIBSP，原字d503237f**，LR由实际BL产生为8eb3168。
该原PC要求AP的PAuth feature/control/routing状态，以及启用时的有效APIB上下文；
这些AP状态尚无实际生产者，所以严格停在PACIBSP，LR、SP、RAM保持到达该指令时的值。
X21/W20保留无关寄存器哨兵，本次不再作为分阶段字段ABI输入。

原AP205 Frame仍保留在checkpoint的`initializer.original_ap_frame`，未消费未绑定surface。
本次Frame属于initializer调用，architecture也单独保存为AP输入需求，不借用RTKit线程的EL1状态。
完整initializer尚未返回，mode半字发布尚未抵达；先前字段块已得出的mode0结果直接复用。

`runs/ane-initializer/checks.json`新增1例PASS：仅新增执行的3160/3164原字与Unicorn对照，
在Unicorn取到原PACIBSP时停机，比较全部GPR/SIMD/SP/PC/NZCV及未变RAM；
native缺architecture服务时保留同一现场，记录真实LR/SP操作数，零访存、零写入。
完整map覆盖检查不等于后续378词都已执行。旧mode和AFPP案例没有重跑。

保存结果：`runs/ane-initializer/{checkpoint,trace,checks}.json`与`map/source-receipt.json`。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/initializer_build.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-mode/map --output runs/ane-initializer/map
$PY -B research/ane_sender/initializer_check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-afpp/ap-header-checkpoint.json --artifact-root "$P" --map-directory runs/ane-initializer/map --output runs/ane-initializer
```

下一入口仍是保存的8eb1308。提供真实AP架构上下文后才可执行签名、原栈prologue，
再依次恢复kernel stackguard、registry/property、同步与分配依赖，推进至8eb1880半字发布。

新增[可选LAB PAuth后端](ap_pauth.md)已从此保存入口执行真实prologue，
推进至8eb133c的运行时GOT读取；该后端明确使用软件实验控制与有效key输入。
