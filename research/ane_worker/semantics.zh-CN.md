# 实际 worker 构造、ready 发布和首次调度

新增提升 **1518条目标指令**，复用原4501条；一个新增生命周期案例通过。
真实链为23abc→38268→383a0→9b224，完整返回并发布thread，然后通过完整9ab1c
等待服务阻塞creator，实际SVC/vector→947ec选择新worker→恢复实际构造的context→
ERET→9c254→38738。当前停在 **A4490(X0=2,W1=2), LR3875c**。

## 对象生命周期与可执行结果

| 对象/字段 | 目标代码产生的结果 |
|---|---|
| wrapper | 从预先存在的pool取index0，slot=3e1000；目标写名称、callback23c84、manager200000等字段 |
| worker stack | 93ca8实际分配/对齐，地址61eff0，大小1000；96850写stack poison |
| thread | 9f6f4(8,b0)→真实锁/9a3c4从有限空闲块分裂，返回61ef28 |
| saved context | 9f6f4(1,348)实际分配61ebd8；935b4清零，9b384写X0=wrapper、X1=38738 |
| context SP/ELR/SPSR | 9b3c0写61fff0/9c254；9b3bc按显式CurrentEL=EL1写4 |
| accounting object | A4a50→9f4a0实际分配/清零64B，thread+a8=61eb90 |
| wrapper/thread发布 | 3864c写wrapper+48=61ef28；23ac0写manager+108=61ef28 |
| ready/priority | 完整9b224发布priority1，9bc20/9bf84实际改成5并重新链接；mask=8000000000000020/count2 |
| 实际选择 | 完整9ab1c阻塞creator并移除priority63；mask变20，947ec发布current thread61ef28、TPIDRRO=61ebd8 |

**纠正之前的静态推断：manager+108保存thread指针，wrapper+48也保存同一thread；
manager+108没有保存wrapper。** 这里由真实调用返回值和写访问确定。

有限heap初态为一个10000字节空闲块610000，primary/runtime heap均指600000。
目标完成4次分配、真实split/reinsert/边界标记和锁操作；分配结果来自目标地址算术。
heap剩余空闲头仍610000，块头eb89；三个allocator/registry mutex回到0。
本轮补充FMOV D0,Xn、CNT V0.8B、UADDLV H0,V0.8B及MNEG W的局部提升；它们执行实际
align power-of-two检查，仍使用既有R77 Frame/Bus机器。

## 输入、连续性和架构边界

保留`runs/ane-exception/checkpoint.json`中已确认的blocked sender/排队barrier RAM。
本案例另提供一个完整上游creator线程（3d0000，priority63、runnable、独立栈/context）、
空wrapper pool/单个free-index队列、registry capacity8、有限heap、manager名称/priority字段、
可选trace关闭和已注册状态。新的current creator、owner和pool属于显式上游输入。
旧异常Frame没有被当成新creator继续执行。

同一个新Frame/Bus先执行9b66c产生creator ready链接，再从23a94的明确caller-block ABI开始：
X19=manager，X20=100，X24指向owner handle，X8=0；manager+90=74使priority转换为5。
两次目标LSL最终产生1000字节stack请求。factory过程中一次真实SVC选择原creator后返回，
完成constructor及manager发布。随后显式调用完整9ab1c(独立未signal事件3e7000)，
其锁/CAS/descriptor写者产生9abfc参数，再经同Frame/Bus切到真实worker。

SVC沿用已实现的精确EL1t模型；新增ERET读取由目标恢复指令写入的ELR/SPSR，
恢复EL1t PSTATE/NZCV/DAIF，保存SP_EL1并选择SP_EL0，不改目标GPR/SIMD。
显式profile仍为Armv8.0 A64 EL1t无EL2/EL3路由；VBAR=92800、SP_EL1=eba70、
CNTPCT=123450和timer boot字段作为完整架构初态。未知架构/未映射输入保留实际PC。

## 当前服务与结果文件

新worker实际执行9c254的BLR X1进入38738，再由9c180读取真实分配的thread ID2，
接着调用A4490(2,2)。后续完整实现确定它是accounting tick查询；其后继结果见下节。
本节旧constructor案例当时停在此处，原barrier为read0/write1、reply owner310000。

- `runs/ane-worker/checks.json`：PASS、对象结果、构造写序列、SVC/ERET和下一ABI。
- `runs/ane-worker/trace.json`：所有新增输入范围及实际读写/event。
- `runs/ane-worker/constructed-checkpoint.json`：完整factory返回后的Frame/Bus/arch。
- `runs/ane-worker/checkpoint.json`：当前A4490前完整可恢复状态。
- `runs/ane-worker/map/source-receipt.json`：1518条新词及复用函数来源。

运行（现有WSL环境，无需重跑旧案例）：

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_worker/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-thread-switch/map --output runs/ane-worker/map
$PY -B research/ane_worker/check.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-exception/checkpoint.json --artifact-root "$P" --map-directory runs/ane-worker/map --output runs/ane-worker
```

## 从A4490保存现场继续：真实统计查询与startup握手

新增 **260条目标指令**，包含完整A4490、A4590目标对象选择、A4698稳定snapshot、
A46ec转换wrapper、timer虚表+30实际目标99b4c，以及完整manager callback23c84。
新案例从原`runs/ane-worker/checkpoint.json`的A4490开始，复用已构造的thread/context；
旧constructor/ready检查没有重跑。

**A4490实际查询统计tick，不创建事件。** 其ABI为X0=thread ID、W1=统计selector。
selector2/4经A4590→9bf28按真实registry ID取thread+a8统计对象及其+0/+20子结构；
A4698以50ab09、start及accumulator一致性循环取snapshot，再按未结束的start累加当前tick。
selector8在该目标选择器返回0。实际DAIF/锁/虚调用和read序列全部执行。

有限时钟输入为CNTPCT从123450推进196、timer+20频率25000000Hz（原boot字段为0），
timer+58仍为0；这是显式合成时钟初态。目标产生raw tick `[196,0,0]`，
99b4c实际计算`ticks*1000000/frequency`，转换结果`[7,0,0]`。
六次查询结果均由worker真实STR写入wrapper+78..a0及+a8..d0。

然后387d4调用完整9ab1c，消费上轮constructor已经signal的wrapper+70 startup事件：
事件值1→0，实际BR[wrapper+58]进入23c84。callback执行到23ca8的BL38088，
当前 **PC38088，X0=owner3e0000，X1=0，LR23cac**。
原barrier仍read0/write1、reply owner310000。

38088是按当前thread查manager的registry/pool查找。原有限fixture为pool count1、
worker位于slot0；该函数实际只搜索slot1..count-1，并读取owner+68锁。
当前owner+68为0，旧pool输入尚不能满足该查找。下一步需要真实owner/pool注册生产者；
本轮保存这两个准确输入缺口，没有把manager地址直接当查找返回值。

新增结果：`runs/ane-worker-accounting/checks.json`为1项PASS；`trace.json`保存访问序，
`checkpoint.json`保存当前完整Frame/Bus/arch。

```sh
$PY -B research/ane_worker/build.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-worker/map --output runs/ane-worker-accounting/map
$PY -B research/ane_worker/check_accounting.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-worker/checkpoint.json --artifact-root "$P" --map-directory runs/ane-worker-accounting/map --output runs/ane-worker-accounting
```
