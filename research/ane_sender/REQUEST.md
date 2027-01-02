# 新默认生命周期的 manager、barrier 与 SET2 前置条件

从已通过的 `runs/ane-server-boot/checkpoint.json`（PC3d3d0）继续同一新生命周期。
完整 server9c3408、controller220000、registry128 与 semaphore2028 直接作为输入。
本例没有使用旧407c8请求Frame或旧manager/worker句柄。

## 实际新增路径

执行 controller constructor 的真实调用块3d2e8..3d324：实际分配0x480c，
以目标参数priority0x10、capacity0x50调用149b0→完整14458。
完整基类/派生manager constructor产生mutex、四个80项index pool、资源、队列和worker，
实际启动调度、startup gate与dispatch-3完成；147dc发布全局508598，
3d320发布controller+160。结果为manager9abb98、queue9d6ae0、
worker99a2c0、context999f70；server及其worker身份仍属于同一registry。

随后在新生命周期creator上，以真实24570的函数ABI独立发起一次barrier。
真实23dec入队、worker dequeue/dispatch、reply、SVC/selector/ERET及creator返回完整运行；
manager sequence1→2、queue read/write1/1→2/2、reply最终0，X0=0，返回边界400d00。
这是独立barrier调用；后面的SET2尚未执行其自身40780调用。

controller history采用实际constructor字段块3cd5c、3cd6c..3cd74、
3cd7c..3cd84、3cd88..3cd98，真实calloc产生history999c10、capacity16、counter0。
这些分阶段块不包含不相关的controller+118对象生产。

AP opcode writer fffffe0008f05fc0..8f05fe8实际写出2a与AP state4。
显式运输交付同一30字节packet给完整固件入口3e280；真实history写入2a、counter0→1，
两次2c128映射产生250000/252000。
**40768实际读取新controller的AFPPLoaded(+245)=0，4076c分支到41d84。**
保存PC41d84、SP3d8f40，尚未执行ASSERT诊断；controller+244仍0。

## 下一个真实输入边界

新对象的+245初态0。实际生产者是外层opcode205的3f868分支，
3f964调用8841c，发送server dispatch4，经884bc消费AP程序描述符；
3f970随后发布+245=1。884bc要求长度40，真实分配c110到server+5180，
拷贝AP元数据到+5a78，把描述符PA映射并发布+5a90。
当前输入没有这次AP205请求的48字节程序描述符及对应程序内容。
下一段需要这份真实AP输入，先运行205，再交付SET2；+244仍由416c0实际写入。
205的实际AP IOSurface来源、描述符写者和新增consumer分配现场见[AFPP.md](AFPP.md)。

## 显式输入与检查

保留的AP packet物理地址/长度/通知字节和mapper aperture来自原有限平台输入，
其中不含registry句柄；本例额外映射AP state输出storage（初始cccccccc）、
AP→driver关联290000及driver+96=1。508598使用Mach-O zero-fill BSS初态。
manager/barrier/constructor分阶段入口使用明确target ABI；对象字段和服务返回值均由目标写出。

`runs/ane-request/checks.json`新增连续依赖/协议边界案例PASS。
`actual-manager-constructor-checkpoint.json`、`new-manager-real-barrier-checkpoint.json`
分别保存完整producer及barrier返回；最终`checkpoint.json`是41d84现场。
checkpoint内保存完整observations与SVC/ERET；trace记录最近续跑段的访存。

`runs/ane-request/oracle-checks.json`新增1例PASS：完整229dc及203d8/207e4依赖，
capacity80，与Unicorn原字比较全部GPR/SIMD/SP/PC/NZCV、616次有序写入与最终内存；
独立可读链表检查覆盖全部80个索引、首尾、count/cursor与vptr。
本轮新增836词、复用13282词，未新增ISA语义；新增原字范围见map receipt。
89968/88bf0后处理窗口已提升，当前前置条件处未执行。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/build_server.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-server-boot/map --output runs/ane-request/map --request
$PY -B research/ane_sender/continue_request.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-server-boot/checkpoint.json --artifact-root "$P" --map-directory runs/ane-request/map --output runs/ane-request
$PY -B research/ane_sender/check_request_oracle.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-server-boot/checkpoint.json --artifact-root "$P" --map-directory runs/ane-request/map --output runs/ane-request
```

未完成阶段可用`--resume-checkpoint runs/ane-request/checkpoint.json`从保存PC继续。
已完成label直接加载，避免重新分配或重放barrier。
