# 真实manager初始化、creator握手和原barrier消费

新增 **1572条目标指令**，复用7518条；新增接入案例1项PASS，两个非零MOVI形式的局部回归1项PASS。
直接从已保存`runs/ane-owner/owner-checkpoint.json`继续，不重跑owner检查。

## 实际完整函数与字段发布

23564..23c84是完整manager初始化/启动握手，2355c是W5=0入口。
输入X0=预构造manager，X1=stack参数100，X2=额外event数量0，X3=额外event列表0。
上游manager对象提供target vtable D4938、名称、priority74、command-history buffer、
其余完整字段初态0；它没有继承旧manager+78/+80/+70别名。

目标235dc/235e4经3464c从真实资源队列取startup gate并发布manager+80；
235f8/23600发布新的startup/reply semaphore到+78；23614/2361c发布queue-ready semaphore到+70；
23630/23638发布+88。资源对象身份由显式上游free queue提供，实际pop/字段写入由目标执行。
queue资源经同一3464c机制取得，9088/9a4e8真实分配cells，92cc把+70发布到queue+30。
额外event数组由真实allocator分配，数组首项为+70，末项为0。

同一Frame/RAM继续完整factory/线程构造、ready发布与已有真实调度。creator在23ad0
实际等待新的+78；worker经TASKTERMINATOR调度和38088当前handle查找进入23c84，
23cb8 signal新的+78。真实调度恢复creator保留的等待栈，23b78调用38994 signal真实+80，
23564完整返回400500。此时原barrier sender保持state3、原reply342000保持owner310000。

实际结果：manager200000，queue721000，+70=701018，+78=701010，+80=701008；
三者和旧reply342000均不同。worker61bcf8由目标新建。

## 原消息的真实队列交接与消费

旧barrier仍在继承sender队列340000。该队列的配置属于旧fixture，新的manager初始化
实际产生另一队列；本案例以两个明确的上游队列API调用交接同一原node：

1. 完整9a5d4(340000,&output)真实取出node304e08。
2. 完整90a0(721000,node304e08,reply342000)真实入队并通过queue+30 signal新+70。

host没有复制node或queue索引，没有直接写signal，也没有替换reply owner。
原node的前1c字节（reply指针、头、原sender token、command-5）逐字节保持。
这是保留原消息的显式上游队列交接；不是原sender调用栈的自动恢复。

creator随后实际等待独立未signal事件3e7000，使worker继续保留的startup路径。
worker实际9ab1c消费gate，34d10/346ec归还gate到资源池并清零manager+80，
进入完整250ac worker loop。9af00/9ac74从真实数组选择已signal的queue-ready event，
2557c/922c真实出队，command-5经原始switch表选择256e0分支，
实际vtable+A8解析到25dac；25dac/92ec/9a97c signal原node的reply342000。
原sender由state3变0，reply owner变0。

最终 **PC250f4**：新queue read1/write1、manager+48=node304e08、
history[0]=-5、manager+98=1、manager+f8=1。barrier已消费并应答。
完整Frame/架构/RAM现场在`runs/ane-manager/checkpoint.json`。
下一循环等待新事件；旧sender的完整线程恢复context绑定仍是后续输入边界，当前未继续选择它。

## 初态与运行证据

上游输入：已构造owner/terminator、有限heap及旧sender/barrier RAM来自已采信checkpoint；
新的预构造manager字段、queue资源池、空wait-descriptor pool50a590是明确有限初态。
9a890实际从heap分配并链接第一块wait-descriptor pool；没有注入allocator返回值。
新MOVI V0.16B,#1和V0.8B,#1逐字节提升，8B形式同时清零向量高64位。
`vector-checks.json`记录两条原机器字和完整vector/其余SIMD保持检查。

`runs/ane-manager/checks.json`为接入结果；`initialized-checkpoint.json`为完整23564返回；
`trace.json`为所有访问、明确输入和真实SVC/ERET事件；`map/source-receipt.json`为机器字来源。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_worker/build_manager.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-owner/map --output runs/ane-manager/map
$PY -B research/ane_worker/check_manager.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-owner/owner-checkpoint.json --artifact-root "$P" --map-directory runs/ane-manager/map --output runs/ane-manager
$PY -B research/ane_worker/check_manager_vectors.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --map-directory runs/ane-manager/map --output runs/ane-manager
```
