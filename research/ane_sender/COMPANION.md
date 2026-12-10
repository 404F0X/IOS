# controller+178 是 AneServer；当前真实边界是有限堆容量

从已采信的 `runs/ane-command-return/checkpoint.json`（407c8）继续。
新增27条目标词，复用9982条；旧barrier、dispatch2、ring和IRQ检查直接采信。

## 字段来源与完整后处理条件

controller+178的生产者位于原constructor：

1. 3d3a4..3d3b4：写+178=0、+24c=3，请求940b4分配5ac8字节。
2. 3d3b8..3d3cc：名称字面量是`AneServer`，X2=controller、W3=10；
   调用88030→87ba4的真实server constructor，3d3cc发布返回对象到+178。

407c8读取+178，空值在407cc转入41e7c，产生真实
`ASSERT: pServer`，文件`./sne/controller/target/CANEController.cpp`、行8f9。
非空分支先读server+1a8，必要时调用89968注册manager callback89a6c并置该字节1，
随后调用server vtable+b8；controller+245=1时还须执行88bf0的同步server命令。
这些server调用均须实际返回，原路径才到416b8/416c0发布controller+244=1。

+244是SET2完成门闩：3eb44读取0则进入4063c，读取1则对重复SET2产生行8ca诊断。
原controller初始化3cd68的STRH一次清零+244/+245；清理3d774和另一控制分支41470也清+244。

## 本次实际运行

保留原请求Frame，用已有743000辅助栈和X19=controller220000的明确block ABI，
在同一RAM执行3d3a4至3d3b8。目标确实把+178从AA清为0、把+24c写为3。
940b4的primary和9f4a0 fallback均真实调用9a3c4；两次扫描同一live heap600000。
唯一空闲块为610000、含头尾总大小958，无法满足5ac8请求，实际X0=0。
停止在3d3b8，尚未调用88030或执行3d3cc的对象发布。

恢复保持原样的407c8请求Frame，读取目标刚清零的+178，沿原null分支到291a4诊断入口。
实际行号X2=8f9，栈上传入的断言表达式为pServer。+244保持0、+245保持1。
这是分阶段依赖生产/消费实验，主请求的成功后处理尚未推进；真实缺口是上游堆容量/生命周期。

本轮新增内存区域0、新增heap block0、注入allocator返回值0项。
成功server对象及+244=1没有交给连续请求。

## 新检查与现场

- `runs/ane-companion/checks.json`：新增依赖生产者→原请求null消费者案例PASS，确认实际分配失败和诊断结果。
- `producer-checkpoint.json`：3d3b8、X0=0的完整生产者Frame/架构/RAM。
- `request-before-checkpoint.json`：同RAM中原407c8请求Frame，+178已由目标清零。
- `checkpoint.json`：原请求到291a4的完整现场，可继续诊断实现。
- `trace.json`：生产者和请求各自访存，两次allocator扫描。
- `oracle-checks.json`：一次针对性Unicorn原字比较，覆盖真实分配失败、null-server消费者、独立done写者→重复SET2 guard、初始化STRH；全部GPR/SP/PC/NZCV、写序列及最终写入内存一致。

独立done检查在隔离副本上执行416b8..416c4，再把目标产生的done=1交给3eb44，
确实到行8ca诊断。它说明门闩的生产/消费行为；连续请求仍停在缺server的失败分支。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/build_companion.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-command/map --output runs/ane-companion/map
$PY -B research/ane_sender/continue_companion.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-command-return/checkpoint.json --artifact-root "$P" --map-directory runs/ane-companion/map --output runs/ane-companion
$PY -B research/ane_sender/check_companion_oracle.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-command-return/checkpoint.json --producer-checkpoint runs/ane-companion/request-before-checkpoint.json --artifact-root "$P" --map-directory runs/ane-companion/map --output runs/ane-companion
```
