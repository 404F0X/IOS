# 真实configuration receiver生产者

执行前假设：7C40所需X19来自7BC0保存的真实配置分配。实际4278
将8734的五个参数全部生产为40/0/1/0/1；8734分配2A8字节后在8790
调用7B84，后者在7BC4进入完整1CB34。可在当前真实System Thread
Bus上另开这个真实caller组件，取得实际分配/构造对象，而非补旧X19。

新caller使用独立7DB00000栈。原7C40严格Frame和7DA调用栈、真实
线程/上下文保持；先保存完整target，再原字Unicorn/C检查。native
CurrentEL/IRQ/完整启动缺口沿父checkpoint保留，AT/PAR严格停止。

## 结果

**2027条新原字/Unicorn PASS**。本Bus原无configuration receiver，
实际4278新caller的参数全由目标常量生产，不需要外部对象输入：

| 入口 | 实际参数来源 |
| --- | --- |
| 8734 | 4284..4294：X0=40、X1=0、X2=1、X3=0、X4=1 |
| 7B84 | 8774..8788：X0=实际分配、X1=B4894、X2=40、X3=0、X4=1、X5=1、X6=0 |
| 1CB34 | 7BA0..7BC4：X0=实际分配、X1=B4894、X2=1、X3=40、X4=1、X5=0、X6=1 |

真实 **940B4** 分配 **2A8B→D9080**，7BC0实际保存到X19。
本Bus method heap全局 **50A408=0**，所以走 **940D0→94124→94134
tail9F4A0**，使用已由原allocator建立的runtime heap **50AE20→50AD40**。
940B4和93AC8是具有同样fallback逻辑的两个入口，本次分配走940B4。
独立C完整比较该新分配前后的静态runtime **4096B及free head**，通过。
这段caller不要求先构造method heap；上游真实runtime heap可直接供它使用。

完整323C4/32E04/BC60基类路径执行，BC78真实写guard1，随后32E50..5C
初始化object registry；未使用base返回服务。1CB34真实生产各资源数量及
count64，并在 **1CC00发布5085B8→D9080**。VM真实分配 **78B→D8F70**，
完整VM基类路径后 **2B864发布508718→D8F70**，geometry为alignment8、
page4000、mask3FFF，5087C0注册flag由目标写1。

当前严格停 **967E8 `AT S1E1R,X8` / wordD5087808**，
**X8=38000**，translation critical50A548=1。AT/PAR没有输入值。
这个query来自实际3B29C地址的目标page14取整。完整1CB34尚未返回7BC8，
7B84后继及首次运行中bootstrap异常保存继续等待该EL1映射/翻译输入。

独立C以真实post-base对象为种子，核对后续**完整680B配置对象RAM**；
原字Unicorn核对全部Frame/自有RAM/有序写；所有检查通过。
`restore-check.json`：**guest0、267897B、PASS**。原System Thread的
B0 record、348B constructor context及整个7DA调用栈保持，原7C40
完整Frame/RAM独立保存在`native-original-outer-missing-receiver.json.gz`。
新7DB栈保留真正4278→8734→7B84→1CB34→VM的完整live调用现场。
父3373条未重跑，没有旧configuration/旧factory RAM迁入。

```text
python -B research/ane_ap_notify/bootstrap_configuration.py
python -B research/ane_ap_notify/bootstrap_configuration_check.py
```

恢复：`restore_checkpoint(payload, artifact_root, directory)`返回
saved/bus/arch/frame/engine，当前PC967E8。继续执行这个原Frame即可让真实
外层receiver自然回到7C40；不能改用保留的旧X19=0组件Frame补指针。
