# Actual request caller and peripheral metadata

选定的实际 caller 属于 **SPTM `B+93c60` 函数**，其中
`93dbc BL 8c2c8` 与 `93e04 BL 8c4f0` 构成真实调用对。
本次从该函数内 `93d98` 的循环组件开始执行，绑定至 `93e0c DSB ISHST`，
共30个 caller 原字。原函数上游 `93ad0` 当前上下文获取、`8c570` 页表查询
尚未执行，入口采用明确的中途函数 ABI：X21=有限遍历数1、SP+68=PTE槽地址、
调用者有效栈、PTE值及外围区间表。原 native startup/world 的现场继续独立保留。

实际执行链为：

```text
93da0/93da8 从槽读PTE
93db8      从PTE提取物理地址
93dbc      BL 8c2c8
  8c330    LDAPR 读取区间策略flags
  8c49c..  真实线性外围区间查询（第一条不匹配，第二条匹配）
  8c4e8    X0=真实命中的16B记录地址
93dc0      caller实际读取记录kind
93e04      BL 8c4f0，直接传入同一X0
93dec..    原caller将槽指针加8，循环计数减1
93e0c      DSB ISHST：缺completion domain，严格暂停
```

区间表条目 `+8` 是起始PFN，`+c` 是16位跨度；PFN由物理地址右移14产生。
输入表共两条，目标查询实际返回 `table_base+16`，没有 host 设置成功后的
metadata 指针。查询所读实际全局为 `594c8`、`594d0`、`a7e38`、`a53f8`。
软件函数 ABI 明确提供它们的数值；`a53f8=0` 是显式策略输入。

## 新发现与结果

**外围物理区间分支在 `8c394..39c` 直接返回，不执行主区间的引用加2或独占CAS。**
这修正了把主区间生命周期套用到外围记录的初始假设。
kind25 的 release 也是旁路，完整实际 caller 保持控制字4；输入外围 kind8
时，真实 release 会把4减成2，案例保留这个实际结果。
两个分支的首次原字结果均先保存；后续模型修正使用保存结果，未重放它们。

`Q/sptm-request-caller/checks.json`：**3个新输入、253条原字，PASS**。

| 输入 | 实际结果 |
| --- | --- |
| 外围 kind25 | 遍历两条记录，caller两次BL完整执行，控制字4保持4，槽指针+8，停93e0c |
| 外围 kind8（文件名shared-peripheral） | 同一查询和调用对，控制字4→2，停93e0c |
| 缺外围策略flags | 停8c330首读a53f8，记录及槽指针保持原值 |

原始 Unicorn 与解释器核对全部 Frame、全部稀疏 RAM、有序数据读写和停点。
独立 `request_caller.c` 核对PTE解码、两条记录的匹配、指针、kind分支、实际
release 转换和槽指针推进。调用全过程使用同一个 RAM 字典与顺序域。
旧7类 acquire/release 案例执行次数为0。

外围路径首次执行暴露原 Route 将 `OrderedMemory.acquire_read` 返回的整数
再次当作bytes转换的问题；本文件的局部 Route 适配实际整数接口，已完成文件保持原样。
原始 flags 缺失案例的 preissue 检查在实际 LDAPR 前保留完整严格 Frame。

## 执行和续接

```sh
python -B -m research.sptm_request_continuation.request_caller \
  --payload "$SPTM_PAYLOAD" --output "$RESULT_ROOT/sptm-request-caller"
```

`bind(payload)` 复用既有 acquire/release 原字，增加实际 caller 原字；
`Route(memory,frame,words,key_profile=...)` 保留调用者内存，`execute(route)`
从当前真实PC执行；`restore(checkpoint,words)` 返回完整 route 与保存元数据。
三个 `*-checkpoint.json` 均保存当前Frame、RAM、PAC上下文、有序访问和trace。

下一依赖为 `93e0c` 的 DSB ISHST 完成域，随后 `93e58→86c4c` 进入实际
映射/TLBI路径；外围 kind20 的CAS/页表删除分支和完整93c60入口前驱仍待接入。
