# 594e0真实生产链与停止位置

当前request严格现场仍是 `Q/sptm-request-finish/checkpoint.json`：
`93e14` 首读 `B+594e0`，缺8字节dense metadata数组基址。
现成原字索引已经提供完整producer，无需另造分配器或重跑旧布局实验。

## 实际writer

| 字段 | 真实writer | 参数/值来源 |
| --- | --- | --- |
| `5bb40` 物理下界 | **887ec** `STR X1,[X23,#b40]` | 88770入口X1=BootArgs.physBase |
| `5bb48` 物理上界 | **887f8** `STR X8,[X9,#b48]` | `887f0 X8=X1+X3`，X3=BootArgs.memSize |
| `594e0` 早期metadata VA | **88af8** `STR X0,[X27,#4e0]` | X21=真实firstAvail，经a5a60的24B PA/VA地区行转换为X0 |
| `594e0` 后期metadata VA | **89428** `STR X0,[X20,#4e0]` | 893d0读取59258的metadata PA，再查地区表生成新的VA别名 |

原始绑定见 `research/sptm_startup_memory/boot_layout_words.py:356`（边界）、
`:551`（早期base）、`:1139`（后期alias）；`shared_export.md:24` 已记录该链。
`boot_layout.c:96`、`:146` 是已有独立C对应实现，本次直接复用结论。

**metadata物理存储由firstAvail/pool2预留，base并非87334分配函数的返回值。**
88770先写 `pool2.start=(firstAvail-physBase)>>14`，再为
`ALIGN_UP((memSize>>14)*16,0x4000)` 字节预留页，`88b20` 发布metadata物理起点
到59258、`88b40`增加pool2用量；真实88bac清零和后继kind写者初始化记录。
根页表等后续对象才使用既有87334页分配器。

## 最短上游

BootArgs真实复制到58258。`74f04` 读BootArgs+20，`74f0c`写firstAvail到a51a8；
`74f80/84/88` 把 **virtBase、physBase、firstAvail、memSize** 放入X0..X3，
`74f8c BL88770` 开始实际布局。
入口另需完整BootKC workspace、loader描述符、flags与PA/VA地区表生命周期。
594e0的最终alias还位于890b0必需loader属性查询和89384..893c8 TTBR/TLBI切换之后。
原生启动已有停点仍为890b0缺SPTM-ro，另缺BootKC-ro/TXM-ro。

`request_metadata.py` 只读检查当前同Bus checkpoint后确认：BootArgs四个物理布局
字段、firstAvail、workspace、PA/VA地区表、pool2库存均未提供。
现有5bb40/48是原request函数ABI输入；它们不提供真实BootArgs或页库存。
该Bus从93d98中途函数ABI建立，祖先是本请求及屏障续接，没有88770启动祖先。
当前flags显式为0，而88770要求bits0/1已经发布，因此启动producer不能晚插到
活动request里执行。

因此本轮在该最短输入依赖停止：**新guest原字0、新C案例0、RAM改写0**。
既有正常区间测试和旧布局实验的数组、页库存、PAC/world均保留在各自生命周期。
完整字段可用性与writer原字保存在 `Q/sptm-request-metadata/{result,source}.json`。

```sh
python -B -m research.sptm_request_continuation.request_metadata \
  --checkpoint "$RESULT_ROOT/sptm-request-finish/checkpoint.json" \
  --output "$RESULT_ROOT/sptm-request-metadata"
```

后续接入位置是新recipient同一启动生命周期中的74f80/88770，输入需来自BootArgs及
loader/物理页布局生产者。接完构造和MMU过渡后，从该recipient自身重新进入93c60及
其93ad0/93294前驱；旧request的93e14 Frame保留在原函数ABI域。

93e1c的X20是93294返回的kind0x12页metadata行指针；X19是93ad0返回的kind0x11
页metadata行指针。93e18..93e3c用`(X19-*594e0)`换算物理页，故两行必须属于当前
dense表。后续还消费行+0xa的selector、5c758粒度描述符及其+0x78掩码，再于93e58
调用86c4c；启动metadata之外，仍需生产运行期页类型、selector及实际PTE。
