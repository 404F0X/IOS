# initializer GOT、guard生产者和真实格式化调用

7c26e40属于目标format8 chained-fixup链，原字0010000003b49000。
`initializer_got.py`复用R58的format8算法和R77 `StrictImage` loader；
二者已原语义迁入仓库[../kernelcache_image.py](../kernelcache_image.py)，
此loader入口不再读取外部Python源码，原artifact-root参数保留调用兼容。
未认证的cacheLevel0 rebase实际得到 **fffffe000ab4d000**。
另一个真实GOT **7c26e58→fffffe000aba4208**，是后继IOKit查询将读取的root slot。
仅GOT、文件中只读常量/跳转表经loader可读，kernel运行时global不套BSS零值。

## guard真实写者

`arm_init`目标代码与已有公开源码对应：

| 目标PC | 行为 |
| --- | --- |
| 814fe24 | BL81383c4，`early_random()` |
| 814fe28 | AND X8,X0,ffffffffffff00ff，清byte1 |
| 814fe2c/30 | 产生guard地址ab4d000 |
| 814fe34 | STR X8,[X9]发布全局64位guard |

公开基线对应`research/xnu_bootstrap/public-arm_init.c:651–655`。
AP initializer **8eb1340**从重定位后的pointer读取64位全局guard，1344保存到栈+38；
返回时18b8/18bc重新取全局值，18c0/18c4与栈保存值比较，失败分支到18ec。
guard不是driver对象字段，也不是每线程独立值。

## 实际新状态

从既有LAB PAuth checkpoint **8eb133c**继续，不重放入口或旧PAuth检查。
默认只重定位GOT，严格停 **8eb1340**，缺 **ab4d000，8B**。
现场为`runs/ane-initializer-got/strict-guard-checkpoint.json`。

明确LAB案例把公开图案0123456789abcdef作为`early_random`返回ABI交给
实际814fe28..fe34四词，目标自身发布 **guard=0123456789ab00ef**。
主Frame共享这次目标发布的RAM，从1340继续，自然生成：

- X21=**29e0a8**、X22=**2934d4**、X23=**29013c**。
- 栈+38=guard，栈+10开始32B实际清零，栈[0]=格式化参数0。
- 实际1384调用`snprintf`8497994，format来自目标字符串 **`/arm-io/ane%d`**，容量32。
- 复用已恢复的25词snprintf、872词formatter和12词真实字符callback，
  实际写出 **`/arm-io/ane`** 共11字节，再停在 **8036508**。

终点是formatter读取 **fffffe000ab51e58，4B**的真实运行时global，尚未有生产者；
没有沿用旧printf fixture给该字段填0。下一IOKit调用85f53b8尚未抵达。
W20=1及8eb1880 mode发布也尚未抵达，X21/W20片段ABI已从本段调用路径移除。
独立formatter LAB认证仅绑定这三个实际格式化函数的原PC/原字，沿用明确APIA/APIB控制与作用域。

最终现场：**`runs/ane-initializer-got/final/lab-checkpoint.json`**；
trace保存全部访存、loader读取、认证事件及同Frame的map交接。
初次formatter运行在内嵌只读跳转表处停，补入同image只读取数后从保存PC80363e8继续，
没有重跑前面的GOT/guard/调用链。

## 新检查

`runs/ane-initializer-got/checks.json` **4例PASS**：

1. format8成员/StrictImage重定位对照独立可读C；实际单条GOT LDR对照Unicorn全部GPR/SIMD/SP/PC/NZCV。
2. 实际4词guard发布对照Unicorn全部GPR/写入序列及C清byte1语义。
3. 独立C计算initializer派生字段和snprintf参数，对照目标formatter实际保存的寄存器/参数与guard栈写。
4. 独立C取目标format的首个literal，对照实际11次字符callback写入；运行时global保持真实strict stop。

新增原字4词，复用14900词；新ISA语义0。checker加载已保存native输出，旧PAuth/mode/AFPP均不重跑。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/initializer_got.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --artifact-root "$P" --output runs/ane-initializer-got
$PY -B research/ane_sender/initializer_got_build.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-initializer/map --output runs/ane-initializer-got/map
$PY -B research/ane_sender/initializer_got_runtime.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --source-checkpoint runs/ane-initializer-lab/checkpoint.json --map-directory runs/ane-initializer-got/map --output runs/ane-initializer-got --lab-random 0x0123456789abcdef
$PY -B research/ane_sender/initializer_got_check.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --artifact-root "$P" --source-checkpoint runs/ane-initializer-lab/checkpoint.json --map-directory runs/ane-initializer-got/map --output runs/ane-initializer-got
```

现有最终输出沿初次80363e8现场继续的命令如下；当前loader已支持该只读表，新的完整运行会直接到8036508。

该终点的静态字段来源及真实snprintf返回已由[initializer_format.md](initializer_format.md)
接入，同一initializer随后停在8eb1388的IOKit对象slot读取。

```sh
$PY -B research/ane_sender/initializer_got_runtime.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --source-checkpoint runs/ane-initializer-got/lab-checkpoint.json --map-directory runs/ane-initializer-got/map --output runs/ane-initializer-got/final
```
