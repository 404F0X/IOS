# driver+e0e9 的实际初始化与AP205续跑

真实写者是AppleH16ANEInterface的initializer **fffffe0008eb1308**，其实际调用点
8eb3164，随后8eb316c调用8eb1904配置driver。

1. 8eb1348 MOV W8,e0a8；8eb134c ADD X21,X0,X8，产生driver+e0a8。
2. 8eb13ec MOV W20,1，产生实际半字值1。
3. **8eb1880 STRH W20,[X21,#40]**，实际写driver+e0e8两字节 **01 00**。

因此默认driver+e0e8=1、**driver+e0e9=0**；该字段写者不读取硬件variant。
另一个真实getter8edecac在8edeccc读取同一byte、8edecd0导出到result+9。
这些原字、caller及AP消费者窗口保存于`runs/ane-mode/discovery.json`。

## 执行结果

加载已保存的`runs/ane-afpp/ap-header-checkpoint.json`，保留AP Frame原PC5cb4。
辅助Frame以明确driver290000块ABI依次执行上面三个真实生产块，
driver+e0e0..e0ef的16字节storage作为新输入，初始CC；只有e0e8/e0e9被目标写为01/00。
这次分阶段字段初始化沿用真实driver指针关联，完整initializer、allocator和AP PAC尚待执行。

随后原AP Frame从**fffffe0008f05cb4**实际继续：读到目标产生的mode0，
真实CSINC/STR把packet+18写为1，运行到**fffffe0008f05cc8**。
此处下一条将读取X10所指IOSurface descriptor+10；该pointer ABI仍待上游发布，
本段在读取前保留原PC和Frame。

实际AP上游加载点5c7c另以明确H11ANEIn280000块ABI执行，
严格停在**fffffe0008f05c7c LDR X10,[X19,#230]**，缺地址280230、宽度8。
所需输入是实际pIspAneNetworkSurface关联/映射和程序内容，后续来源见[AFPP.md](AFPP.md)。
原新registry的server/controller请求checkpoint仍保留；+245/+244均0。

`runs/ane-mode/checks.json`新增1例PASS：新增4词producer与Unicorn比较全部
GPR/SIMD/SP/PC/NZCV、唯一STRH写序列及周围guard字节；独立可读`driver_mode.c`
对相同初态产生完全相同的两个字段，其他字节原样保留。
同例接入原AP失败现场并确认mode消费者推进及实际surface关联strict stop。
新增map总计**5词**，复用14470词，unsupported=[]；旧AFPP案例直接加载，没有重跑。

保存现场：`initializer-checkpoint.json`、`ap-writer-checkpoint.json`、
`surface-association-checkpoint.json`与`trace.json`。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/discover_mode.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --output runs/ane-mode
$PY -B research/ane_sender/build_mode.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-afpp/map --output runs/ane-mode/map
$PY -B research/ane_sender/check_mode.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-afpp/ap-header-checkpoint.json --artifact-root "$P" --map-directory runs/ane-mode/map --output runs/ane-mode
```
