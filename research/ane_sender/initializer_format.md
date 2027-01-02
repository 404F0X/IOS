# formatter静态global与真实snprintf返回

**fffffe000ab51e58是`_doprnt_truncates`**，控制`%d/%i/%u/%x`等转换的截断。
既定公开对照为XNU10063.141.1，目标为10063.142.1；公开
[osfmk/kern/printf.c:232](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/printf.c#L232)
定义`boolean_t _doprnt_truncates = FALSE`，549–556行的`%d/%i`分支与目标6504/6508对应。
公开`public-startup.c:471`的`-show_pointers`操作对象是`doprnt_hide_pointers`。

目标ab51e58实际位于kernel **`__DATA,__common`，S_ZEROFILL**。
`initializer_format_discover.py`记录Mach-O section、既有StrictImage loader读取的00000000，
以及6个不同的目标直接读取点；这些page/offset引用中没有运行时store。
该global的初始发布者是C静态初始化/内核image零填充，不需要新bootarg参数。
下载的既定版本公开源码与目标窗口存于`runs/ane-initializer-format/`。

## 实际续跑

`initializer_format.py`加载同一 **8036508** Frame/RAM，复用既有startup使用的
StrictImage规则，仅向这个已确认静态字段开放image读；没有把0写进guest RAM。
其它运行时global继续严格缺省，原guard缺失checkpoint仍可独立恢复。
本例继承前段明确LAB PAuth与目标原字发布的LAB guard。

目标8036508实际读到静态初值后，自行完成剩余十进制转换、字符callback、
尾NUL写入及两层真实RETAB：

- 栈buffer **7c2e70**得到 **`/arm-io/ane0\0`**，容量32。
- `snprintf`自然返回 **X0=12** 到 **8eb1388**。
- initializer的X21=**29e0a8**、X22=**2934d4**、X23=**29013c**、X26=**aba4208**恢复完毕。
- **8eb1388 LDR X1,[X26]**严格停，缺 **fffffe000aba4208，8B**的IOKit root对象slot。

后继85f53b8查询尚未调用，W20=1、mode半字发布尚未抵达。
本块在此收敛，完整initializer保持未返回，原AP205 Frame仍待IOSurface链。

该slot现已绑定为[gIODTPlane及其真实生产链](initializer_registry.md)：
IODeviceTreeAlloc→makePlane→OSSymbolPool，下一AP TPIDR_EL1/current-thread与SMR资源。

保存结果：`runs/ane-initializer-format/{checkpoint,trace,result}.json`。
checkpoint中记录静态字段来源和实际snprintf结果；GOT/PAuth/guard旧现场继续保留。

## 一次新增检查

`initializer_format_check.py`加载保存的native结果，对新尾段 **123条执行指令**做
Unicorn原字对照，PAuth原字处只调用既有独立QEMU C LAB认证export。
全部GPR/SIMD/SP/PC/NZCV、完整RAM和写入字节顺序一致，独立C `snprintf`/BSS结果一致。
目标12次写入；Unicorn把其中128位vector写拆为8B beat，共16个beat，因此按顺序比较每个guest字节。
实际新增字符写为`0`及NUL，前段11字节没有重放。

`runs/ane-initializer-format/checks.json` **1例PASS**，native主线没有为检查再次执行。
旧GOT/PAuth/mode/AFPP检查不重跑；新增map词0、ISA语义0。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/initializer_format_discover.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --artifact-root "$P" --output runs/ane-initializer-format
$PY -B research/ane_sender/initializer_format.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --source-checkpoint runs/ane-initializer-got/final/lab-checkpoint.json --map-directory runs/ane-initializer-got/map --output runs/ane-initializer-format
$PY -B research/ane_sender/initializer_format_check.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --source-checkpoint runs/ane-initializer-got/final/lab-checkpoint.json --map-directory runs/ane-initializer-got/map --output runs/ane-initializer-format --auth-oracle runs/sptm-owner-pac/20261209T212800.665835Z/auth-oracle.so
```
