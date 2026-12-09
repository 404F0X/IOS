# XNU bootstrap entry and startup dispatcher

目标是 M4/T8132、21G101、XNU 10063.142.1；公开概念对照为
10063.141.1。新增实现共 **137 条目标指令**，复用外部资源中的
Frame/Bus/Arch、解析器、C 翻译器及 R182/R181，实现真实调用衔接。
外部资源由参数传入，不打包旧实现或固件。

## 新确认的输入与顺序

- `a8c4090 B 814f68c` 是最近直接上游，所属范围
  `a8c4038..a8c4094`。`a8c4068/406c` 保存入参 X1/X2 至
  X26/X27，`4088/408c` 将它们传为 arm_init 的 X0/X1。
  目标多出第二个启动输入，其结构含义尚未确定。
- **X23 不是调用者传入的 CPU 指针。** `814f998/99c` 直接生成
  `fffffe000ab4c630`。公开 `arm_init.c:364,432..453` 对应
  BootCpuData；目标 `814f730..814f818` 对静态对象执行内联初始化，
  `814f9a0..9f8` 写 CPU 编号、栈顶和 CpuDataEntries。
  随后的 `814fa40` 把这个真实静态地址写入 thread+1a0。
  CPU 编号来自 `*[7a65260]` 指向记录的首个有符号 32 位字段，
  而非 X23 或自行分配的 CPU 对象。
- 既有 `814fa48 -> 7fc5a44` 发布 TPIDR，`814fa4c` 清除 preemption，
  **先于** `814fab0 -> 8730bb0` 的 startup bootstrap。
  `8730bb0` 使用真实表 `ac6f258..ac7f728`，2782 项、每项 24 字节，
  调用 `84e57b0` 排序，然后以阶段 3 尾调用 `8730c94`。
  arm_init 的后一次 `814fb8c` 也调用 dispatcher，阶段为 4。
- 表项 `ac6fe58` 原始字节
  `070000000200000078977201be2a30800000000000000000`：
  subsystem=7、rank=2、arg=0；format8 fixup 指向 `872d778`，
  IA/diversity=`2abe`。dispatcher 的 `8730ce8..cf0` 加载真实表项，
  通过 `BLRAA X8,X17` 调用它，返回地址为 `8730cf4`。
  因此 allocator startup 属于阶段 7；前述 arm_init 的阶段 3/4
  调用不会执行它。排序、之前的初始化项和达到阶段 7 的后续调用方
  仍是运行前置条件。

源证据在 [discovery.asm](discovery.asm)、[discovery.json](discovery.json)；
新增指令字在 [source-receipt.json](source-receipt.json)。公开源码中的
函数名是结构对照，目标行为以实际指令为准。

## 可调用实现

```python
from adapter import run
result = run(bus, arch, existing_frame, return_pc,
             artifact_root="/path/to/apple-m4-ipados-17.6.1-20261202")
```

默认从 `existing_frame.pc` 继续；显式 `entry=` 才切换入口。
新代码包括 `8730bb0..8730c94`、`8730c94..8730d20`、
`805340c..80534b4` 三个完整函数，以及 `a8c4088..a8c4094`
三指令交接片段。R182 的 540 条指令保持为外部依赖。
Bus、Frame、栈、架构操作及已签名的 startup 表都由调用者提供。
缺少操作或目标函数时保留当时的 PC、LR、内存效果并停止。

## 运行及本次有限检查

WSL 普通用户，Python 需要既有 capstone，主机编译器需要 cc：

```sh
python -B discover.py --artifact-root /path/to/artifacts
python -B build.py --artifact-root /path/to/artifacts
python -B check.py --artifact-root /path/to/artifacts
```

`build.py` 从外部资源读取现有翻译器和运行时框架，生成本目录忽略的
map.c/map.h/lifted.inc/map.so。唯一新增翻译是目标确实使用的
64 位 `ROR X10,X10,#3`。

[checks.json](checks.json) 保存四个有限实验：

1. 上游三指令把显式测试 X26/X27 原样传到 R182 入口，缺少 PAC 时
   在 `814f68c` 停止。
2. bootstrap 真入口计算真实表地址、2782、24 及带签名的比较器地址，
   在未实现的 `84e57b0` qsort 停止。
3. 从明确隔离的 `8730ce8` 前态读取真实表项，用现有软件 PAC
   认证后抵达 `872d778`，X0=0、LR=`8730cf4`。这里只检验调用边；
   测试里直接设置的 X22 不是已完成此前初始化的运行凭据。
4. 从 dispatcher 真入口读取原始镜像 cursor，执行真实 logger 和
   R77 字符串复制，在 `841b92c` 追踪服务停止。镜像表尚未排序。

测试只声明合成栈、测试返回点和明确的软件 PAC 密钥；没有 CPU/thread
对象。编译 137 条、unsupported=0；旧套件未重跑。

## 停止边界

完整上游在 `a8c4070` 调用 `a8c8010`，并包含未识别字
`a8c4084: 0x00201420`。本轮没有给该字定义行为；从这个 PC 运行会停止。
冷启动链停在真实 qsort，dispatcher 的日志路径停在追踪服务。
后续达到阶段 7 的调用者及此前所有 initializer 尚未执行；allocator
所需的真实 thread/CPU/架构状态仍应由前序生产者产生。本轮到此结束，
没有继续追整条 boot。

公开参考（原始文件按各自 Apple 许可证保存）：
[arm_init.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm/arm_init.c)、
[startup.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/startup.c)、
[start.s](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/arm64/start.s)。
