# Data heap 的真实上游与当前停点

假设：完整BootKC parser缺的 `KHEAP_DATA_BUFFERS.kh_zstart @K+7ad5e76`
来自 `kalloc_init → kalloc_zone_init → zone_create_ext` 的首zone创建callback，
前置依赖先落在zone名字的永久内存分配上。新输入恢复自己完整parser的同一Bus，
保留其Frame和`720000..728000`栈，用独立`7e0000..7e8000`栈调用真实startup函数。
这是一个明确的上游callback ABI，并未运行全部原生startup调度次序。

## 已执行结果

1. `872d778`真实 `kalloc_init` 写出capacity `8000`，并生产22个普通heap
   size class到`ac14ab8`；读取真实编译期heap ID `2`，进入`872f704`。
   共121条原指令，在`872f744`缺原生canary时保存严格停点。原指令Unicorn完整Frame/RAM/访问
   字节序列一致，独立C的persistent RAM与有序访问字节一致，见`guard-checks.json`。
2. 从该停点提供明确软件canary `d4a71369b2058cef`，保留IB并增加软件IA上下文。
   这是独立调用ABI的LAB输入。`_doprnt_truncates`采用该Bus首次formatter生命周期的
   实际目标`__DATA,__common/S_ZEROFILL`声明初态；常量、字符串与嵌入代码的
   jump table按只读Mach-O section从目标原字节读取。
3. 继续610条原指令，真实`scnprintf`产生`kalloc.16\0`，位于`7e7e20`，返回9。
   随后真实调用永久分配器，zone参数`K+ab61000`、请求10字节、alignment mask=0。
   停在`8085170: MRS X25,TPIDR_EL1`，等待该Bus真实thread/CPU上下文。
   新原指令的完整Frame/RAM/有序字节访问与Unicorn一致；独立C核对22项size、
   名字全部32字节及分配请求一致。完整暂停状态在`checkpoint.json.gz`。

`kh_zstart`仍缺，完整parser仍停在原`872e698`；其Frame与原栈已保留。
永久allocator尚未返回，因此data zone创建及其callback尚未执行。

## 确切写者与zone ID来源

实际startup record `K+ac6fe58`：subsystem ZALLOC=7、rank THIRD=2，认证callback
slot `ac6fe60` 的format8目标为`872d778`。原字段与绑定词保存在`source.json`。

`872f7f4..872f858`在目标栈构造真实creation block，捕获：

- `block+20`：caller传入的`&KHEAP_DATA_BUFFERS.kh_zstart`。
- `block+28/+2c`：element size和本轮index。
- `block+30`：heap ID。
- 调用`zone_create_ext(name,size,flags,ZONE_ID_ANY,block)`；`ZONE_ID_ANY=ffff`。

真实callback `80268e8..80269cc` 已绑定完整57个原字。其中`8026970`读取index，
index=0时`8026978`计算 `(zone-K+ab60f40)/c0`，`802697c`加载捕获的输出指针，
**`8026980: STRH W8,[X9]`才是真正的kh_zstart写者**。
先前`802696c`还写zone security的heap ID，随后给data zone的perCPU stats设no-share。

zone ID来自公开 `zalloc.c:9213-9306` 的`zone_create_find`：先持有全局zone锁，
读取`num_zones`，必要时初始化reserved IDs；ANY分支选`nzones++`，初始化新zone
并发布count。目标该部分内联于`zone_create_ext`，前缀`808a2f8..808a350`
也已覆盖；它在`808a34c`同样先要求TPIDR_EL1。没有从其他Bus迁入zone库存。

## 文件与继续条件

实现为`data_heap_init.py`、独立C为`data_heap_init.c`。
`Q/typed-data-heap-init/`保留严格guard停点、软件ABI前缀、最终完整现场、原字map和检查。
旧`diagnostic-guard-reference.json`来自检查器误复用已经运行过的参考输入；
修正为独立初始副本后通过，旧诊断保留为检查器调试记录。
已有formatter map只复用指令代码；DLUT、6820声明集合、193条parser及其他Bus案例均直接恢复。
下一步在本Bus生产TPIDR_EL1/thread及永久zone锁、extent/metadata，先让真实名字分配返回，
才能自然进入zone-ID分配与首zone callback；随后再恢复完整parser。
