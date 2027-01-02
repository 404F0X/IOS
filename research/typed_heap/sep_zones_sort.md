# 五 view 有限集合的真实排序、iterator 与频率生产

实验假设：此前真正 parser 写出的五个 scratch 指针足以通过目标 qsort 和
fixed iterator，生产大小类频率与 skip list；真正 create_zones 的下一依赖应来自
缺失的全局初始化，而不是手填 helper count/zone 结果。

从 `sep-typed-zones/zone-name-allocation-needs-thread.json.gz` 恢复同一个 Bus。
五 view 与计数来自真实 parser，旧 pending MetaClass / zone-name allocator 的
Frame、完整 recipient IB/DA profile 和旧 RAM/栈保留。新增调用栈780000..788000、
SP787f00；新增 IA 是明确软件 LAB profile，实际 `PACIA/BLRAA` 在该 profile 下执行。

该列表就是明确的 **5-view 有限集合**，没有宣称 BootKC 全 section 已遍历。

## 目标执行

1. 从实际 count=5 建立 `fixed_init` 的 parse-return block ABI，执行
   `872f0e8..114 → qsort84e57b0 → comparator872db48`。目标实际写 `kt_count=5`，
   对既有 scratch 原址排序；没有手工重排指针。新增436原指令/独立C通过。
2. 用目标 iterator 的函数入口 ABI (`skip output=490000,count=5`) 执行
   `872dc50`。view+10/name、view+20/signature 是从目标真实 format8 非认证声明
   取出的编译期指针；本集合各大小类不同，没有调用字符串比较函数。频率数组是
   本新生命周期中首次接入的、经目标镜像确认的静态初始 BSS 存储；其非零频率
   全由目标 `STRH` 生产。180原指令/C通过。
3. 以实际 iterator 的 output 起点和返回端点为 `create_zones_fixed` 的入口参数：
   X0=490000，X1=49000c。真实函数进入后在 `872e06c: LDR X8,[X8]` 缺
   `__stack_chk_guard @K+ab4d000`；14原指令/C通过，未绕过该读取。

实际排序结果：`7ae6120,7ae47a0,7d013d8,7d00758,7b1bc68`（均 K+）。
目标 skip list=`0,1,2,3,4,5`。目标频率在 index`0,1,2,7,14` 各为
`unique_signature=1,extra_types=0`，其他静态初始项仍为0。

每阶段单独保存 PASS；当前汇总 `Q/sep-typed-zones-sort/checks.json`：3路径630条
新增原指令，299个绑定词，完整 Frame/RAM/顺序字节访问与 Unicorn 相同，独立可读
C 的 persistent RAM/访问序列相同。所有旧 pending RAM/栈逐字节保持。旧DLUT、
五 parser、MetaClass42和helper39均没有重跑。

早期 `create-zones-needs-guard.json.gz` 保留一次已由精确 iterator-bounds ABI
替代的14指令诊断（X1=5，尚未消费该参数）；当前链采用
`create-zones-iterator-bounds-needs-guard.json.gz`，没有重跑已通过的排序或iterator。

## 当前边界

helper count1 尚未被上游预算计算替代；上游已真实生产频率与签名分组。
继续执行 create_zones 需要先建立同 Bus 的 stack protector guard，随后还会读
`kt_fixed_zones @K+79d1a22` 等策略状态并进入预算分配。zone/stats、thread、
permanent-zone 页库存均未由冷镜像或其他 Bus 填入。

当前Frame保存在
`Q/sep-typed-zones-sort/create-zones-iterator-bounds-needs-guard.json.gz`，
PC=K+872e06c。完整 BootKC 排序、预算、zone_create_ext 和 view assignment 未完成。

```sh
python -B research/typed_heap/sep_zones_sort.py --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
```
