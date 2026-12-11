# 同 Bus 连接：typed view → ASC MetaClass

假设：四个 view 的真正 parser 结果可以被同一 Bus 上的 MetaClass 构造消费，下一
依赖应转移至 `view.zone`，而不是继续缺 flags。预计实际参数 flags 为 `0x8004`；
若读到别的字段或旧 flags，则该连接失败。

从 `Q/sep-typed-views/parse-7b1bc68.json.gz` 恢复原 Bus。只提供目标静态
MetaClass `K+ac84580` 的初始 0x28-byte 零 BSS 存储与独立调用栈 ABI，执行
`884b4fc → 857d86c`。DLUT 与四个 parser 没有重跑。

`Q/sep-typed-views-meta/checks.json` 为 PASS：42 条新增原指令、11 个新增绑定词。
真实 `857d8bc` 消费原 parser 生产的 `flags=8064`，`TST/CSEL` 形成
`kalloc_type_impl_external(view=K+7ae47a0, flags=8004)`，在 `802711c` 读取
未生产的 `view.zone` 时停止。此前产生的 vptr、size=1a8、instanceCount=0、
superclass 字段保留。完整 Frame/RAM/顺序访问与 Unicorn 一致；独立 C 对照持久
RAM、访问序列与 PACDA 结果一致。

接着 `sep_views_meta_fifth.py` 从上述 Bus 恢复，保留 pending MetaClass Frame，
以新的独立 parser 调用栈 ABI（SP=723f00，已有720000..728000存储内）摄入第五个
panic-buffer 静态声明（初始 flags61/size28）。pending MetaClass 的 SP=747e90；
整个740000..748000栈区在目标执行和独立C两边均断言逐字节不变。
第五现场沿用父现场完整 IB/DA recipient PAC profile，保留现存 signed vptr 和
pending Frame 后续恢复需要的 DA；parser 自身的 IB 与该 profile 相同。
73 条新增原指令及独立 C 通过，实际写 flags8061、size/index02000028、scratch[4]
并把累计 count 从4增至5。该 view 的 zone/stats 仍无值；MetaClass 的暂停 Frame
另存于第五个 checkpoint，没有跨 Bus 移植运行态字段。

旧第五输入的 SP=727f00，已归档到 `diagnostic-old-stack-abi-fifth-*`，分类为
`SUPERSEDED_EXPLICIT_STACK_ABI`。它与实际 MetaClass SP=747e90原已处于不同
栈区，没有观察到栈覆盖，旧输入仍是有效结果。新结果使用723f00输入并增加明确的
独立栈 ABI 与完整 pending-stack 保留断言，只执行这条73指令路径。没有据此推定
完整startup自然调用次序。

结果：`Q/sep-typed-views-meta/{checks,fifth-checks}.json`；现场分别为
`checkpoint.json.gz` 与 `fifth-checkpoint.json.gz`。所有现存 SEP/ANE 暂停 Bus 保留。
完整 static startup、zone 创建与实际分配仍待接入。
