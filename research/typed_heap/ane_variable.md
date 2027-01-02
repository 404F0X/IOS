# ANE thermal variable view的真实data-only分支

输入是同一新typed Bus已通过的第五view现场：
`Q/sep-typed-views-meta/fifth-checkpoint.json.gz`。
该Bus保留五个fixed view的parser产物、scratch count5和pending MetaClass。

新的明确首次摄入ABI只给`site.H11ANEThermalSensorEntry@K+7c2efc0`
加入目标编译期声明flags6c（字段+48）；完整view大小50字节。
flags的`KT_DATA_ONLY`使它走VAR分支，flags中的`KT_SHARED_ACCT`有独立含义。
heap start、stats、链表、zone及原ANE配置分配现场均未作为成功值输入。

实际调用为`kalloc_type_view_copy(2,view,view+50,&count,false,NULL)`。
目标`872ef9c`写出`flags806c`，构造真实栈上指针区间，
由`872efec`调用`kalloc_type_assign_zone_var(..., heap_idx=0)`。
赋值函数首个heap读取在`872d9e4`，读取`kalloc_type_heap_array[0]@79d74b0`
的2字节`kh_zstart`，当前该运行态header缺失。

公开依据：`xnu-10063.141.1/osfmk/kern/kalloc.c:621..646,902..952`。
variable data-only视图由该赋值函数处理，并跳过普通typed scratch列表。
因此原fixed scratch count保持5，热传感器view尚未完成赋值或解析返回。

`Q/ane-typed-variable/checks.json`：新增绑定67词，实际执行79条新原指令，
完整Frame/RAM/顺序访问与Unicorn一致；独立C持久RAM/顺序访问一致。
pending MetaClass的完整Frame、740000..748000栈及IB/DA profile保留；
parser使用明确独立SP723f00。前五parser、DLUT及MetaClass均未重跑。

`ane_variable.restore`恢复本阶段的完整Frame/Bus/profile，保持缺失header。
构建和新输入执行命令：

```sh
python -B research/typed_heap/ane_variable.py --q "$Q"
```

原ANE的配置分配仍停在自身view输入；新Bus用于实现该类型的上游启动规则。
真实data-heap状态、policy、percpu stats与完整启动次序继续属于后继工作。

## 独立初始声明／默认策略入口

`ane_variable_data.py` 从第五view父现场建立另一份明确的首次摄入方法ABI：
data-heap index0的24B零header、`kt_options=0`、view.stats初始NULL均逐字节取自
目标镜像。它们是该方法输入，设备实际committed policy仍未知；前述缺header
现场保持原样。目标zone、物理页和percpu stats没有预置。

实际parser执行114条原指令后返回。目标在`872d9e8`写view.heap_start=0，
`872da58`写view.next=0，`872da5c`将view链入data-heap index0的视图表。
scratch count仍为5，flags由实际parser生产为806c。已完成的生产阶段先保存于
`Q/ane-typed-variable-data/linked-checkpoint.json.gz`，再进入后继consumer。

新的96B tagged allocation方法入口为`kalloc_ext@8026c54`，参数
`(view|1,96,0x1f1004,0)`。同Bus真实消费flags及heap_start后选择
`KHEAP_DATA_BUFFERS@7ad5e60`，24条原指令后停`8026cc0`，缺其+16的2B
`kh_zstart`。字段名由公开`kalloc.h:90..98`及`zone_kheap_id_t:uint8_t`布局确定。

`Q/ane-typed-variable-data/checks.json`记录114+24条新增原字/C PASS，新增绑定
28词；完整Frame/RAM/顺序访问与Unicorn一致，独立C持久RAM和访问序列一致。
没有重跑旧DLUT／五parser／MetaClass／严格缺header案例，原ANE allocator未接入
这份独立输入。当前尚未完成任何新内存分配。
