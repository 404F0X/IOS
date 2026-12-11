# 明确软件 canary ABI 下的真实预算入口

实验假设：从已通过的5-view iterator现场恢复，只给此新调用一个明确的非设备
软件 canary 输入，真实 create_zones_fixed 会继续至首个缺失的运行态策略值。
缺 kt_fixed_zones / kt_options 时保留原始停点，并定位其真实 TUNABLE record。
旧缺 guard 的现场和所有旧输入保留，不重跑排序、iterator、helper。

## 结果

`Q/sep-typed-zones-budget/checks.json`：新输入24条原指令/C PASS，绑定25词。
完整 Frame/RAM/顺序字节访问与 Unicorn 一致，独立C的 persistent RAM/访问序列
一致。全部原有RAM及pending栈逐字节保持。

从实际 iterator 完成现场恢复，使用独立7a0000..7a8000栈、SP7a7f00。
X0=490000、X1=49000c来自已生产的 skip list 起点和 iterator 返回值。
仅增加显式软件输入：`__stack_chk_guard @K+ab4d000 = a17c84e69b2035d8`；
它不是设备观测，也不是原生guard生产者的运行结果。

真实 `create_zones_fixed@872e034` 消费canary、在本栈建立预算数组，随后停在
`872e094: LDRH W8,[X8,#a22]`，缺 `kt_fixed_zones @K+79d1a22` 的2字节运行态值。
Frame保存在 `Q/sep-typed-zones-budget/checkpoint.json.gz`；预算策略和zone创建尚未执行。

## 实际 TUNABLE/startup record

通过目标format8的 var pointer→spec→startup arg反向引用定位，未安装冷镜像policy值：

| 项 | kt_fixed_zones | kt_options（boot key kt） |
|---|---|---|
| var（K+） | 79d1a22 | 79d1a18 |
| var_len | 2 | 8 |
| tunable spec | ab24bf0 | ab24ba0 |
| startup entry | ac6fe10 | ac6fde0 |
| subsystem / rank | TUNABLES=1 / FIRST=0 | TUNABLES=1 / FIRST=0 |
| authenticated callback | 8730e98 | 8730e98 |

两个callback槽均为IA、diversity2abe的真实认证fixup，spec/name/var/arg的完整
format8记录保存在 `source.json:policy_records`。

公开 `kalloc.c:447..451` 的TUNABLE声明与 `startup.h:701..712` 宏，对应
`startup.c:288..300 kernel_startup_tunable_init`。声明提供初值，boot argument
回调可覆盖它；本实验没有把声明默认值当作已完成的运行态策略。

目标callback `8730e98` 读取spec，`8730ebc` 读取 `K+7ad5568` 的启动参数指针，
`8730ec0` 取其+6c字符串，并在 `8730ee0` 调 `870136c` 的实际解析器。
该回调及boot-args生命周期是下一步真正生产/确认policy的入口，当前未执行。

```sh
python -B research/typed_heap/sep_zones_budget.py --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210
```
