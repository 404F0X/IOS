# 真System Thread采用当前线程

执行前假设：从9B3A0严格Frame继续，显式非native CurrentEL4函数profile
允许原工厂完成真实context/registry/ready/current生命周期；SPSel没有
默认值，缺失先存Frame。软件调用栈和有限单调clock沿当前有序分支，
不导入旧CPU bank或RAM。原CurrentEL严格Frame完整保存在新Q目录。

首线程entry=1是dummy初始化参数，采用分支由current sentinel4和零
stack-size决定。constructor context不是运行中factory的快照。
真实异常保存仍须在实际切出时执行。

## 结果

**3373条新原字/Unicorn PASS**，父1404条guest重跑0。
实际System Thread工厂 **9B200/9B224→7C34返回D9830**。
9B3BC/3C0补全context **D94E0** 的SPSR4、SP=EAA70、ELR=9C254；
9B3C8真实发布TPIDRRO_EL0=D94E0。9B5F4原循环初始化全部64个head；
9B170真实分配首registry表 **D9450/capacity8**，9B468/46C发布ID0。
9B540实际入priority1队列，ready count1/mask2；9B584真实current=D9830。
随后9B5A0采用该record，完整scheduler-request路径将50AC28写1并返回。
callback9B824也通过真实A0224登记，未使用base/allocator返回服务。

精确分支依据是9B2D0的 **current sentinel4** 与stack-size0；
X23/X27成为0，9B580选择首current发布，9B5A0将X22设为record。
entry参数1被保存在context+8，并没有作为函数执行；9C25C `BLR X1`
本次访问次数0。因此完整constructor context仍保留dummy entry，
不能替代之后实际运行中的调用现场。原native IRQ/首次保存缺口继续保留。

独立C逐字节核对完整 **348B context、B0 record、64个ready head**，
registry的8项/ID/current/TPIDRRO核对通过。`restore-check.json`：
**guest0、202243B、PASS**。原9B3A0和新增94760 SPSel未知现场分别保存
为`native-CurrentEL-boundary.json.gz`、`native-SPSel-boundary.json.gz`。

实际返回Frame/RAM保存在`actual-System-Thread-factory-return.json.gz`。
再执行3条原外层指令，严格停 **7C40 `STR X8,[X19,#C0]`**，
X19=0、缺C0 backing。该receiver在7B84外层的7BC0由原X0保存，
7BC4调用完整1CB34配置构造器；本函数组件从7C14开始，未取得外层
真实configuration receiver。下一依赖是该真实对象及外层调用Frame。
当前checkpoint完整保留此严格Frame，没有补receiver或迁移旧factory栈。

函数profile显式指定 **CurrentEL4、SPSel1**，继承软件DAIF80和
有限clock规则（1MHz、初值0、每读+1，本次实际读取1次）。
没有默认CurrentEL；未指定SPSel的首次执行真实停在94760后，才以
显式SPSel1继续新后继。该软件函数profile留下request等待native IRQ
输入，本次没有SVC/ERET或伪造wait返回。

```text
python -B research/ane_ap_notify/bootstrap_adopt.py --current-el 4
python -B research/ane_ap_notify/bootstrap_adopt.py --current-el 4 --spsel 1 --continue-saved
python -B research/ane_ap_notify/bootstrap_adopt_check.py
```

恢复API：`restore_checkpoint(payload, artifact_root, directory)`返回
saved/bus/arch/frame/engine，guest0；当前PC7C40。实际工厂返回前的
Frame/RAM可从`actual-System-Thread-factory-return.json.gz`读取；
新Bus的线程/registry/ready/current均由该有序分支原指令生产，
旧有限7C300000 record没有获得context指针。
