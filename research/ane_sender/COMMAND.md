# dispatch2 的实际命令循环

从已采信 `runs/ane-sender/checkpoint.json` 的23dec继续，新增885条目标指令，复用9097条。
原barrier检查直接加载，不重跑。

## 实际结果

23dec→9108实际入队原node304e08。queue通知触发调度，较高优先级worker抢占仍可运行的sender；
selector/ERET恢复worker保留的等待栈。worker2557c实际出队，25720通过派生manager的
vtable+98进入171e4；真实index2跳转到172dc，再调用完整17a9c。

17a9c实际分配并构造inbound610b28/outbound6109b8，分别绑定原SET2映射得到的
250000/10c0及252000/20c0。inbound注册IRQ68、token30806，callback26110；
其通知地址50160098c来自原SET2调用者的常量，outbound通知地址6e6f746966790000、
值13579bdf保留原AP packet输入。

实际配置字节和endpoint state均变1，queue read/write均2，history[1]=2、处理计数2。
worker经9a99c signal原manager reply701010为1后实际阻塞，再由scheduler恢复sender；
sender的9ab40 CAS将reply1→0，23dec返回1a7f8，X0=0。
该自然调度在sender进入reply wait之前处理完命令，reply wait因此走已有信号的快路径。

同Frame/Bus的下一段从1a7f8继续，真实mutex释放及1a72c函数尾返回407c8，X0=0、
SP304f40、mutex owner0。下一指令读取controller+178的伴随组件；旧controller fixture
此字段仍是AA，这是当前对象来源边界。controller+244仍0，尚未完成整个控制器后处理。

## 本轮接入的上游依赖

原manager启动fixture使用基类vptr D4938，其+98会进入24a58的未实现方法诊断。
新增真实派生constructor块144a4..144b4发布D4508；14594..145a0清空endpoint0
ring/configured槽；14744..14758清空endpoint记录并发布header-init=1；
14768..14778清空命令计数。保持已有manager队列、worker、sender栈和mutex。
这些是分阶段constructor块ABI，尚未执行完整派生manager constructor。

IRQ68要求真实registration manager。执行完整8acc→276e0构造4个bank，
通过真实calloc/heap创建全部IRQ描述符和空闲链，27720发布5085d8，8ae8发布派生vptr。
27d88真实取free descriptor、安装26110及ring上下文。

8bc4/8ce8把IRQ68转换为HAL key10068；97784/979c8和实际hashmap实现分配并登记
callback8a98与argument68。976b8/97a18在本地register backing的a0c/a8c各写100，
完成这次有限模型中的disable/enable访问。

明确上游输入包括：原snapshot的有限heap；预构造parent descriptor；可选registration
字段47a0=0；两个AP shared backing；IRQ对象存储及名字、singleton初始0；
目标原始HAL对象/vtable；inactive IRQ id=ffffffff、flag0、8个空hash bucket及尾指针；
实验register base790000、其0x2000字节初态0。该base是显式模型地址，未绑定M4设备。
没有注入allocator、registration或命令返回值。

新增PRFM在功能RAM模型中作为无GPR/RAM副作用的hint；完整IRQ constructor原字对照覆盖它。

## 证据与新增检查

- `runs/ane-command/checks.json`、`checkpoint.json`：真实命令应答后1a7f8现场，连续接入PASS。
- `runs/ane-command-return/checks.json`、`checkpoint.json`：真实mutex释放、1a72c返回407c8，PASS。
- `runs/ane-command/oracle-checks.json`：完整IRQ constructor和mask helper两例与Unicorn原字对齐，比较全部GPR/SP/PC、写入顺序和最终写入字节。DC ZVA按同一PC的完整字节集合比较，排除引擎内部写粒度差异。
- `runs/ane-command/state-checks.json`：直接读取上述snapshot/trace，独立检查queue/history、两ring参数、IRQ/HAL callback链、reply1→0及mutex释放，PASS。
- 两段`trace.json`：访存及真实SVC/ERET；`map/source-receipt.json`记录新增机器字。

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/build_command.py --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-sender/map --output runs/ane-command/map
$PY -B research/ane_sender/continue_command.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-sender/checkpoint.json --artifact-root "$P" --map-directory runs/ane-command/map --output runs/ane-command
$PY -B research/ane_sender/continue_return.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-command/checkpoint.json --artifact-root "$P" --map-directory runs/ane-command/map --output runs/ane-command-return
$PY -B research/ane_sender/check_command_oracle.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-sender/checkpoint.json --artifact-root "$P" --map-directory runs/ane-command/map --output runs/ane-command
$PY -B research/ane_sender/check_command_evidence.py --command runs/ane-command --returned runs/ane-command-return --output runs/ane-command
```
