# SPTM state2/event9 panic action

`612c8` 的完整可达例程只有六个机器字（24B）：读当前 CPU 指针，形成
`CPU+410`、`CPU+930`，从 `CPU+950` 载入 X0，随后 `612d8 WFE`，
`612dc B 612d8`。该例程没有调用，也没有返回或落入下一个例程的路径。
`612e0` 开始的相邻例程有独立入口；它的 `BL 872b0` 不属于本 action。

当前真实 CPU 为 `fffffff02709c030`。从已经认证到 action 的 checkpoint 继续后，
X0 为 `3fe40`，X8=`fffffff02709c440`，X9=`fffffff02709c960`。
`CPU+950` 是先前实际 `61054` 写入的 panic message 字段，原 checkpoint 的
`ordered_events` 中有宽度8、值 `40fe030000000000` 的写事件。
本次读取地址为 `fffffff02709c980`；它读取原 CPU 的保存字段。

## 实现

- `action.py`：完整六字指令映射、绑定同一 world/CPU/register projection 的 MRS、
  WFE 原 PC 边界，以及 live route 的 `attach()`/`resume()`。
- `action.c`：可读 C 语义，显式 CPU/read/WFE services；包含 WFE 后的完整回边。
- `check.py`：恢复已保存的 producer RAM，加 panic checkpoint overlays，恢复 native
  Frame/FrameView、selected-world caller、SP banks、串行 domain 和寄存器 projection。
  `attach()` 和实际执行前后保持 Frame、RAM、domain、projection 对象身份相同。
- `../sptm/startup.py`：新增 WFE provider 分派；缺 provider 时在原 PC 停止。

在 `staged_panic.py` 的 live route 抵达612c8后，可直接继续：

```python
from research.sptm_panic_action import action
action_arch = action.attach(route, projection)
action.resume(route, token)
```

`resume()` 在 `fffffff0270612d8` 抛出 `OwnerPACError`，
原因 `NEED_EXPLICIT_WFE_ARCHITECTURE_CONTEXT`，Frame 保留该 PC。
架构事件记录 `retired=False`、X0诊断值和若完成时的下一PC/回边。
真实 event register、WFE trap控制、异常/唤醒来源尚无输入；需要补齐这些输入才能执行WFE。

## 新增检查

```sh
/home/researcher/apple-research/.venv/bin/python -B research/sptm_panic_action/check.py \
  --artifact-root "$APPLE_RESEARCH_ROOT"
```

默认起点：`runs/sptm-cpu-panic/20261209T232359.741174Z/checkpoint.json`。
新增三例均通过，uid1001：

1. 原 checkpoint 连续到612d8，X0=`3fe40`，CPU state仍15、CPU+410仍2。
2. 显式仅修改CPU+950为`fedcba9876543210`，实际LDR读取该值。
3. 缺CPU寄存器输入时保留612c8现场。

三例均与 Unicorn 原机器字和编译后的可读 C 比较全部 GPR、SP、PC、NZCV、
全部 SIMD、完整RAM、数据访问顺序及寄存器/架构事件。编译流额外有取指核验事件，
事件对比仅去掉因此产生的 domain sequence 索引差异。
原字来自指定SPTM镜像，六字逐一核对，反汇编与控制流写入 `source-receipt.json`。

证据：`runs/sptm-panic-action/20261210T072308.702803Z/{checks.json,checkpoint.json,source-receipt.json}`。
`checkpoint.json` 保留 producer RAM引用和原 overlays，只更新已经执行后的 Frame，
增加 `parent_checkpoint` 和 `action_result`，可直接恢复612d8现场。

主例全部输入沿用父checkpoint：实验EL1 guarded world、CPU寄存器绑定、有效key、
SP banks、staged fetch token及原硬件handoff声明。本action没有新增RAM或架构值。
另外两例的输入变更分别记录于 `explicit_inputs`。
