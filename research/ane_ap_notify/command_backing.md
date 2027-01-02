# H16 command backing 原生分配续接

从已通过 NID 现场的原初始化 Frame `6e984` 继续，在**同一保留 task-method Bus**上实际尝试分配 command backing。继承 heap 的唯一剩余空闲块只有 **7096B**，目标请求 **45695B**、所需块 **45704B**；原 allocator 实际扫描后返回 NULL。目标随后进入 runtime heap 获取/初始化路径，停在 `9f328` 读取运行期 stack guard `d9cb0` 的严格边界。新增 **128 条目标指令 PASS**，新输入 RAM 为 **0B**。

## 原写者、尺寸和消费布局

固定目标仍为 H16 RTKit 2419.140.12，UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`。绑定原字和反汇编在 `Q/ane-command-backing/map/source-receipt.json`、`dependencies.asm`。

| 原地址 | 实际操作 / 静态定位 |
|---|---|
| `6e984/6e988/6e98c` | 实际执行 `W0=0x41, W1=0x2bf`，调用原 `93bec`，即 65×703=45695 字节。 |
| `93c20..93c40` | 实际执行溢出检查、乘法，调用原 `9a3c4`，先消费 inherited heap `75040000`。 |
| `9a3e8..9a420` | 原 allocator 以 `(size+15)&~7`、最小32计算所需块45704；实际读取 heap+90 的唯一块 `75042000`，header=`1bb9`，块长7096，next=NULL，返回NULL。 |
| `93c7c..93ca4` | 实际释放 heap mutex，走 NULL 后备分支至 `9f688→a5874→9f300`。 |
| `9f328` | **当前实际停止**：`LDR X8,#d9cb0`，缺8字节运行期 stack guard。保留原Frame/栈；未填入既有其他有限测试常用的 canary。 |
| `9f334/9f33c` | 静态后续：获取 runtime heap mutex `50ac70`，读取 runtime heap 全局 `50ae20`。这些状态在当前 Bus 中仍缺失。 |
| `9f388..9f420` | 静态真实 runtime heap 初始化写者：建立全局 `50ad40` 的 heap 状态，并由 `9f408` 发布到 `50ae20`；再调用 `9f2ac` 加入静态库存区间。该分支尚未执行。 |
| `6e990` | **原 object+1ff8 发布者**：`STR X0,[X19,#1ff8]`。分配仍未返回，此写者尚未执行。 |
| `6e9e0..6ea74` | 静态 command 构造循环：以64字节对齐后的 backing+40 起始，步长280，索引0..40；写 command 首字以及+200/+220/+240/+260/+268模板。 |
| `76f20..76f38` | 静态消费端原字：`command=(backing & ~0x3f)+NID*0x280+0x40`，`76f38` 将真实 command 地址写 descriptor+10。 |

普通 NID 池已生产的编号范围是1..63；command 初始化循环含索引0..64。表中 backing 写者、循环和 descriptor 关联属于本次绑定的真实后续，执行与静态定位已分别标明。

## 保留现场与下一依赖

`checkpoint.json`保存续接后的 initializer Frame `9f328`、原 `76f20` NID submit Frame、原槽发布 Frame、旧两个暂停 producer、完整继承 RAM 和本段写入结果。原 NID=1 与事件结果保持继承状态；此次没有再次运行旧2954条路径。

object+1ff8 继续缺失，原 `76f20` 没有取得 command 指针。本组件只在目标实际发布该字段后才恢复该消费 Frame。下一依赖是 runtime heap 获取路径的真实 guard/lock 状态及库存初始化；本次原 heap 余额不足已经由实际分配排除。ANEH/program backing、parsed descriptor 来源和 IOVA 仍保留原依赖。现有有限 heap/thread/parsed descriptor/clock-return ABI 继续标记，独立 AP DMA/config/allocator Bus 继续保留原停止点。

启动库存现已定位：`83c8` 读取 `d9cd0`，以 `50c0d0` 为候选起点，经 `2c644` 取得区域，再由 `8430` 调 `93db8`。后者检查区域长度大于 `100000`，在 `93df4` 固定传入 `80000` 字节，由 `93df8→9f2ac` 加入runtime heap；剩余区域在 `93ea8→99f98` 加入另一heap（全局指针 `50a408`）。所以本分支7096B余额不足指向缺失的启动库存生产链。原字303词及输入边界在 `Q/ane-runtime-heap-boot/discovery.json`；`d9cd0`的镜像模板值`700000`尚未作为运行态输入。此结果是静态绑定，未执行区域分配或扩充原heap。

## 实际命令和检查

初次调用不带 `--resume`，新增原字映射后仅续接停止 Frame：

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/command_backing.py --payload /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload --artifact-root /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/recovered-artifacts --source-checkpoint /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-nid-producer/checkpoint.json --base-map /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-task-slot-producer/map --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-command-backing --resume
```

`checks.json`：PASS，128条新增目标指令（115+13），Unicorn比较全部GPR/SIMD/SP/PC/NZCV、完整组件RAM、顺序写字节；新增映射184原字、unsupported为空。已通过旧NID/槽/池路径执行数0。

```powershell
C:/Python314/python.exe -B -X utf8 research/ane_ap_notify/command_backing_check.py --output C:/Users/Color_Fox/apple-research-generated/20261210/ane-command-backing
```

`provenance.json`：PASS；离线核对36次原写入、21次原读取、完整最终RAM；确认实际读取并耗尽现有空闲链、原heap块字节未变、heap mutex释放、backing字段缺失、原消费Frame和144B live stack保留。目标指令重执行数0。
