# 真实 8efc8 请求调度与 602cc 认证调用现场

`dispatch.py` 接通实际请求选择器、APIA 认证调用、76300 发布者和调用者返回。
它扩展 `startup.py` 的目标指令执行器，在同一 Frame、CompletionMemory、串行 domain 和 fetch epoch 上执行；
每条指令仍核对 backing 中的目标字。`dispatch_words.py` 包含本轮新增的157条目标字，检查直接绑定原始 payload。

## 目标证据与实际执行

原始来源为外部 P 的 `firmware/sptm.t8132.release.im4p.payload` 和
`reconstruction/monitors/sptm-complete.asm`。

- 8efc8..8f1b4：完整请求选择函数，实际 PACIBSP、参数检查、类别跳转表、索引、LDR、栈恢复、AUTIBSP，
  然后尾调用602cc。输入请求`100000001`的类别1/索引1选择表`5b930`的槽`5b938`。
- 该槽原始 authenticated fixup 为`8010000000072300`，image base=`fffffff027004000`，
  指向`fffffff027076300`，APIA selector0、diversity0、addrDiv0。
- 602cc..6034c：完整调用现场。保存真实FP/LR，从同一CPU结构实际加载X0..X7，
  根据nesting选择DAIF；60320 `BLRAAZ X11` 以APIA、modifier0认证刚读出的指针，产生真实LR60324。
- 76300随后完成既有匹配页的kind33→5、PTE `2000ff`→`2000a3`、TLBI/DSB/ISB，
  在7633c真实LDSETL发布bit14，shared word由`100`变成`4100`。
- callback实际RETAB到60324；实际DAIFSet、返回寄存器保存、FP/SP恢复、RETAB回602b0。
  8efc8、602cc、76300的签名、入栈、恢复和认证均由该目标路径执行。
- 真实602b0/event5后继继续到75cc8，保留callback返回X0=`fffffff0270b0050`，
  在`NEED_EXPLICIT_PHYSICAL_FIRST_AVAIL_PARAMETER`停止。该值没有被改作物理first_avail。

PAC算法与认证失败处理复用[已有QEMU来源说明](owner-pac-source.md)。
错误APIA保持60320和未调用callback的现场；当前支持子集将认证失败明确停止。

## 剩余输入

请求本身、当前EL/guarded与DAIF/SP banks、CPU结构、有效实验APIA/APIB、
区域表/metadata/PTE/TLB初态仍是显式输入。检查复用此前保存的区域表输入记录，未重跑旧案例。
authenticated fixup的运行时签名由明确的实验loader输入发布，同一backing中随即被目标LDR消费；
真实目标loader未在该实验执行。当前实验采用EL1 guarded、QARMA5/base，真实设备上下文仍未知。

新路径去掉了host直接选择76300和直接设置其调用参数/DAIF/返回现场的边界。
初始请求入口和返回到602b0的继续点仍是显式调用边界。

bit11的真实发布者已定位为89ed8函数中的8ac1c `MOV W8,#800`、
8ac20 `LDSETL X8,X8,[X24]`。89efc取得a53f8，89f04读取状态，89f08要求bit9，89f10要求bit11尚未发布；
其前序还包括87334分配、87de4映射及72440/726a0设备树调用。
本轮选择更近的真实callback调度闭环，89ed8函数和bit9前置生产者待实现。

## 新路径结果

[3 PASS，uid1001](../../runs/sptm-dispatch/20261209T230409.946695Z/checks.json)：

1. 实际请求调度和调用现场到60320，缺有效APIA时保留原PC，bit14尚未发布。
2. 错误APIA在同一60320认证失败，Frame和shared word保留。
3. 补全显式有效APIA后从原PC恢复，真实发布bit14并恢复调用现场；继续到75cc8物理参数边界。

```sh
python3 -S -B research/sptm/dispatch_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

外部依赖沿用`adapter.load_artifacts`，另读取已保存的
`runs/sptm-startup/20261209T224652.422515Z/checks.json`中实验内存输入；新输出位于`runs/sptm-dispatch/`。
# 后继：完整请求入口

`../sptm_request_lifecycle/` 已接真实6088c入口和event2；该输入实际经过
state2→3→2，完成时选择60b64异常返回动作。旧state2直入decoder的局部case
选择60eb4/75cc8，其启动上游仍待接。两入口分别保留；新边界为60be0 GXF返回寄存器写。
