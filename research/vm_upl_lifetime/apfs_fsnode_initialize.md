# APFS fsnode 初始化组件

目标21G93原字绑定的 `A708E00` 分配前入口与 `A708E0C..A708EEC` 分配后内部入口，
通过同一个PC-aware `mapper_bus` 实现。每次持久读写保留真实PC，LSE计数在明确单CPU
软件ABI中执行；锁初始化直接实现目标函数，不返回虚构的allocator/锁服务成功。

## API 与依赖

`apfs_fsnode_initialize_reference(bus, entry, x[31], sp, profile, invoke, opaque, result)`。
profile=7明确serialized LSE、PAuth inactive和opaque return ABI。

- PRE `fffffe000a708e00`：读 `AE14D20` 的native zone handle，进入真实
  `zalloc@808DE20`。若库存不足保留实际strict PC和缺失地址。
- POST `fffffe000a708e0c`：X0指向调用者显式提供的raw0x1A8字节storage，不能传入
  完成fsnode。首条MOV把它保存在X26。SP+28是实际临时发布槽，也是本比较的逃逸栈数据。
- 目标逐段清零整个对象，再写header `0x01A80103`、三RW锁（+A0/+170/+180）、
  一个mutex（+198）、accounting及最终 `fsnode+98=1<<44`。
- 原全局 `AE14DE0` 是allocation-accounting counter；`AE14CF0` / `AE14CE8`
  为RW / mutex group指针；`AE14CE0` 为attribute指针。真实RW锁常量来自KC `700DA10`。
  这些依赖必须属于调用者的同一个Bus。
- `A708EEC` 是本组件内部边界；不返回完整fsnode/vnode创建成功。
  NULL分配结果跳到当前未支持的真实失败分支 `A708FD4`。

软件既有lock-group输入单独标记，与native APFS模块启动分开。两个完整constructor
案例从raw CC storage出发，group/attribute是明确的调用者依赖；没有引入旧STAGED、
既有fsnode、软件PAC tokens或假装allocator返回。Native/group缺项各自保留独立原停点。

## 已执行结果

`Q/apfs-fsnode-initialize/checks.json`：5个新case、376条新增原指令。

| case | 原指令 | 实际停止 |
|---|---:|---|
| native PRE | 1 | A708E04，缺AE14D20/8B |
| raw POST | 29 | A708E80，缺AE14DE0/8B，前序清零已保留 |
| POST + explicit accounting | 36 | A708E9C，缺AE14CF0/8B，header与临时指针已产 |
| POST + explicit existing caller groups | 145 | A708EEC，完整constructor片段 |
| 同上、group参考计数开启/attr10000 | 165 | A708EEC，参考计数真实1→5 |

独立C逐有序访问、全部适用RAM、strict/架构事件/设备访问完全一致。
两个完整案例分别比较101/109个有序访问及540字节RAM，实际RW count=3、mutex count=1、
allocation counter=0x1A8；参考计数开启案例的RW mode=0x40，默认为0x42。
所有原target先保存，C结果随后单独保存；没有重跑旧APFS/UPL/VFS通过案例。
栈中callee-save/return slots为private，但SP+28的fsnode指针参与比较。

## 与 VREG pageout 的关系

该constructor能生产pageout先读的 `fsnode+98`。header低字节3是内部对象标记，
不是 `vnode.v_type`。`fsnode+88` 在此仍为0，`fsnode+20` 反向vnode指针也仍为0。

后继 `A709054` 需要实际source vnode/inode：`A709194` 读source inode+88。
它在 `A709458` 把VREG=1写入vnode_fsparam，`A709468` 放入fsnode和vop，
`A709498→vnode_initialize@81A9158→81A350C`，再由真实 `81A3F9C` 写vnode+E0；
成功后 `A709690` 写fsnode+20。源inode/xfield及native zone/group仍是上游依赖。
主mount的另一个root fsnode在A781738写类型3/mode41ED，是目录，不可替换此VREG路径。

运行入口（仅实现或输入改变时）：

```sh
/home/researcher/apple-research/.venv/bin/python -B research/vm_upl_lifetime/apfs_fsnode_initialize_check.py
```

`--targets-only` 先保存原目标；`--reference-name` 可保留失败C并写新比较目录。

## PRE wrapper tail-call 修正

PRE 真正执行 `A708E08 BL 808DE20`，wrapper 的 `808DE24 LDP` 读取zone/stats，
`808DE30 B 8088EB0` 保留LR。暴露最终allocator时，现传递
`pending.pc=808DE30,target=8088EB0,return_pc=A708E0C`。

新增 `--wrapper-pending-only` 只执行一个明确的不足zone库存调用者ABI：供应zone handle及
view内两个指针，实际zone/stat库存保持缺失。8条新原指令停在8088EB0，独立C匹配
3个有序读、456B适用RAM和strict；两个固定branch原字与最终LR共同核对pending。
通用raw runner按LR-4生成的旧pending元数据原样保留，以最后实际B指令确定真实call PC。
结果：`Q/apfs-fsnode-initialize/wrapper-pending/checks.json`，
`PASS_WRAPPER_TAIL_CALL_AND_APFS_RETURN`。此前5个scope未重跑；总新增原词为384。
