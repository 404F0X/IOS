# Owner PACIBSP → stack → RETAB

目标 `P/reconstruction/monitors/sptm-complete.asm:48619–48625,48886–48892`：

- `8f7a8 d503237f PACIBSP`，使用入口 SP 为 modifier、APIB 为 key，对 X30 签名。
- `8f7ac SUB SP,#0xc0` 后，`8f7c0 STP X29,X30,[SP,#0xb0]` 保存签名 LR。
- `8fbd4 LDP X29,X30,[SP,#0xb0]` 恢复签名 LR，8fbe8 恢复入口 SP；
  `8fbec d65f0fff RETAB` 用当前 SP 与同一 APIB 上下文认证返回目标。

`owner_pac.OwnerPACArch` 只接管这两个确切 PC，并读取同 backing 目标字核对。
入口真正改写 X30；返回真正重新计算 PAC，不用原 LR 相等比较或影子签名栈认证。
`owner_after_metadata` 消费返回的认证分支目标，而不是把签名 LR 直接用作 PC。
RETAB 保留签名 X30，符合 QEMU 的 combined return 翻译。

## 来源和认证失败

认证代码改写自 [QEMU v9.2.0 pauth_helper.c](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/pauth_helper.c#L388)：
本地缓存 `P/reconstruction/firmware-runtime/apfs-vnode-pagein-r77/qemu-v9.2.0-pauth_helper.c`，
`pauth_original_ptr` 388–399、`pauth_auth` 408–448、APIB enable/trap 500–507、
`pauth_autib` 559–570。`keynumber=1`，VA48/TBIoff 比较掩码为位48–63但排除位55。

- base：比较原始 PAC；错误时 QEMU 把 error_code 2 写入候选目标的位62:61。
- PAuth2：按 QEMU 将 PAC 与签名指针 XOR，得到成功目标或错误目标。
- 当前后端在认证失败时保留原 Frame，明确停
  `UNSUPPORTED_OWNER_RETAB_AUTH_FAILURE_BRANCH`，记录 QEMU 候选结果；
  未实现错误目标取指/异常路由，也不将错误返回当作成功。

[QEMU translate-a64.c:1635–1642](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/translate-a64.c#L1635)
的 `trans_RETA` 将认证结果交给 PC，保留 X30；该源码已直接读取。
QARMA primitive/AddPAC 复用 `research/txm_pacia/qarma.py` 的既有实现和已确认对照。
本次新认证适配遵循原作者 `Copyright (c) 2019 Linaro, Ltd.` 的
LGPL-2.1-or-later，完整许可见 [COPYING.LESSER](../txm_pacia/COPYING.LESSER)。

## 显式实验输入

config 必须完整提供：`algorithm` QARMA3/5、`version` base/v2、APIB 的两个64位 key 字段、
`key_name=APIB`、VA48、有效 instruction TBI off、显式EL1或guarded EL2、所选世界的
有效EnIB开启状态、EL2/EL3存在性和HCR.API/SCR.API trap 控制；FPAC/FPACCOMBINED、
BTI、GCS、PAuth_LR 均明确关闭。EL2还要求 `el2_enabled=True`、`guarded=True` 及
`key_scope=caller-supplied-effective-APIB-for-selected-world`；key数值必须已经是调用者
提供的所选世界有效key，不根据EL或APCTL推导。EL1原有配置仍为明确的EL1实验。
SP 必须是显式64位值并16字节对齐。认证时完整配置必须与本次签名上下文一致。
缺配置默认在 owner 入口停止。

`lab_config` 为公开合成实验配置；真实 M4 算法、APIB key、控制寄存器及 SP 来源仍待绑定。
其他 callee 的 PAC、CPU/TLB 等继续使用先前显式 fixture，owner 两处已由软件算法替代。

## 新增检查与下一边界

```sh
python3 -S -B research/sptm/owner_pac_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

[20261209T212800.665835Z，2 PASS + 12 auth 对照](../../runs/sptm-owner-pac/20261209T212800.665835Z/checks.json)：

- 从真实 owner 入口执行，入口 LR `fffffff027060324`、SP `fffffff0270c8000`；
  QARMA5/base 实验签名 `dbf9fff027060324` 被目标 STP 写入 `fffffff0270c7ff8`，
  目标 LDP 恢复后认证成功，PC 返回 `fffffff027060324`，X30 保留签名值。
  ISB fetch gate 消费当前 epoch，然后停在真实后继 `MSR DAIFSet,#15`，
  原因 `NEED_EXPLICIT_CALLER_DAIFSET_STATE`；下一轮需要实际 DAIF bank/context 输入。
- 只翻转已保存签名的位48，真实 LDP 恢复后认证失败，停8fbec，未执行返回分支。
- 从缓存抽取未修改的 QEMU `pauth_original_ptr/pauth_auth` C 函数体独立编译；
  两种算法 × 两种版本 × 正常/错误SP/损坏PAC，共12次新认证结果全部一致。
  C 声明将 VA48/TBIoff、无 FPAC 和 APIB keynumber 明确固定为相同实验输入。

初次检查把 STP 的 PC 断言误写为8f7c4，已按实际指令8f7c0修正；失败目录保留。
既有检查结果直接复用。

## EL/guarded key范围的限定修正

目标owner两条PAC指令本身不包含运行EL；同镜像 `60a5c MRS CurrentEL`
读取动态值，`8f24c MRS SCTLR_EL12` 表明存在EL12访问代码。静态字节没有给出
本次owner运行的CurrentEL、guarded状态或有效key数值，目标实机绑定继续未知。

本轮直接读取此前固定的m1n1提交
`1c6e5d8914628250709350418546f6bdc426f8cd` 的这些窄范围：

- [`hv_sprr.c:59–85`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L59)
  明确区分虚拟化宿主上的EL1/GL1与向XNU/SPTM呈现的EL2/GL2；不能把这个Mac模型
  的物理EL1当作目标iPad owner的运行EL。
- [`:218–245`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L218)
  注明真实APCTL可启用附加key，m1n1用开启标准SCTLR PAC keys作近似。
  [`:1278–1300`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1278)
  保存/恢复标准APIBKEY_EL1，
  [`:1336–1355`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1336)
  在世界切换中为SPTM/XNU选择mmu_el20。这些实现没有给出目标M4 guarded effective APIB。

EL2 PAC执行规则有直接来源：上述QEMU缓存 `pauth_check_trap:464–485`
只在 `el < 2` 时检查HCR.API，在 `el < 3` 时检查SCR.API；
`pacib:500–507` 和 `pauth_autib:559–570` 依当前EL检查有效EnIB并使用APIB。
因此本有限provider新增显式guarded EL2配置：EL2不套用EL1的HCR.API trap，
EL3/SCR.API检查仍然生效。Apple世界/key选择由调用者提供的有效key契约限定。

[新增1例PASS](../../runs/sptm-owner-pac-el2/20261209T214056.601881Z/checks.json)：
EL2、HCR.API=False、无EL3、明确实验有效key时，执行owner入口PACIBSP/实际五组栈保存、
恢复/SP回退和RETAB，认证目标为 `fffffff027060324`，签名X30保留；另在同一新增case内
确认EL1/HCR.API=False、EL2/SCR.API trap及EL2缺key_scope均停止。

```sh
python3 -S -B research/sptm/owner_pac_el2_checks.py --artifact-root "$APPLE_RESEARCH_ROOT"
```

这是EL2的入口/尾声组件案例。已有完整owner→TLBI→ISB案例继续标为EL1实验；
本轮没有将EL2 PAC配置拼接到仍要求EL1的有限TLBI provider上。原2例及旧auth对照复用。
