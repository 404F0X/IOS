# PE BootArgs → PE_state → SecureDT 的真实前缀

`pe_bootstrap.c` 按公开 `pexpert/arm/pe_init.c:406..438` 的算法实现21G93目标
`PE_init_platform@8702E2C`，逐访问保留目标PC。完整软件案例执行至实际内部边界
`8702F60`：`status=0`、`returned=0`、`reached_dt=1`。随后还有其他平台初始化，
此接口没有把该边界声明成完整PE函数返回。

## 已完成的生产链

- `8702E60` 实际读取 `PE_state.initialized@7AD54C8`。fresh分支由目标
  `8702E9C` 写mode输出，`8702EAC` 写initialized，`8702EB0` 发布BootArgs指针。
- `8702EB4/EB8` 从BootArgs+60读取DT地址并发布head→`7AD5560`。
  `8702EBC/EC0` 从+68读取32位长度，零扩展写64位size→`7AD5570`。
- `8702EC4..2F00` 从真实调用者BootArgs读取video的+28/+30/+38/+40/+48/+50/+52，
  写入baseAddr、rowBytes、width、height、depth、rotate、scale和display。
- `8702F14 → strlcpy@8125FCC` 实际通过Bus读取KC中的pixelFormat字符串，执行
  真实vector strlen的读取次序及其mask/index表，再执行25字节short memcpy路径。
  pixelFormat由这些读写产生，C没有直接安装host字符串或完成PE字段。
- 接着在同一个Bus、同一个当前SP调用现有 `vm_secure_dt_reference` 的
  `8702F1C` 入口；该helper在 `2F24/2F28` 重新读取PE head/size，再执行真实
  SecureDT initializer的root/size/end/ready写者至 `8702F60`。

源文件中两个未覆盖的memcpy大块/重叠分支保留真实PC边界；本目标immutable
pixelFormat固定24字符，实际走short路径。`vm_initialized != 0` 时保留真实
`8702E70 → 87026C4` 的其他平台初始化依赖。

## 可在其他组件的同Bus调用

固定C接口见 `pe_bootstrap.h`：

```c
vm_pe_bootstrap_reference(bus, entry, registers, sp, return_pc,
                         7, invoke, opaque, &result);
```

entry=`K+8702E2C`，X0=0，X1=调用者BootArgs；profile7为inactive PAuth、opaque
return的明确软件CPU ABI。接口内部只完成前缀，`return_pc`不把F60转成完整函数返回。
链接 `pe_bootstrap.c` 和 `secure_dt.c`。所有runtime读写经过传入Bus。

`pe_bootstrap_check.py` 提供root组合所需的独立API：

```python
words, decoded, receipt = bind(k)
declare_inputs(k, c)
c.update(abi(c, boot_args=BOOT_COPY, sp=stack_top, return_pc=return_pc))
```

`declare_inputs`只加入PE cold/raw输出backing、原immutable字符串和strlen表，
以及CC-filled SecureDT输出storage。BootArgs、DT字节和stack由调用者另行声明。
所有重叠字节必须一致，否则抛错；它不会设置BootArgs的DT地址、PE head/size或
SecureDT ready。目标前缀在F60之前没有stack-canary读取，无需补造canary。

PE_state使用公开C未显式初始化全局的cold零声明作为明确fresh软件输入；
缺initialized的独立scope保留原严格停点。BootArgs的video值及DT地址属于本次
软件函数ABI，未作为设备实际交接地址登记。

## 新实验与结果

全部原target先于C保存于 `Q/pe-dt-bootstrap/`，再编译独立C比较。
现成WSL执行：

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/pe_bootstrap_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/pe_bootstrap_check.py
```

`checks.json` / `C/checks.json` 的四个新scope共 **212条新原指令**：

| 输入 | 原指令 | 实际停止 |
|---|---:|---|
| initialized字段缺失 | 13 | 8702E60，缺7AD54C8/4B |
| BootArgs DT pointer缺失 | 23 | 8702EB4，缺调用者+60/8B |
| BootArgs video缺失 | 27 | 8702EC4，缺调用者+28/8B |
| 完整显式软件BootArgs/tree | 149 | 8702F60，reached_dt=1 |

完整案例比较45个公共有序访问和300708字节适用RAM；三个缺项案例保留所有前序实际
写入并对齐strict PC、地址和宽度。所有案例的architecture/device事件为空。
callee-save/return私有stack不参加RAM比较；PE、DT输出和全部其他适用输入RAM都比较。
原guest只执行这四个新增scope，旧ANE或启动实验没有重跑，也没有导入旧Bus RAM。

## 原DT输入与更早BootArgs copy

外部输入是 `P/firmware/DeviceTree.j717ap.im4p.payload`。检查器直接复用原
`sptm_startup_memory/device_tree.py::project_template`，只清property-length bit31并
记录全部变更。投影是软件loader输入适配，不能生成模板缺少的运行期chosen属性。

本目标更早真实链为 `814F6D8..6EC` 将完整0x480字节BootArgs复制到 `79D89E8`，
`814F6F4` 发布指针，随后 `814F818..820` 用该复制结果调用PE。本模块可直接接受
`X1=79D89E8`；root负责从同一个更早软件Args输入产生该copy，不能搬ANE独立Bus结果。
SPTM版prot_init之后从PE直接读取head/size，`PE_slide_devicetree`属于另一条启动路径。

后续依赖为F60之后的平台初始化及模板缺失的运行期chosen数据；完整PE启动和原生
BootArgs/物理内存交接不在本次已完成前缀内。
