# 同祖先 PE Frame 与 DT 查询的真实依赖

前三个普通tunable已自然完成，第四个DT callback停在 `8700a94` 读取未生产的 `DTInitialized@7ad53f0`。`startup_dt_producer.py` 沿同Bus祖先取回 `typed-policy-startup/publish-command-line.json.gz` 中的原PE Frame，直接使用当前callback Bus的RAM、PAC软件profile和寄存器bank；祖先内存只用于确认未覆盖的原PE栈，未复制到当前Bus。

实际PE Frame停 `8702eb4: ldr x9,[x19,#0x60]`，X19=`4d0000`。恢复后首次尝试即严格缺少 `BootArgs.deviceTreeP@4d0060` 的8字节。退休原指令0条、尝试1条，RAM与Frame的通用/SIMD状态保持原值；Unicorn对照停在同一未退休指令边界。Unicorn的失败read hook会把目的寄存器改成backing零，因此不能执行缺失读取后拿这个零当作架构状态。

Q的 `typed-startup-dt-producer/checkpoint.json.gz` 保留PE和原DT callback两个Frame；`checks.json` 记录PASS的是这次恢复、严格缺失输入及状态保持，DT初始化尚未执行。目标PE→内联SecureDTInit的后继43词已绑定在 `map/` 中，后续按实际BootArgs字段恢复。

目标控制流：BootArgs `+60/+68` → `PE_state.deviceTreeHead/Size`；随后消费video `+28..58`；`8702f1c..8702f60` 消费PE字段并发布DTRootNode、DTSize、DTEnd、DTInitialized。公开依据为 `pexpert/arm/pe_init.c:406` 和 `pexpert/gen/device_tree.c:236`。

当前未提供实机BootArgs的DT地址、长度、video与运行期chosen补充；固件DT模板留在外部资产，没有改写BootArgs、PE_state或DTInitialized。此前ANE独立Bus的PE/DT结果保留独立来源。整体启动及本PE调用仍待真实输入。

本目标的XNU在SPTM配置下的启动路径在 `a8c4068/6c` 保存入口参数，`814f6d8..6ec` 将传入的完整 `0x480` 字节BootArgs复制到 `79d89e8`，`814f6f4` 发布全局指针，再由 `814f818..820` 调PE。`deviceTreeP/Length` 在这条路径原样复制；本组件的 `4d0000` 地址不是该原生复制目标。公开依据为 `osfmk/arm64/sptm/start_sptm.s:136`、`arm_init_sptm.c:621`。另一条arm_vm路径的 `PE_slide_devicetree` 更新PE字段，不能替代当前交接输入。

前驱闭源SPTM main是另一处复制：`7368C`明确传入长度`0x488`，目标为`S+58258`，见[实际main复制](../vm_bootstrap/sptm_main_bootargs.md)。公开ARM64 XNU `boot.h`及固定m1n1的revision3结构止于`memSizeActual@0x478`，总长`0x480`；SPTM输入末尾额外8B的字段语义仍缺依据。两个复制长度按各自实际调用域保留。

实现或输入改变后才运行：

```sh
python -B research/typed_heap/startup_dt_producer.py --q "$Q"
```

本次首次目标尝试已有 `native-pe-target.json.gz`，修正oracle的缺失读取边界后直接恢复该现场，未重跑原排序、日志、callback或PE前缀。
