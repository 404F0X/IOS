# H16 stack guard 的真实 STKG 生产者

原runtime allocator停在 `9f328` 读取 `d9cb0`。目标启动链 `0→204→94920` 在 `95054` 调 `93510`；后者从patchbay记录读取长度，再尾调原 `memcpy@936d0` 将guard字节复制到 `d9cb0`。真正8B写者为 `937fc`，源读取为 `937f8`。

|字段|目标地址|含义|
|---|---|---|
|tag|da880|FourCC整数53544b47（STKG），镜像小端字节474b5453|
|length|da884|启动时加载的u32长度|
|data|da888|启动时加载的guard字节|
|destination|d9cb0|runtime读取的guard存储|

镜像中的记录为 `474b5453 08000000 ff0a000000000000`；`aff`是固件模板初值。`d9cb0`属于可写DATA，启动更早的data-copy还会从 `a83b0` 复制该冷态初值；不能由此确认AP加载后的STKG值。当前活态组件没有提供length/data/guard，模板没有填入。

`stack_guard_producer.py` 在原保留task-method Bus上以明确独立函数ABI调用真实 `93510`。**新增2条原指令通过Unicorn全Frame/RAM/顺序写字节对照**，随后在 `93518` 首次读取 `da884` 时严格停止。新RAM输入0B，guard没有发布；原allocator `9f328`、NID提交 `76f20`、槽发布及更早暂停Frame保持，旧案例没有重跑。函数和原memcpy均已绑定，下一步接加载后的patchbay输入，之后才恢复原allocator。

Q的 `ane-stack-guard-producer/{source,target,checkpoint,checks}.json` 保存目标原字、镜像记录作为证据、strict Frame、实际访问以及继承来源。`target.json` 是独立原字检查之前保存的执行结果。完整启动、AP随机数状态和runtime heap库存尚待对应生产者。

## AP改写与长度续接

`stack_guard_header.py` 保存目标21G93 RTBuddy及内核原字。`a698318`以STKG查找记录；`a67b3b0`跳过8B头，`a67b3b4/3dc`取记录长度并交给`OSData::withBytesNoCopy@85875b4`。`a6983a8`调用`read_random@8138a3c`填充payload，`a6983b4`再取1B随机数，`a6983e4..3ec`按长度取模后清零所选字节。`a697adc`写回patchbay。上述PC省略`fffffe0000000000`。记录头保持，模板payload被AP覆盖。

据此只向保留的`93518` Frame接入4B长度8，**新增14条原指令通过Unicorn全Frame/RAM/顺序写字节对照**；真实memcpy在`937f8`读`da888`的8B随机payload时严格停止。memcpy实际向SP下方写入16B FP/LR，暂停调用者的活跃栈保留；guard仍未写入，原runtime allocator/NID/slot Frame未恢复。当前完整guard初始化仍缺AP随机化后的payload。

结果在`Q/ane-stack-guard-header/`，含`ap-source.json`、执行前后Frame、真实访问、独立对照和checkpoint。首次宿主postcondition错误地要求RAM完全不变；修正为允许目标memcpy的16B栈写入后，直接使用已保存target现场完成检查，未重跑target continuation。

实现或输入变化后，在现有WSL venv运行：

```text
python -B research/ane_ap_notify/stack_guard_producer.py --payload P/firmware/h16_ane_fw_leto_j7x.im4p.payload --artifact-root P --checkpoint Q/ane-command-backing/checkpoint.json --base-map Q/ane-task-slot-producer/map --output Q/ane-stack-guard-producer
```
