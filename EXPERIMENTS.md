# 实验记录

## 2026-12-09：并行恢复
- 假设：XNU直接上游、SPTM局部服务、AVD嵌入固件与ANE h16容器可分别提供新代码或排除具体假设。
- 预期与判据：得到目标代码/状态连接/载荷解析，资料汇总单列。
- 结果：XNU新增137指令与4项检查；SPTM显式SYS和诊断wrapper与3项检查；AVD定位10份固件与6项检查；ANE取得明文Mach-O并实现IPC片段与6项检查。
- 结论：四条线均有新目标证据或代码，AVD revision选择继续推进。

## 2026-12-09：ANE IPC消息范围
- 假设：bufNbr断言能关联到可还原的范围验证分支。
- 预期：引用附近具有字段读取与条件跳转；以实际指令确定宽度、偏移、范围和访问顺序。
- 结果：19224读取command+10并比较4，19230读取command+18并比较9；无符号HS到19300/19334。六目标指令和断言绑定；5项边界/顺序与1项第二读取故障检查通过。
- 结论：该消息bufNbr允许0..8，与运行库127 outstanding上限分属不同层。
- 过程：inspect.py命名遮蔽标准库，改名ane_inspect.py；连续Capstone解码覆盖不足，改用对齐原始ADR/ADRP/ADD扫描找到19334引用。

## 2026-12-09：AVD revision 选择
- 假设：最近revision工厂决定十份固件的选择。
- 预期：还原revision到实际构造器的映射，保持运行MMIO输入显式。
- 结果：13种revision对应十条构造器路径，无codec参数；归档DT给出初始0x198，实际最终revision还依赖mapped-base+0x1100000及特定分支accessor返回。新增5项selector检查通过，定位6项直接复用。
- 结论：已实现选择逻辑；本目标当前有0x1bb2a0/0x1a3a40两份条件候选，实际MMIO值待提供。

## 2026-12-09：完整局部服务与状态生成
- 假设：补qsort可使真实startup入口越过排序；SPTM非空callback和AVD accessor具有可独立还原的本地行为；ANE已有范围检查的后续命令状态可由目标代码生成。
- 预期：每条线产出同状态连接的本地函数／状态逻辑，执行到更后的实际服务边界。
- 判据：以原始目标指令和实际内存读写确定推进，保留未知架构／运行输入；已有案例不重跑。
- 结果：qsort/比较器1474条指令执行，2例通过，真实2782项表排序后到trace841b92c；SPTM真实kind19 callback 28指令接入，2例通过，到869fc权限边界；AVD accessor和map method接入，2例通过，剩余descriptor+98服务与真实对象输入；ANE 676指令handler窗口可运行，可读状态/计数器/ring模型新增4例逐访问对齐，正常到935b4。
- 结论：四条线均推进至更后的准确边界；ANE command+10已由断言文本确认为endPointId。旧检查均复用。
- 过程：ANE首次调用默认python缺capstone，改用既有research venv；共享Frame遇动态加载类型差异，改为ABI缓存及同缓冲区视图，4例随后通过。

## 2026-12-09：追状态来源与启动初始化
- 假设：ANE最近caller/初始化写者能生产一个当前合成字段；XNU真实trace快路径可继续至initializer；SPTM当前权限边界能定位到准确输入来源。
- 预期：得到一个实际生产者和同状态接线，或明确剩余外部架构输入；仅推进目标代码可达路径。
- 判据：新增目标执行或排除明确来源假设，既有检查不重跑。
- 取舍：向Claude咨询后优先追ANE生产者；生产者参数可以显式来自上游，不要求一律从静态DATA取得。启动服务仍按实际依赖推进。
- 结果：XNU新47条early trace指令写真实buffer路径，新增1例抵达首个initializer 8730e98；SPTM确认869fc为a53f8的LDAPR RCpc acquire，发布者8909c LDSETL已在原实现内，本轮补94a64八指令，新增1例至94948；ANE新增46指令状态写者及1例同Frame/Bus接入至935b4。
- 结论：XNU首initializer待实现；SPTM剩Bus的acquire顺序和共享字；ANE剩运行命令/manager/ring来源。校正上一实验的“权限边界”为acquire顺序接口。ANE newState2为测试参数，目标直接caller 199b8传0；本轮恢复写者及其副作用，真实激活状态的因果来源继续追。

## 2026-12-09：已有VM/VFS/UPL模型迁入仓库
- 假设：原有模型及其两份contig源码可在仓库内按原行为直接运行。
- 预期与判据：原样迁移5个Python模块及输入，既有kernel-example在新路径运行成功；不重跑未改语义的原有检查。
- 结果：单次迁移示例运行exit0，errno0、offset512、resid0、abort[1]，输出保存runs/vm-migration/stdout.json。
- 结论：仓库现可直接运行既有有限VM→UPL→I/O→wait→abort；这是实现迁移，目标二进制覆盖没有据此增加。
- 过程：复制完成后的中文路径打印遇控制台cp1252编码错误；文件复制已全部完成，随后CLI运行成功。
