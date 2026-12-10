# opcode205 的真实 AP 数据来源与固件内容边界

本段加载新默认资源生命周期的`runs/ane-request/checkpoint.json`，保留其41d84请求现场。
新增程序都在独立、明确的producer块/函数ABI分支执行；这些分支保存自己的Frame/RAM，
尚未组成AP205运输、server queue、3f970的连续成功调用。

## 描述符来源已经定位

实际AP调用者8f0656c从外来命令+18读取32位surface ID，8f06584交给8f03f54。
8f03fec把该ID传入IOSurface组件a182ec4；后续实际虚调用取得surface及memory descriptor，
8f042e8调用8ea7b0c建立映射。8f046b0复制0x48字节映射描述符至对象存储，
8f04720把该存储指针发布到H11ANEIn+230（pIspAneNetworkSurface）。
此路径涉及实际AP IOSurface对象、映射和PAC身份。

AP真实enable函数8f05c04的205写者位于8f05c8c..8f05cd8，packet长度0x38，
其中packet+8开始的48字节交给固件。

| AP packet字段 | 实际写者与来源 |
|---|---|
| +4:u16 | 8f05ca4/ca8写opcode205 |
| +8:u32 | 8f05cac/cb0写1 |
| +18:u32 | driver+e0e9为0时写1，非0时写3 |
| +20:u64 | 8f05cc8/ccc读取surface descriptor+10的物理地址 |
| +28:u64 | 8f05cd0/cd4读取surface descriptor+0的长度 |
| 其余payload字节 | 8f05c90..c98实际SIMD清零 |

固件8841c把48字节复制到dispatch4的内部command+10；884bc检查长度0x40、
加载/运行标志，分配0xc110，再在886fc首次读取command+28的程序PA。
8871c保存PA至server+5aa8，88738..88754真实映射并发布+5a90，3f970随后写controller+245。

程序内容由AP所指IOSurface提供。固件89010..89020要求程序头magic0x48454e41（ANEH）；
固件payload全字节没有ANEH，kernelcache中的48处匹配全部是ANEHAL/ANEHint名称。
目标DATA的73266c0包含KNDF/version1，供映射描述符+38使用，它不是完整ANEH程序。
静态原字、数据来源和完整搜索位置见`runs/ane-afpp/discovery.json`。

## 新增实际状态

`runs/ane-afpp/checks.json`新增3个分阶段输入边界案例PASS：

- AP prefix实际生成205、payload首项1和其余零初态，原PC **fffffe0008f05cb4**
  因缺driver+e0e9字节（模型地址29e0e9）停止。
- 固件8841c实际生成内部消息头、server sequence3→4；原PC **8845c**
  首次读取缺失的AP描述符向量时停止。
- 完整consumer前缀884bc经真实allocator分配**98daf8，大小c110**，
  **886f4实际发布server9c3408+5180=98daf8**；原PC **886fc**
  因缺command+28程序PA停止。server+5a70、controller+244/+245仍0。

三个分支各自从同一个已完成的新生命周期checkpoint加载，显式给target函数/块ABI和
未映射的描述符地址7d0000；新增内存输入只有7c0000..7c3000的CC栈storage。
原SET2请求没有被改写成205，分支间也没有把部分descriptor视为完整请求。
各分支`*-checkpoint.json`、`*-trace.json`保留实际访存失败现场。

新增352词、复用14118词，unsupported=[]。无共享builder变更；AP的全零MOVI
沿用已有private server语义。

`oracle-checks.json`新增一次原字对照PASS，包含3片段：真实AP205 writer的mode0/1，
完整884bc到886fc的分配前缀。比较全部GPR/SIMD/SP/PC/NZCV、有序store beat、
ZVA完整字节集合及最终写入内存，consumer前缀42次写入一致。
AP对照片段额外用可读字段预期比较完整56字节packet；oracle专用surface PA/size与mode
明确是测试输入，未交给实时固件请求。

## 独立可读C

`afpp.h`/`afpp.c`提供48B descriptor、56B packet writer及884bc到首次metadata读取的前缀。
输入包含driver mode、IOSurface PA/length和各字段的known bit，零值不自动表示已知。
未知输入保留目标PC/地址/宽度：mode缺失5cb4、PA缺失5cc8、length缺失5cd0。
server采用带offset静态断言的guest布局；allocator/read64都是明确外部callback，
缺allocator停886f0，缺程序PA读取停886fc；已有scratch直接复用。
诊断分支停在对应入口，日志/ASSERT副作用继续留给外部实现。
即使提供metadata PA，C也在88700返回剩余实现边界，不发布loaded或controller状态。

`runs/ane-afpp-readable/checks.json`新增C语义6例PASS：两种模式的完整packet/descriptor
与已保存原字输出相等；未知mode的部分packet/strict stop相等；consumer整份server对象
与已保存snapshot相等，并核对allocate(c110)→read64(command+28)顺序；
缺allocator保持对象原样、已有allocation不重复分配。
allocator callback复放此前真实93ac8返回值98daf8，其heap内部不属于本次C前缀。
检查只编译/执行新C，旧ARM/Unicorn案例没有重跑；完整884bc及8841c已在既有map内。

## 重现

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/ane_sender/discover_afpp.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --output runs/ane-afpp
$PY -B research/ane_sender/build_afpp.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --artifact-root "$P" --base-directory runs/ane-request/map --output runs/ane-afpp/map
$PY -B research/ane_sender/check_afpp.py --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-request/checkpoint.json --artifact-root "$P" --map-directory runs/ane-afpp/map --output runs/ane-afpp
$PY -B research/ane_sender/check_afpp_oracle.py --kernel "$P/vm-vfs-upl/evidence/target/kernelcache.macho" --payload "$P/runs/2026-12-09-ane/payload.bin" --source-checkpoint runs/ane-request/checkpoint.json --artifact-root "$P" --map-directory runs/ane-afpp/map --output runs/ane-afpp
$PY -B research/ane_sender/check_afpp_readable.py --saved-directory runs/ane-afpp --source-checkpoint runs/ane-request/checkpoint.json --output runs/ane-afpp-readable
```

下一步需要实际AP surface ID及其IOSurface映射/内容、driver模式/PAC上下文，
再执行完整描述符发布、205发送和884bc剩余消费，最后由3f970发布+245。
后续已用真实initializer字段块生产默认mode0，原AP现场推进至surface读取，见[MODE.md](MODE.md)。
