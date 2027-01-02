# M4系统代码恢复：当前入口（r23）

持久目标 **ACTIVE，完整系统未完成**。目标M4 iPad Pro／iPadOS17.6.1／21G101；实际内核10063.142.1~1／RELEASE_ARM64_T8132。下面区分可调用恢复、原始固件指令证据、host参考和未审查反编译。旧[固件与来源基线](../firmware-and-sources.zh-CN.md)保留历史状态，不作为当前代码进展的替代。

## 运行环境与首个入口

沿用已配置Ubuntu24.04／WSL2，不重新安装：

```powershell
wsl -d Codex-AppleResearch
```

```bash
source /home/researcher/apple-research/.venv/bin/activate
cd /mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/runtime/txm-r18
/home/researcher/apple-research/.venv/bin/python runtime.py external-valid.json
/home/researcher/apple-research/.venv/bin/python runtime.py external-mismatch.json
```

[环境说明](wsl/README.md)记录实际版本和持久存储；Docker默认设置未改。上面使用独立expected digest输入；`example.json`显式为demo_validate_page，只作演示，结果及trace均标demo。生产`validate_page`要求独立摘要／原始CodeDirectory／单目录SuperBlob三者之一，不能从被验页面自行生成期望值。缺action在loader／native调用前报错。[CLI说明](runtime/txm-r18/README.md)、[接口](runtime/txm-r18/INTERFACE.md)、[独立修正验收](monitors/verification/r18-runtime/review-a2.json)

## R23当前：持久store、普通acquisition及context连接

### 有状态trust store与真实拒绝续行

[store.c](runtime/txm-store-r23/store.c)、[JSON CLI](runtime/txm-store-r23/cli.py)、[说明](runtime/txm-store-r23/README.md)实现持久init／load／list／query。mode0的first-cache空store可由实际1d078路径加载真实2623项cache，无需伪造enable；duplicate／错误长度／disabled mode2保留真实结果。list给三个head pointer，不是通用迭代器。固定cache arena／节点及zero-enable是显式软件模型，不是实际boot snapshot。

在txm-store-r23目录、现有WSL环境中：

```bash
clang-18 -shared -fPIC -O2 store.c query.c -o libstore.so
/home/researcher/apple-research/.venv/bin/python cli.py < input.json
```

上面的input.json是调用方准备的JSON请求文件，不是目录中同名的研究命令账目；例如init请求为 `{"state":"/explicit/path/state.bin","action":"init"}`。[CLI记录](runtime/txm-store-r23/cli-checks.json)给出实际操作；调用方明确state文件路径，init后可load(mode0,node_offset544768)、list、query(mode,digest_hex)。[独立审查](monitors/verification/r23-store/review.json)为limited direct-store及ARM-only policy-refusal PASS，不是完整策略C实现。

[continuation.py](runtime/txm-store-r23/continuation.py)在同一真实registered／modern-parsed对象上，从保留的2ace8 PC／SP／frame／refFF继续原ARM，经1cb00 callback／list query／miss policy／1ec24 cleanup到handler22070，raw1249100000004、ref0。没有替换CD hash、callback或host unlock；[续行记录](runtime/txm-store-r23/continuation-result.json)是**ARM-only证据**，不能称为C的完整policy实现。真实1cb00原子引用在测试中回到零。matching CodeDirectory／platform trust仍未建立。

DeviceTree路径已定位为/chosen/memory-map的TrustCache 16字节(base,length)属性；readiness和实际上下文来源、完整boot init／load仍未知。不能由direct mode0模型加载成功，宣称完整硬件初始化完成。

### 实际142.1普通入口到caller return

[acquisition.c](../vm-vfs-upl/evidence/target/r23-acquisition/acquisition.c)、[当前A2契约](../vm-vfs-upl/evidence/target/r23-acquisition/A2.md)从80fb0a4实际入口，经tree80e5878、entry／object decode、R22完整有限producer、bb60、80e7f84 release及可选map release到最终caller return。不是把R22 producer返回当作acquisition返回。

在r23-acquisition目录，实际命令：

```bash
clang-18 -shared -fPIC -O2 acquisition.c -o acquisition.so
/home/researcher/apple-research/.venv/bin/python check-a2.py
```

作者历史六例ordinary／front-entry／error／lock／map-release／error-map-release全持久比较diff0、闭包一致，包含guest18失败清理。独立a1发现map readers=2时C清零已有reader、实际保留2的缺陷，历史FAIL保留。a2删除强制置1，真实increment／decrement保留既有reader，并处理bit22 thread depth；支持front readers0..fffe，不是收窄成singleton。当前作者六例覆盖1／2／7／65534、bit22与guest18 tail，[独立a2 delta](../vm-vfs-upl/verification/r23-acquisition/review-a2.txt)为FIX1限定PASS：reader2原反例、reader17＋bit22／thread、guest18 cleanup保留9读者的actual／C完整状态diff0；四项overflow／unsupported flag明确model STOP、guest result未置且状态不变。当前六例闭包有效，1266执行PC与fresh kernel字节匹配；[绑定记录](../vm-vfs-upl/verification/r23-acquisition/binding-review-a2.json)及[停止边界](../vm-vfs-upl/verification/r23-acquisition/runtime-stop-review-a2.json)保留范围。a1 FAIL不重写，未扩展到不支持域。旧front／front2 FAIL开发记录不计入当前通过。固定guest-layout、单cached resident page、pagerless flags0、合成合法prestate、PAC token及single-core语义是前提，非通用VM／真实boot。refs<3 destructor、fault／pager／pmap、竞争和其他分支仍未完成。

### SPTM caller→dispatch→context的连续模型

[combined.c](monitors/sptm-context-r23/combined.c)、[A2契约](monitors/sptm-context-r23/A2.md)连接实际60de0 caller→8e918 dispatch→8ec5c BRAA→8ed10 action→60ab8 context，止于60b60 ERET之前。不是重新注入action prestate；metadata沿真实寄存器路径传递。

在sptm-context-r23目录、现有虚拟环境中：

```bash
/home/researcher/apple-research/.venv/bin/python combined-check.py
```

[18项作者记录](monitors/sptm-context-r23/combined-checks.json)比较31GPR／SP／PC、八个opaque MRS／MSR slot、SPSel、PAC token及全D0000内存；八种tamper各两例在BRAA前拒绝。[独立最终结论](monitors/verification/r23-context/RESULT.txt)在typed PAC capability／opaque system-register模型内PASS：18项combined及a1原context16项有效复用，[新5例](monitors/verification/r23-context/fresh-checks.json)通过。NZCV及banked SP不在当前比较范围。

这是typed loader-issued PAC capability模型，不是真实key、loader签名或硬件认证；opaque system registers不等于硬件effects。返回token认证不在这条路径中；ERET／TXM handoff／SVC未执行。整体系统目标继续ACTIVE。

## R22基线：有限parser／UPL／query证据

下文按旧版本限定范围保留；R23新增direct store和普通acquisition成功域以上节为准，完整policy与通用VM仍未完成。

## R22当前增量：parse、真实UPL事务与trust-cache查询

### 持久对象的现代CodeDirectory解析

[parser.c](runtime/txm-parse-r22/parser.c)、[native适配及说明](runtime/txm-parse-r22/README.md)在实际register分配的同一对象上解析，支持20100..20600、单primary、可选扩展不存在的有限域。完整2ab24子状态推进到2ace8 policy入口即STOP，session持有实际refFF并halt，不能继续下一op假装完成verify。host libcrypto只算digest参考，不是恢复的firmware hash C或policy trust。

在txm-parse-r22目录，现有WSL环境使用实际检查入口：

```bash
/home/researcher/apple-research/.venv/bin/python check-a2.py
```

a1把长度超capacity当普通错误并释放ref的缺陷保留为历史FAIL；a2按实际1b9a8分类修复：class20／21走20bdc并保留refFF，普通错误cleanup／pack，20cec直接fatal。当前[13项作者记录](runtime/txm-parse-r22/checks-a2.json)与[独立a2审查](monitors/verification/r22-parser/review-a2.json)覆盖原反例、ordinary、count overflow等；成功计算未改，六modern及两项独立CodeLimit64／execseg证据限定复用。multipledir、present entitlement、全policy、associate和page链仍未完成。

### 实际142.1单cached-page UPL事务

[producer.c](../vm-vfs-upl/evidence/target/r22-upl/producer.c)、[当前A2说明](../vm-vfs-upl/evidence/target/r22-upl/A2.md)连续执行80fba0c→真实BL80fbb78→返回bb60，新增magazine／typed allocator、UPL／bitmap、cached-page lookup、page／object state和work-buffer cleanup；不是预制UPL或helper答案hook。

在r22-upl目录，实际命令：

```bash
clang-18 -shared -fPIC -O2 producer.c -o producer.so
/home/researcher/apple-research/.venv/bin/python check.py
```

[当前matrix](../vm-vfs-upl/evidence/target/r22-upl/matrix-a2.json)五例与[独立报告](../vm-vfs-upl/verification/r22-upl/report.txt)的新high-PFN／zero-PFN两例有限PASS，持久字节diff0；996个执行PC独立对照fresh目标字节，21 native／151 imports当前绑定。旧cases/default不属于当前matrix，不纳入通过结论。

域为合成合法magazine／cache／thread prestate、单cached resident page、pagerless flags0，PAC token模型及single-core原子语义；transient stack除外，caller frame／持久状态仍比较。真实boot prestate、前置map lookup、multipage／fault／pmap／竞争／slowpath、后续object release和完整UPL生命周期未证明；这是有限事务PASS，不是完整acquisition或硬件等价。

### 真实trust-cache与validator／query CLI

[Apple归档成员来源](../firmware/trustcache-r22/provenance.json)记录精确范围传输57298字节、HTTP206、ZIP CRC及SHA384 Manifest匹配。[原始IM4P](../firmware/trustcache-r22/member.im4p)的trst／v2 payload有2623 entries。真实cache命中只证明query match，没有配对CodeDirectory或完整平台信任链。

[trust.c](runtime/txm-trust-r22/trust.c)、[CLI](runtime/txm-trust-r22/cli.py)、[说明](runtime/txm-trust-r22/README.md)支持validate／query JSON。在txm-trust-r22目录：

```bash
clang-18 -shared -fPIC -O2 trust.c -o libtrust.so
/home/researcher/apple-research/.venv/bin/python cli.py < input.json
```

input.json由调用方提供，形状为action=query、blob_hex及20字节digest_hex，或action=validate及blob_hex；不是声称仓库自带该文件。validator0x41只表明版本header／声明范围适合buffer，query0x40表示摘要匹配；CLI的v1／v2 sorted检查是host前提，不冒充firmware validator政策。v0／v1 fixture只支持算法，不作为真实目标发布格式证明。

[a3当前闭包](runtime/txm-trust-r22/pre-run-a3.json)、[34项ARM／C记录](runtime/txm-trust-r22/checks-a3.json)、[真实cache CLI记录](runtime/txm-trust-r22/cli-real-a3.json)保留完整状态与实际native映射；a1／a2 partial历史不重写。[独立最终review](monitors/verification/r22-trust/review.json)为限定validator／query PASS：a3闭包有效，34项有效复用；fresh真实v2第877项、v0无序重复与empty v2实际ARM／C的状态、member pointer、stop PC／SP一致，映射除输出／调用栈外字节不变。官方成员／payload／摘要与所记录Manifest SHA384一致，这是内容核对而非CMS签名验证。R22尚无native init／load／list；R23已补有限direct store，完整boot的实际SVC0仍缺DeviceTree trustcache range与readiness，不能假设enable flag来伪完成。

## R21持久会话基线与producer前置范围

以下R21状态按其域保留；“nonzero目录解析未实现”和“尚无UPL producer返回”现已由上述R22有限增量推进，完整policy／全UPL仍未完成。

### R21原会话／前置路径证据（历史范围）

### 同一份C内存中的register→verify→verify

[会话CLI](runtime/txm-session-r21/cli.py)、[C实现](runtime/txm-session-r21/register.c)、[当前说明](runtime/txm-session-r21/README.md)提供批量operations，注册与多次verify共用一个持久C allocation；不是每次加载旧fixture，也不靠原ARM执行为C操作返回答案。现有WSL环境中，在txm-session-r21目录：

```bash
clang -shared -fPIC -O2 -Wall -Wextra -Werror register.c -o libsession.so
/home/researcher/apple-research/.venv/bin/python cli.py example-a2.json
```

[示例](runtime/txm-session-r21/example-a2.json)明确列出register及两次verify，object字段指向本次池对象。支持坏magic和count0目录的有限真实拒绝；declared-length越过capacity走实际fatal并保留引用变化，不伪装普通错误或回滚。fatal／unsupported终止会话。R21本身没有nonzero目录parse；R22已推进有限现代parse／digest到policy边界，完整policy／trust和associate C仍未实现，不能将内部R18摘要匹配称为完整公共VERIFY成功。

作者a1／a2历史绑定缺少传递依赖，保留为完整来源INCONCLUSIVE；当前a3仅补证据闭包并实际重跑部分序列，不改变行为C／SO。[执行前绑定](runtime/txm-session-r21/binding-a3.json)、[执行后闭包与实际记录](runtime/txm-session-r21/evidence-a3.json)及[当前检查](runtime/txm-session-r21/checks-a3.json)覆盖动态导入、native库、命令／UTC和完整状态文件。独立新33／1009字节两注册、三次交错verify及生命周期有限检查已有[记录](monitors/verification/r21-session/review.json)；[a3独立delta核对](monitors/verification/r21-session/review-a2.json)为当前限定会话PASS：before／after闭包、native映射、当前摘要及12次原执行的完整快照／寄存器／连续衔接有效；行为代码与独立fresh输入依赖未变，复用而未重跑。旧a2完整来源仍INCONCLUSIVE，不补写历史。

### 目标142.1连续lock／状态／unlock／参数准备

[combined.c](../vm-vfs-upl/evidence/target/r21-producer/combined.c)、[A2契约](../vm-vfs-upl/evidence/target/r21-producer/A2.md)将实际80fba0c到80fbb5c连续路径连接起来，包括真实lock wrapper、object lock、状态更新、object／map unlock及八个producer参数，止于真正80fbb78 UPL producer调用之前。不是R20 clamp/query块，也不是a1两个独立region的拼接成功。

在r21-producer目录，已有WSL环境运行：

```bash
/home/researcher/apple-research/.venv/bin/python combined-check.py
```

[64项作者记录](../vm-vfs-upl/evidence/target/r21-producer/combined-result.json)与[独立额外4项及边界报告](../vm-vfs-upl/verification/r21-producer/report.txt)适用显式普通、无争用、合成局部状态。TPIDR指向映射thread；PAC使用绑定LR／SP的opaque token完整性模型，单核原子指令语义显式实现，不是Apple真实PAC／多核并发证明。比较全部持久对象／map／thread／caller状态与canary，限定0x50 helper scratch不作C相等声明。[a2澄清核对](../vm-vfs-upl/verification/r21-producer/clarification-a2.txt)确认局部PASS继续适用：target reader内联绑定于harness，四个映射span独立新读一致，C include／SO已绑定。[当前runtime记录](../vm-vfs-upl/verification/r21-producer/runtime-current.json)只补当前运行库信息；历史有Clang／Unicorn版本，缺Python／Capstone／native摘要，其历史身份仍unknown，不以当前hash回填历史完整闭包，未重跑64项。

R21原证据尚无真实UPL输出／producer返回；R22上述有限cached-page事务已推进到producer返回，前置map lookup、后续release与whole acquisition仍未闭合。未知硬件PAC、MTE、pmap与设备行为继续保留；公开141.1和目标142.1未证明等价。

## 当前组件导航

|组件|实际代码与入口|证据强度／未完成边界|
|---|---|---|
|普通页验证JSON／C|[runtime.py](runtime/txm-r18/runtime.py)、[runtime.c](runtime/txm-r18/runtime.c)|新计算状态，无旧fixture执行；原始1862c比较可复用，普通class14／flags4，host crypto参考；不是完整Apple API／CMS|
|目标142.1调用信封|[envelope.c](runtime/txm-abi-r19/envelope.c)、[CLI与说明](runtime/txm-abi-r19/README.md)|真实x16／8寄存器参数／64位返回和成功输出复制；只绑定REGISTER0x0f，未知转移指令前停|
|REGISTER单次handler基线|[register.c](runtime/txm-register-r20/register.c)、[说明](runtime/txm-register-r20/README.md)|小blob实际1b4ec与selector handler；a2修复guest额外持久写，独立最终状态见下节|
|TXM普通映射／摘要|[map.c](monitors/txm-map-r17/map.c)、[crypto loader说明](monitors/txm-crypto-r16/README.md)|普通路径成功／清理边界已对照；0x3e是摘要匹配，不是平台trust|
|SPTM普通dispatch|[dispatch.c](monitors/sptm-dispatch-r18/dispatch.c)、[说明](monitors/sptm-dispatch-r18/README.md)|实际438个file fixup与flags0分派；硬件／认证转移边界未证明|
|DCP constructor＋services|[runtime.py](firmware-runtime/dcp-r19/runtime.py)、[说明](firmware-runtime/dcp-r19/README.md)|连续原始50b4..529c完整持久状态；关闭旧5160..5228缺口，非完整MMU／boot|
|VM有限resident chain|[cow.py](../vm-vfs-upl/cow.py)、[CLI说明](../vm-vfs-upl/README.zh-CN.md)|普通pagerless COW／collapse／submap／内存I/O；不是完整VM|
|实际142.1 acquisition候选|[CFG](../vm-vfs-upl/evidence/target/r20-bind/cfg.json)、[注释C](../vm-vfs-upl/evidence/target/r20-bind/acquisition.annotated.c)、[绑定说明](../vm-vfs-upl/evidence/target/r20-bind/target-binding.md)|完整候选结构可查看；注释C为DRAFT，不是可编译等价实现|

数量是限定矩阵大小，不相加为覆盖率。当前代码的宿主诊断和拒绝前提不能写成固件errno或固件新增检查。

## TXM：内部验页与公共注册不是同一入口

内部验页1862c经PAGE入口22c60→21638；REGISTER是普通22dcc入口、selector0xf→21860表→21a1c→1b4ec。缺失公共API.h的数字enum并未全部恢复：目前0x0f REGISTER、0x11 VERIFY、0x1f ASSOCIATE已有实际目标绑定；这不表示其余enum已恢复，ASSOCIATE的C实现尚未完成。

[目标ABI](runtime/txm-abi-r19/README.md)恢复x16上部tag2与uint32 selector、八参数寄存器打包、raw64返回及low16／NZCV，成功才复制两个输出。公开注册形状为三个输入／两个输出，cd_offset被忽略；硬件未知指令685c前明确停止。[独立验收](monitors/verification/r19-abi/review.json)复用24＋6＋2原片段并加入反例，不表示monitor硬件调用已执行。

REGISTER固件handler实际写三个context word，目标内核wrapper只请求／读取两个，不能合并成同一个输出数量。注册只复制、分配并建立image状态，不解析CodeDirectory／hash／CMS；畸形blob注册成功在该路径上可属预期。a1额外写guest78000的缺陷已定位：真实handler用栈局部out指针，a2改为C局部，不靠保存恢复guest或排除比较掩盖。当前证据：[a2验证](runtime/txm-register-r20/validation-a2.json)；[独立a2结论](monitors/verification/r20-register/review-a2.json)为FIX1限定PASS：原始17字节handler反例及新1023字节subroutine／handler比较全部0..11ffff内存、完整0x400 context和78000邻居canary，134项验证／145项审计绑定有效；复用作者6项与4项host拒绝检查。不以历史a1选定区域比较冒充全持久等价。handler停止21a98时原x0=0xa是边界寄存器值，不能与C adapter status0等同；这里没有注册返回值等价证明，仅有限池／大小／path条件下三个context输出及存储状态等价，不是完整公共GENTER返回或trust。
