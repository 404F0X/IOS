"""Compile all nine instructions of exclaves_check_sk."""
import ast,hashlib,json,textwrap,subprocess
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from inputs import OUT,P,F,B,raw,bounds,read
D=F/'apfs-vnode-pagein-r77';lift=P/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
pure=pure.replace("('cmp','cmn','tst','ccmp')","('cmp','cmn','tst','ccmp','ccmn')").replace("if m=='ccmp':","if m in ('ccmp','ccmn'):")
ns=dict(globals());exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
source=(D/'build.py').read_text();tree=ast.parse(source)
inner=next(n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
translate=textwrap.dedent(ast.get_source_segment(source,inner))
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
cases=[];receipt=[];unsupported=[];calls=set();emitted=set()
for entry,count in ((0x872d318,9),):
 va,end=bounds(B+entry);assert va==B+entry
 off=va-B-0x7004000;data=read(va,end-va);decoded=list(cs.disasm(data,va));assert len(decoded)==count;words=[]
 exec(compile(translate,str(D/'build.py')+':existing-translation-loop','exec'),globals())
 assert not unsupported,unsupported
 receipt.append(dict(entry=hex(va),end=hex(end),sha256=hashlib.sha256(data).hexdigest(),words=words))
(OUT/'lifted.inc').write_text('\n'.join(cases))
for name in ('map.c','map.h'):(OUT/name).write_bytes((D/name).read_bytes())
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipt,unsupported=unsupported,unresolved_direct_destinations=[hex(x) for x in sorted(calls)]),indent=2))
(OUT/'discovery.asm').write_text('\n'.join(f'{w[0]}: {w[2]} {w[3]}' for fn in receipt for w in fn['words']))
argv=['cc','-shared','-fPIC','-O1','-o',str(OUT/'map.so'),str(OUT/'map.c')]
r=subprocess.run(argv,capture_output=True,text=True,timeout=45)
result=dict(argv=argv,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr,words=len(cases),unsupported=unsupported)
(OUT/'build-result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result));assert r.returncode==0

(OUT/'publisher.asm').write_text('\n'.join(f'{hex(i.address)}: {i.mnemonic} {i.op_str}' for lo,hi in ((B+0x814f6a8,B+0x814f6b0),(B+0x814f6f8,B+0x814f718)) for i in cs.disasm(read(lo,hi-lo),lo)))
