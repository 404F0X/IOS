"""Lift the complete target qsort and its actual startup comparator."""
import ast,hashlib,json,textwrap,subprocess
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from inputs import OUT,P,F,B,raw,bounds,read
D=F/'apfs-vnode-pagein-r77';lift=P/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
ns=dict(globals());exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
source=(D/'build.py').read_text();tree=ast.parse(source)
inner=next(n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
translate=textwrap.dedent(ast.get_source_segment(source,inner))
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
cases=[];receipt=[];unsupported=[];calls=set();emitted=set()
for entry in (0x84e57b0,0x8730f10):
 va,end=bounds(B+entry);assert va==B+entry
 off=va-B-0x7004000;data=read(va,end-va);decoded=list(cs.disasm(data,va));assert len(decoded)*4==len(data);words=[]
 exec(compile(translate,str(D/'build.py')+':existing-translation-loop','exec'),globals())
 receipt.append(dict(entry=hex(va),end=hex(end),sha256=hashlib.sha256(data).hexdigest(),words=words))
(OUT/'translation-gaps.json').write_text(json.dumps(unsupported,indent=2));assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases))
# qsort and its comparator execute in one map. Its explicit 5M-instruction
# budget permits the real 2782-item table; all other runtime behavior is R77.
source=(D/'map.c').read_text();assert 'step==100000' in source
(OUT/'map.c').write_text(source.replace('step==100000','step==5000000'))
(OUT/'map.h').write_bytes((D/'map.h').read_bytes())
included={int(w[0],16) for f in receipt for w in f['words']}
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipt,unsupported=unsupported,unresolved_direct_destinations=[hex(x) for x in sorted(calls-included)]),indent=2))
argv=['cc','-shared','-fPIC','-O1','-o',str(OUT/'map.so'),str(OUT/'map.c')]
r=subprocess.run(argv,capture_output=True,text=True,timeout=45)
result=dict(argv=argv,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr,words=len(cases),unsupported=unsupported,instruction_limit=5000000)
(OUT/'build-result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result));assert r.returncode==0
