"""Reuse R77's HOST-C target-word translator for only the new producer spans."""
from pathlib import Path
import ast,hashlib,json,struct,re,textwrap,subprocess,resource
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
R=Path(__file__).resolve().parent;D=R.parent/'apfs-vnode-pagein-r77';P=D.parents[2];B=0xfffffe0000000000
resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2);resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,)*2)
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
target=P/'vm-vfs-upl/evidence/target';lift=target/'r40-upl-fault-return/lift.py'
inputs=[Path(__file__),D/'build.py',D/'map.c',D/'map.h',lift,R/'prepare.py']
before={str(p):sha(p) for p in inputs}
pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
ns=dict(globals());exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
source=(D/'build.py').read_text();tree=ast.parse(source)
inner=next(n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
translate=textwrap.dedent(ast.get_source_segment(source,inner))
raw=(target/'kernelcache.macho').read_bytes();assert hashlib.sha256(raw).hexdigest()=='6785c2b84d7a3ac536121f90376c5da57e625bf1af9ae3f83bcae7356f52b854'
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
cases=[];receipt=[];unsupported=[];calls=set();emitted=set()
for start,end in ((0x85a59e0,0x85a6280),(0x85a6280,0x85a6f58),(0x85edda0,0x85ede14),(0x85edf24,0x85edfc0)):
 va=B+start;off=start-0x7004000;data=raw[off:end-0x7004000];decoded=list(cs.disasm(data,va));assert len(decoded)*4==len(data);words=[]
 exec(compile(translate,str(D/'build.py')+':existing-translation-loop','exec'),globals())
 receipt.append(dict(entry=hex(va),end=hex(B+end),fileoffset=hex(off),sha256=hashlib.sha256(data).hexdigest(),words=words))
assert not unsupported,unsupported
(R/'lifted.inc').write_text('\n'.join(cases));(R/'map.c').write_bytes((D/'map.c').read_bytes());(R/'map.h').write_bytes((D/'map.h').read_bytes())
included={int(w[0],16) for f in receipt for w in f['words']}
(R/'source-receipt.json').write_text(json.dumps(dict(functions=receipt,unsupported=unsupported,unresolved_direct_destinations=[hex(x) for x in sorted(calls-included)],scope='complete local bodies; external calls retain actual PCs and stop when unprovided'),indent=2))
argv=['cc','-shared','-fPIC','-O0','-o',str(R/'map.so'),str(R/'map.c')];r=subprocess.run(argv,capture_output=True,text=True)
after={str(p):sha(p) for p in inputs};assert before==after
(R/'build-result.json').write_text(json.dumps(dict(before=before,after=after,argv=argv,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr,words=len(cases),unsupported=unsupported,ELF_sha256=sha(R/'map.so') if r.returncode==0 else None),indent=2));print(json.dumps(dict(returncode=r.returncode,words=len(cases),unsupported=unsupported)));assert r.returncode==0,r.stderr
