"""Reuse R77's HOST-C target-word translator for only the new producer spans."""
from pathlib import Path
import ast,hashlib,json,struct,re,textwrap,subprocess,resource
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
R=Path(__file__).resolve().parent;D=R.parents[1]/'firmware-runtime/apfs-vnode-pagein-r77';P=D.parents[2];B=0xfffffff017000000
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
raw=(P/'firmware/txm.iphoneos.release.im4p.payload').read_bytes();assert hashlib.sha256(raw[0x4a3b8:0x4b48c]).hexdigest()=='00dd63778f574141ad3d1edc32a16a938ef8c0587e7e0ec57e51e304e912379d'
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
cases=[];receipt=[];unsupported=[];calls=set();emitted=set()
for start,end in ((0x4e3b8,0x4f42c),(0x4f644,0x4f91c),(0x4fbc4,0x4fd30),(0x4fd30,0x4fe78)):
 va=B+start;off=start-0x4000;data=raw[off:end-0x4000];decoded=list(cs.disasm(data,va));assert len(decoded)*4==len(data);words=[]
 exec(compile(translate,str(D/'build.py')+':existing-translation-loop','exec'),globals())
 receipt.append(dict(entry=hex(va),end=hex(B+end),fileoffset=hex(off),sha256=hashlib.sha256(data).hexdigest(),words=words))
(R/'unsupported.json').write_text(json.dumps(unsupported,indent=2));assert not unsupported,unsupported
(R/'lifted.inc').write_text('\n'.join(cases));(R/'map.c').write_text((D/'map.c').read_text().replace('0xfffffe0000000000ULL','0xfffffff017000000ULL').replace('if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;',''));(R/'map.h').write_bytes((D/'map.h').read_bytes())
included={int(w[0],16) for f in receipt for w in f['words']}
(R/'source-receipt.json').write_text(json.dumps(dict(functions=receipt,unsupported=unsupported,unresolved_direct_destinations=[hex(x) for x in sorted(calls-included)],scope='complete local bodies; external calls retain actual PCs and stop when unprovided'),indent=2))
argv=['cc','-shared','-fPIC','-O0','-o',str(R/'map.so'),str(R/'map.c')];r=subprocess.run(argv,capture_output=True,text=True)
after={str(p):sha(p) for p in inputs};assert before==after
(R/'build-result.json').write_text(json.dumps(dict(before=before,after=after,argv=argv,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr,words=len(cases),unsupported=unsupported,ELF_sha256=sha(R/'map.so') if r.returncode==0 else None),indent=2));print(json.dumps(dict(returncode=r.returncode,words=len(cases),unsupported=unsupported)));assert r.returncode==0,r.stderr
