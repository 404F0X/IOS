"""Compile only new entry/dispatcher words with the existing R77 translator."""
from pathlib import Path
import ast,hashlib,json,struct,re,textwrap,subprocess
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from discover import R,P,F,B,raw,bounds,read
D=F/'apfs-vnode-pagein-r77';target=P/'vm-vfs-upl/evidence/target'
lift=target/'r40-upl-fault-return/lift.py'
pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
ns=dict(globals());exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
source=(D/'build.py').read_text();tree=ast.parse(source)
inner=next(n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
translate=textwrap.dedent(ast.get_source_segment(source,inner))
# One missing translation in these new spans: 64-bit rotate-right immediate.
translate=translate.replace("if i.mnemonic in ('ldp','ldnp')", "if i.mnemonic=='ror':\n                    assert i.op_str=='x10, x10, #3'\n                    code='a=s->x[10];s->x[10]=(a>>3)|(a<<61);'\n                elif i.mnemonic in ('ldp','ldnp')",1)
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
cases=[];receipt=[];unsupported=[];calls=set();emitted=set()
spans=[bounds(B+x) for x in (0x8730bb0,0x8730c94,0x805340c)]
# Exact handoff suffix only. The 0x00201420 word at a8c4084 remains opaque;
# it is neither skipped by the adapter nor described as an architecture no-op.
spans.append((B+0xa8c4088,B+0xa8c4094))
for va,end in spans:
 off=va-B-0x7004000
 data=read(va,end-va);decoded=list(cs.disasm(data,va));assert len(decoded)*4==len(data);words=[]
 exec(compile(translate,str(D/'build.py')+':existing-translation-loop','exec'),globals())
 receipt.append(dict(entry=hex(va),end=hex(end),sha256=hashlib.sha256(data).hexdigest(),words=words))
assert not unsupported,unsupported
(R/'lifted.inc').write_text('\n'.join(cases))
for name in ('map.c','map.h'):(R/name).write_bytes((D/name).read_bytes())
included={int(w[0],16) for f in receipt for w in f['words']}
(R/'source-receipt.json').write_text(json.dumps(dict(functions=receipt,unsupported=unsupported,unresolved_direct_destinations=[hex(x) for x in sorted(calls-included)]),indent=2))
argv=['cc','-shared','-fPIC','-O0','-o',str(R/'map.so'),str(R/'map.c')]
r=subprocess.run(argv,capture_output=True,text=True)
result=dict(argv=argv,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr,words=len(cases),unsupported=unsupported)
(R/'build-result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result));assert r.returncode==0
