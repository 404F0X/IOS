"""Bind complete zone_expand_locked, continuing the real post-random caller."""
import ast,pathlib
ROOT=pathlib.Path(__file__).resolve().parents[2]
setup=ROOT/'research/apfs_pageout/same_domain_page_build.py';nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='retained_root' for t in node.targets):break
    nodes.append(node)
own=__file__;__file__=str(setup)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
__file__=own
base=ROOT/'runs/ane-initializer-registry-permanent/map'
va,end=bounds(B+0x808534c);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
decoded=list(cs.disasm(read(va,end-va),va));words=[];emitted=set();cases=[];unsupported=[];calls=set()
exec(compile(translate,str(D/'build.py')+':translator','exec'))
patches={
 B+0x8085834:('0001679e','{U v=s->x[8];memset(s->q[0],0,16);memcpy(s->q[0],&v,8);break;}'),
 B+0x8085838:('0058200e','{unsigned char out[16]={0};for(unsigned j=0;j<8;j++)out[j]=(unsigned char)__builtin_popcount((unsigned)s->q[0][j]);memcpy(s->q[0],out,16);break;}'),
 B+0x808583c:('0038302e','{uint16_t v=0;for(unsigned j=0;j<8;j++)v+=s->q[0][j];memset(s->q[0],0,16);memcpy(s->q[0],&v,2);break;}')}
for pc,raw_word,description in unsupported:
    address=int(pc,16);expected,body=patches[address];assert expected==raw_word
    prefix=f'case {address:#x}ULL:';index=next(n for n,line in enumerate(cases) if line.startswith(prefix))
    cases[index]=prefix+' '+body
unsupported=[]
assert not unsupported,unsupported
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=[dict(name='complete_zone_expand_locked',entry=hex(va),end=hex(end),words=words)]),indent=2)+'\n')
(OUT/'lifted.inc').write_text('\n'.join(cases)+'\n')
(OUT/'target.asm').write_text('\n'.join(' '.join(w) for w in words)+'\n')
for name in ('map.c','map.h'):(OUT/name).write_bytes((base/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O2','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert not r.returncode,r.stderr
report=dict(status='PASS',full_function_words=len(words),entry=hex(va),end=hex(end),new_private_exact_SIMD_words=3,old_checks_reexecuted=False)
(OUT/'build.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
