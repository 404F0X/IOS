"""Lift the actual boot page initializers and finite free-page consumer."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('empty_registry_build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='retained_root' for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained_root=pathlib.Path('runs/apfs-waitq-init')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in (retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('vm_page_bootstrap_free_color_queues',B+0x8735afc,B+0x8735b90),
 ('vm_page_set_colors_inlined',B+0x8736080,B+0x8736110),
 ('pmap_startup_inlined_vm_page_init',B+0x810680c,B+0x810683c)]
for addr in (0x8106ccc,0x810eba4,0x8726ff8):spans.append(('xnu_'+hex(addr),*bounds(B+addr)))
for name,va,end in spans:
 data=read(va,end-va);decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data)
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16) for fn in receipts for w in fn['words']}
retained=[w for fn in old['functions'] for w in fn['words'] if int(w[0],16) not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)]),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in fn['words']) for fn in receipts))
for name in ('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
report=dict(added_words=len(replaced-prior_pcs),compile=r.returncode,stderr=r.stderr,retained=str(retained_root),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report));assert r.returncode==0
r=subprocess.run(['cc','-shared','-fPIC','-O1','-o',str(OUT/'vm_page.so'),str(pathlib.Path(__file__).with_name('vm_page_readable.c'))],capture_output=True,text=True,timeout=30)
assert r.returncode==0,r.stderr
