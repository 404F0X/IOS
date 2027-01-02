"""Bind the real BootArgs/memory producer and its next pmap consumer."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='retained'for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained=P/'runs/vm-bootstrap-pmap';old=json.loads((retained/'source-receipt.json').read_text());existing={}
for line in(retained/'lifted.inc').read_text().splitlines():
    m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
    if m:existing[int(m[1],16)]=line
prior=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('actual_arm_init_bootargs_copy',B+0x814f6d8,B+0x814f6f8),
       ('actual_arm_init_vm_call',B+0x814fb50,B+0x814fb60),
       ('actual_arm_vm_init_memory_prefix',B+0x814fedc,B+0x814ff9c)]
for name,off in [('pmap_bootstrap_dt_config',0x814cc68),('SecureDTLookupEntry',0x8700a50)]:
    spans.append((name,*bounds(B+off)))
for name,va,end in spans:
    decoded=list(cs.disasm(read(va,end-va),va));words=[];assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
new={int(w[0],16)for fn in receipts for w in fn['words']}
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
words=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in new]
(OUT/'source-receipt.json').write_text(json.dumps(dict(profile='retained-cumulative-foundation',
    base_receipt=str(retained/'source-receipt.json'),functions=receipts+[dict(name='retained',words=words)]),indent=2))
(OUT/'target.asm').write_text('\n'.join(' '.join(w)for fn in receipts for w in fn['words']))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained/name).read_bytes())
for dest,source,opt in [('map.so',OUT/'map.c','-O0'),('arm_vm_readable.so',pathlib.Path(__file__).with_name('arm_vm_readable.c'),'-O2')]:
    warnings=['-Wall','-Wextra','-Werror']if dest=='arm_vm_readable.so'else[]
    r=subprocess.run(['cc','-shared','-fPIC',opt,*warnings,'-o',str(OUT/dest),str(source)],capture_output=True,text=True,timeout=60)
    assert r.returncode==0,r.stderr
report=dict(result='PASS',added_words=len(new-prior),scope_words=len(new),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
