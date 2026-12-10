"""Bind the real allocator-startup prefix behind the legacy work fixture."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('waitq_root_build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='retained'for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained=P/'runs/vfs-root-new-reconstruction'
old=json.loads((retained/'source-receipt.json').read_text());existing={}
for line in(retained/'lifted.inc').read_text().splitlines():
    m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
    if m:existing[int(m[1],16)]=line
prior=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
for name,address in [('kalloc_init',0x872d778),('kalloc_zones_init',0x872f704),
        ('scnprintf',0x8497b1c),('snprintf_putc',0x84979f8)]:
    va,end=bounds(B+address);decoded=list(cs.disasm(read(va,end-va),va));words=[]
    assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
new={int(w[0],16)for fn in receipts for w in fn['words']}
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
words=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in new]
(OUT/'source-receipt.json').write_text(json.dumps(dict(profile='NEW_RECONSTRUCTION-work-buffer',
    base_receipt=str(retained/'source-receipt.json'),functions=receipts+[dict(name='retained',words=words)]),indent=2))
(OUT/'target.asm').write_text('\n'.join(' '.join(w)for fn in receipts for w in fn['words']))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
r=subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'readable.so'),
    str(pathlib.Path(__file__).with_name('work_buffer_readable.c'))],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
report=dict(result='PASS',added_words=len(new-prior),scope_words=len(new),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
