"""New root reconstruction; source-bound full root/queue producers."""
import ast,pathlib
setup=pathlib.Path(__file__).resolve().parents[1]/'vm_bootstrap/build.py';nodes=[]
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
for name,address in [('vfs_rootmountalloc_internal',0x81a21fc),('mount_lock_init',0x8198a0c),
        ('vfs_busy',0x81a20ac),('lck_rw_lock_shared',0x802dcbc),('mac_label_alloc',0x8707c90),
        ('mac_mount_label_associate',0x871703c),('zalloc_flags_view',0x80275fc),
        ('zalloc_id_flags',0x808de5c),('insmntque',0x81a03e8),
        ('lck_mtx_unlock',0x802c9d8)]:
    va,end=bounds(B+address);decoded=list(cs.disasm(read(va,end-va),va));words=[]
    assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
new={int(w[0],16)for fn in receipts for w in fn['words']}
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
words=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in new]
(OUT/'source-receipt.json').write_text(json.dumps(dict(profile='NEW_RECONSTRUCTION',
    base_receipt=str(retained/'source-receipt.json'),functions=receipts+[dict(name='retained',words=words)]),indent=2))
(OUT/'target.asm').write_text('\n'.join(' '.join(w)for fn in receipts for w in fn['words']))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
src=pathlib.Path(__file__).parent
r=subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'root_readable.so'),
    str(src/'root_alloc.c'),str(src/'association.c'),str(src/'waitq_root_readable.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
report=dict(result='PASS',scope='NEW_RECONSTRUCTION',added_words=len(new-prior),scope_words=len(new),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
