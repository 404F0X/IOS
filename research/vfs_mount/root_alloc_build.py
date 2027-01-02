"""Bind full real rootmount allocator and its direct initialization callees."""
import ast,pathlib

ROOT=pathlib.Path(__file__).resolve().parents[2]
setup=ROOT/'research/apfs_pageout/same_domain_page_build.py';nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='retained_root' for t in node.targets):break
    nodes.append(node)
own_file=__file__;__file__=str(setup)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
__file__=own_file
retained_root=ROOT/'runs/vfs-mount-association'
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in (retained_root/'lifted.inc').read_text().splitlines():
    m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
    if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
for name,address in (
    ('vfs_rootmountalloc_internal',0x81a21fc),('mount_lock_init',0x8198a0c),
    ('vfs_busy',0x81a20ac),('lck_rw_lock_shared',0x802dcbc),
    ('mac_label_alloc',0x8707c90),('mac_mount_label_associate',0x871703c),
    ('zalloc_flags_view',0x80275fc),('zalloc_id_flags',0x808de5c)):
    va,end=bounds(B+address);assert va==B+address
    decoded=list(cs.disasm(read(va,end-va),va));words=[]
    assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16) for fn in receipts for w in fn['words']}
retained=[w for fn in old['functions'] for w in fn['words'] if int(w[0],16) not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)],unsupported=[]),indent=2)+'\n')
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in fn['words']) for fn in receipts))
for name in ('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
completed=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert completed.returncode==0,completed.stderr
report=dict(result='PASS',added_words=len(replaced-prior_pcs),scope_words=len(replaced),retained=str(retained_root),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
