"""Bind only new kernel-map bootstrap words on the accepted VM foundation."""
import ast, pathlib
setup=pathlib.Path(__file__).resolve().parents[1]/'apfs_pageout/build.py'
nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='prior' for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained=pathlib.Path(__file__).resolve().parents[4]/'apfs-early-vm-inventory'
old=json.loads((retained/'source-receipt.json').read_text())
existing={}
for line in (retained/'lifted.inc').read_text().splitlines():
    m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
    if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
for name,address in [('kmem_init',0x8733e94),('vm_map_store_lookup_entry',0x80e5878),
        ('vm_map_entry_insert',0x80d02b0),('vm_map_store_entry_link',0x80e59b0),
        ('vm_map_store_rb_insert',0x80e6d74),('vm_map_store_update_first_free',0x80e711c),
        ('vm_map_store_rb_insert_color',0x80e62c0),('vm_map_entry_cs_associate',0x80d7b3c)]:
    va,end=bounds(B+address);decoded=list(cs.disasm(read(va,end-va),va));words=[]
    assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
new_pcs={int(w[0],16) for fn in receipts for w in fn['words']}
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
retained_words=[w for fn in old['functions'] for w in fn['words'] if int(w[0],16)not in new_pcs]
(OUT/'source-receipt.json').write_text(json.dumps(dict(profile='retained-cumulative-foundation',
    base_receipt=str(retained/'source-receipt.json'),functions=receipts+[dict(name='retained',words=retained_words)]),indent=2))
(OUT/'target.asm').write_text('\n'.join(' '.join(w)for fn in receipts for w in fn['words']))
for name in ('map.c','map.h'):(OUT/name).write_bytes((retained/name).read_bytes())
result=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert result.returncode==0,result.stderr
result=subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'readable.so'),
    str(pathlib.Path(__file__).with_name('readable.c'))],capture_output=True,text=True,timeout=60)
assert result.returncode==0,result.stderr
report=dict(result='PASS',added_words=len(new_pcs-prior_pcs),bound_scope_words=len(new_pcs),
    retained=str(retained),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
