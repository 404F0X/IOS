"""Real permanent-zone constructor and metadata producer entry words."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='retained'for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained=P/'runs/vfs-work-buffer';old=json.loads((retained/'source-receipt.json').read_text());existing={}
for line in(retained/'lifted.inc').read_text().splitlines():
    m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
    if m:existing[int(m[1],16)]=line
path=D.parent/'sep-ap-request-r58/fixups.py'
scope=dict(struct=struct,source=type('Image',(),dict(data=raw,read=lambda self,a,n:raw[a-B-0x7004000:a-B-0x7004000+n]))())
exec(compile(ast.Module(body=[n for n in ast.parse(path.read_text()).body if isinstance(n,ast.FunctionDef)and n.name=='members'],type_ignores=[]),str(path),'exec'),scope)
field=B+0x79d3c48;record=scope['members']()[field]
assert (record['auth'],record['addrdiv'],record['key'],record['diversity'])==(1,1,0,0)
prior=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('actual_permanent_constructor_call',B+0x8731b5c,B+0x8731b84),
    ('actual_permanent_setup_callback',*bounds(record['target'])),
    ('zone_metadata_init_entry',B+0x8731cc8,B+0x8731d2c)]
for name,va,end in spans:
    decoded=list(cs.disasm(read(va,end-va),va));words=[]
    assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
new={int(w[0],16)for fn in receipts for w in fn['words']}
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
words=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in new]
(OUT/'source-receipt.json').write_text(json.dumps(dict(profile='NEW_RECONSTRUCTION-permanent-inventory',
    base_receipt=str(retained/'source-receipt.json'),functions=receipts+[dict(name='retained',words=words)]),indent=2))
(OUT/'target.asm').write_text('\n'.join(' '.join(w)for fn in receipts for w in fn['words']))
(OUT/'producer-contract.json').write_text(json.dumps(dict(callback_field=hex(field),callback=record,
    metadata_entry=hex(B+0x8731cc8),constructor_call=[hex(B+0x8731b5c),hex(B+0x8731b84)],
    inventory_writer=hex(B+0x80870f8),expander=hex(B+0x808534c)),indent=2))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
r=subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'readable.so'),
    str(pathlib.Path(__file__).with_name('permanent_inventory_readable.c'))],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
report=dict(result='PASS',added_words=len(new-prior),scope_words=len(new),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
