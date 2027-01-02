"""New pmap/real-root writers on the accepted kernel-map executable map."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='retained'for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained=P/'runs/vm-bootstrap-kernel-map';old=json.loads((retained/'source-receipt.json').read_text());existing={}
for line in(retained/'lifted.inc').read_text().splitlines():
    m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
    if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('actual_arm_vm_init_root_writer',B+0x814ffc8,B+0x814fff8)]
for name,off in [('pmap_bootstrap',0x8141acc),('lck_grp_init_flags',0x802b5d0),
        ('libsptm_phystokv',0x8726c8c),('compact_id_get_locked',0x7ffd9f0),
        ('compact_id_table_grow',0x7ffdb60),('pmap_data_bootstrap',0x814ca24)]:spans.append((name,*bounds(B+off)))
for name,va,end in spans:
    decoded=list(cs.disasm(read(va,end-va),va));words=[];assert len(decoded)*4==end-va
    for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
    exec(compile(translate,str(D/'build.py')+':translator','exec'))
    receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
remaining=[]
for pc,word,reason in unsupported:
    if word=='e0e7076f':
        prefix=f'case {int(pc,16):#x}ULL:'
        index=next(j for j,line in enumerate(cases)if line.startswith(prefix))
        cases[index]=prefix+' {memset(s->q[0],255,16);break;}'
    else:remaining.append([pc,word,reason])
assert not remaining,remaining
new_pcs={int(w[0],16)for fn in receipts for w in fn['words']}
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
words=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in new_pcs]
(OUT/'source-receipt.json').write_text(json.dumps(dict(profile='retained-cumulative-foundation',
    base_receipt=str(retained/'source-receipt.json'),functions=receipts+[dict(name='retained',words=words)]),indent=2))
(OUT/'target.asm').write_text('\n'.join(' '.join(w)for fn in receipts for w in fn['words']))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
r=subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'bootstrap_readable.so'),
    str(pathlib.Path(__file__).with_name('bootstrap_readable.c'))],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
report=dict(result='PASS',added_words=len(new_pcs-prior_pcs),scope_words=len(new_pcs),
    retained=str(retained),old_checks_reexecuted=False)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
