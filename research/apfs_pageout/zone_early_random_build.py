"""Add early_random and its real digest/seed dependencies."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('same_domain_page_build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name)and t.id=='retained_root'for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained_root=pathlib.Path('runs/apfs-map-entry-zone')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in(retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
for addr in(0x81383c4,0x7fc0224,0x7fc0a50,0x7fc021c,0x8701d38,0x814f6f8):
 va,function_end=bounds(B+addr)
 if addr==0x814f6f8:va=B+addr
 end={0x8701d38:B+0x8701d64,0x814f6f8:B+0x814f718}.get(addr,function_end)
 data=read(va,end-va);decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data)
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name={0x81383c4:'early_random',0x7fc0224:'ccdigest_init',0x7fc0a50:'cc_memcpy',0x7fc021c:'digest_dit_leaf',0x8701d38:'PE_get_random_seed_prefix',0x814f6f8:'arm_init_sptmargs_copy_publish_slice'}[addr],entry=hex(va),end=hex(end),function_end=hex(function_end),words=words))
assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16)for fn in receipts for w in fn['words']}
retained=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)]),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in fn['words'])for fn in receipts))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
(OUT/'build-result.json').write_text(json.dumps(dict(result='PASS',retained_vm_map=str(retained_root),added_words=len(replaced-prior_pcs),scope_words=len(replaced),old_checks_reexecuted=False),indent=2)+'\n')


