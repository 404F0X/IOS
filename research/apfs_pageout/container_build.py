"""Only new container/NXSB producers; accepted APFS maps are reused."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('build.py');nodes=[]
for n in ast.parse(setup.read_text()).body:
 if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='prior' for t in n.targets):break
 nodes.append(n)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-setup','exec'))
retained_root=pathlib.Path('runs/apfs-pageout')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in (retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('apfs_mount_volume_container_binding',B+0xa781064,B+0xa781070),
 ('apfs_generic_object_publication',B+0xa7f5588,B+0xa7f55b8),
 ('apfs_nxsb_initialize',B+0xa76d540,B+0xa76d5e4),
 ('apfs_container_geometry_constructor_prefix',B+0xa76d300,B+0xa76d3bc),
 ('apfs_device_provider_and_blocksize_query',B+0xa6fa738,B+0xa6fa780),
 ('apfs_default_get_blocksize',B+0xa6fa598,B+0xa6fa650)]
for addr in (0x85cb150,0x85cb450,0x8125b54,0x81d0c30,0x81d3100):spans.append(('xnu_'+hex(addr),*bounds(B+addr)))
for name,va,end in spans:
 data=read(va,end-va);off=0;decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data),name
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16) for f in receipts for w in f['words']}
retained=[w for f in old['functions'] for w in f['words'] if int(w[0],16) not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)]),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in receipts))
for name in ('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
report=dict(added_words=len(replaced-prior_pcs),scope_words=len(replaced),compile=r.returncode,stderr=r.stderr,reused=str(retained_root))
(OUT/'build-result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report));assert r.returncode==0
