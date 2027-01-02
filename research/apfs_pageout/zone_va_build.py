"""Only new zone expansion/VA bodies, retaining the accepted seed/VM map."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('same_domain_page_build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='retained_root'for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained_root=pathlib.Path('runs/apfs-zone-random-seed')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in(retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
for address in(0x808534c,0x8731ac0,0x87321e0,0x87320c0,0x80cbf60,0x80c8e84,0x80d4ed8):
 va,end=bounds(B+address);data=read(va,end-va);decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data)
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name='zone_va_'+hex(address),entry=hex(va),end=hex(end),words=words))
remaining=[]
for pc,word,why in unsupported:
 i=next(cs.disasm(bytes.fromhex(word),int(pc,16)));o=i.op_str.split(', ')
 if i.mnemonic=='fmov'and o[0].startswith('d')and o[1].startswith('x'):
  q=int(o[0][1:]);statement=f'a={ns["reg"](o[1])};memset(s->q[{q}],0,16);memcpy(s->q[{q}],&a,8);'
 elif i.mnemonic=='cnt'and i.op_str=='v0.8b, v0.8b':
  statement='for(unsigned j=0;j<8;j++)s->q[0][j]=__builtin_popcount(s->q[0][j]);memset(s->q[0]+8,0,8);'
 elif i.mnemonic=='uaddlv'and i.op_str=='h0, v0.8b':
  statement='a=0;for(unsigned j=0;j<8;j++)a+=s->q[0][j];memset(s->q[0],0,16);memcpy(s->q[0],&a,2);'
 else:remaining.append([pc,word,why]);continue
 prefix=f'case {int(pc,16):#x}ULL:';index=next(j for j,line in enumerate(cases)if line.startswith(prefix))
 cases[index]=prefix+' {'+statement+'break;}'
(OUT/'unsupported-words.json').write_text(json.dumps(remaining,indent=2)+'\n')
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16)for fn in receipts for w in fn['words']}
retained=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)]),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in fn['words'])for fn in receipts))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
(OUT/'build-result.json').write_text(json.dumps(dict(result='PASS',retained=str(retained_root),
 added_words=len(replaced-prior_pcs),scope_words=len(replaced),old_checks_reexecuted=False),indent=2)+'\n')
