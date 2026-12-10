"""New early map-inventory writers on the accepted zone/DRBG target map."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('same_domain_page_build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='retained_root'for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained_root=pathlib.Path('runs/apfs-zone-va')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in(retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
FUNCTIONS=[0x873539c,0x8087cfc,0x8731890,0x8735094,0x80870f8,0x8089b54,0x8089bb4,0x8138d14,0x80d4ed8,0x80cdaf0,0x80d2274]
for address in FUNCTIONS:
 va,end=bounds(B+address);data=read(va,end-va);decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data)
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name='early_vm_'+hex(address),entry=hex(va),end=hex(end),words=words))
 for ins in decoded:
  if ins.mnemonic=='bl':
   target=int(ins.op_str.lstrip('#'),16)
   if (B+0x8138000<=target<B+0x8139000 or B+0x8080000<=target<B+0x808c000)and target not in emitted:
    target=bounds(target)[0]-B
    if target not in FUNCTIONS:FUNCTIONS.append(target)
remaining=[]
for pc,word,why in unsupported:
 statement=None
 if int(pc,16)==B+0x8735408 and word=='2004000f':
  # MOVI V0.2S,#1 writes two32-bit lanes and clears the upper64bits.
  statement='memset(s->q[0],0,16);s->q[0][0]=s->q[0][4]=1;'
 elif word=='e0e7076f':statement='memset(s->q[0],255,16);'
 elif word=='010d040e':statement='memset(s->q[1],0,16);a=(uint32_t)s->x[8];memcpy(s->q[1],&a,4);memcpy(s->q[1]+4,&a,4);'
 elif word=='0084a10e':statement='for(unsigned j=0;j<2;j++){uint32_t l,r;memcpy(&l,s->q[0]+j*4,4);memcpy(&r,s->q[1]+j*4,4);l+=r;memcpy(s->q[0]+j*4,&l,4);}memset(s->q[0]+8,0,8);'
 elif word=='200d084e':statement='a=s->x[9];memcpy(s->q[0],&a,8);memcpy(s->q[0]+8,&a,8);'
 if statement:
  prefix=f'case {int(pc,16):#x}ULL:';index=next(j for j,line in enumerate(cases)if line.startswith(prefix))
  cases[index]=prefix+' {'+statement+'break;}'
 else:remaining.append([pc,word,why])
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
