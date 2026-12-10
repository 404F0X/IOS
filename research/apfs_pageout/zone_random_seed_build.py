"""Add early_random and its real digest/seed dependencies."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('same_domain_page_build.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name)and t.id=='retained_root'for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-only','exec'))
retained_root=pathlib.Path('runs/apfs-zone-early-random')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in(retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
translate=translate.replace('except (ValueError, KeyError, IndexError)', 'except (ValueError, KeyError, IndexError, AssertionError)')
entries={0x8701d38,0x8125b54,0x7fc0000,0x7fc0284,0x7fc0204,0x7fc0808,0x7fc0c00,0x7fc0c80,
 0x8137904,0x81379e4,0x8137bc8,0x8137c48,0x8137c88,0x8137cb4,0x8137688,0x8137884,0x7fc040c,0x8137e8c,0x8724e98}
scanned=set()
while entries-scanned:
 addr=min(entries-scanned);scanned.add(addr);va,end=bounds(B+addr)
 for i in cs.disasm(read(va,end-va),va):
  if i.mnemonic in('bl','b')and i.operands[0].type==ARM64_OP_IMM:
   target=(i.operands[0].imm&((1<<64)-1))-B
   if (0x7fc0000<=target<0x7fc1000 or 0x8137600<=target<0x81383c4 or 0x8724e98<=target<0x8725000)and not va<=B+target<end:
    start,_=bounds(B+target);entries.add(start-B)
for addr in sorted(entries):
 va,end=bounds(B+addr);data=read(va,end-va);decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data)
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name='seed_crypto_'+hex(addr),entry=hex(va),end=hex(end),words=words))
def vector(i):
 """Little-endian architectural SIMD lanes, with sources snapshotted."""
 m=i.mnemonic;o=i.op_str.split(', ')
 def lane(s):
  r=re.fullmatch(r'v(\d+)\.(\d+)([bhsd])',s);assert r,s
  return int(r[1]),int(r[2]),dict(b=1,h=2,s=4,d=8)[r[3]]
 def read(v,n):return f'memcpy(&v,s->q[{v}]+j*{n},{n});'
 if m=='ror'and o[0][0]in 'wx':
  bits=32 if o[0][0]=='w'else 64;k=int(o[2][1:],0);v=ns['reg'](o[1])
  return ns['target'](o[0],f'(({v})>>{k})|(({v})<<{bits-k})')
 if m=='eor'and o[0][0]in 'wx'and len(o)==4 and o[3].startswith('ror #'):
  bits=32 if o[0][0]=='w'else 64;k=int(o[3][5:],0);v=ns['reg'](o[2])
  return ns['target'](o[0],f'({ns["reg"](o[1])})^((({v})>>{k})|(({v})<<{bits-k}))')
 if m in ('movi','cmeq','ushll','ushll2','add','dup','ushl','shl','xtn')and o[0].startswith('v'):
  d,count,width=lane(o[0]);body=''
  if m=='movi':body=f'uint64_t z={int(o[1][1:],0)}ULL;for(unsigned j=0;j<{count};j++)memcpy(out+j*{width},&z,{width});'
  elif m=='dup':
   match=re.fullmatch(r'v(\d+)\.([bhsd])\[(\d+)\]',o[1])
   if match:
    w=dict(b=1,h=2,s=4,d=8)[match[2]];body=f'uint64_t z=0;memcpy(&z,s->q[{int(match[1])}]+{int(match[3])*w},{w});'
   else:body=f'uint64_t z={ns["reg"](o[1])};'
   body+=f'for(unsigned j=0;j<{count};j++)memcpy(out+j*{width},&z,{width});'
  else:
   a,_,aw=lane(o[1]);right=o[2]if len(o)>2 else None
   ao=(count*aw if m=='ushll2'else 0)
   body=f'for(unsigned j=0;j<{count};j++){{uint64_t l=0,r=0,z;memcpy(&l,s->q[{a}]+{ao}+j*{aw},{aw});'
   if m=='cmeq':assert right=='#0';body+='z=l==0?UINT64_MAX:0;'
   elif m.startswith('ushll')or m=='shl':body+=f'z=l<<{int(right[1:],0)};'
   elif m=='xtn':body+='z=l;'
   else:
    r,_,rw=lane(right);body+=f'memcpy(&r,s->q[{r}]+j*{rw},{rw});'
    if m=='add':body+='z=l+r;'
    elif m=='ushl':body+=f'int shift=(int8_t)r;z=shift>={width*8}||shift<=-{width*8}?0:shift>=0?l<<shift:l>>-shift;'
    else:raise ValueError(m)
   body+=f'memcpy(out+j*{width},&z,{width});'+'}'
  return '{unsigned char out[16]={0};'+body+f'memcpy(s->q[{d}],out,16);'+'}'
 if m=='addv':
  a,c,w=lane(o[1]);d=int(o[0][1:]);return '{uint64_t z=0,l;'+f'for(unsigned j=0;j<{c};j++){{l=0;memcpy(&l,s->q[{a}]+j*{w},{w});z+=l;}}memset(s->q[{d}],0,16);memcpy(s->q[{d}],&z,{w});'+'}'
 if m=='movi'and o[0].startswith('d'):
  assert int(o[1][1:],0)==0;return f'memset(s->q[{int(o[0][1:])}],0,16);'
 if m=='ext':
  d,c,w=lane(o[0]);a,_,_=lane(o[1]);r,_,_=lane(o[2]);off=int(o[3][1:],0)
  return '{unsigned char tmp[32];'+f'memcpy(tmp,s->q[{a}],16);memcpy(tmp+16,s->q[{r}],16);memcpy(s->q[{d}],tmp+{off},16);'+'}'
 if m=='tbl':
  match=re.fullmatch(r'v(\d+)\.16b, \{v(\d+)\.16b\}, v(\d+)\.16b',i.op_str);assert match
  d,a,r=map(int,match.groups())
  return '{unsigned char out[16];'+f'for(unsigned j=0;j<16;j++){{unsigned k=s->q[{r}][j];out[j]=k<16?s->q[{a}][k]:0;}}memcpy(s->q[{d}],out,16);'+'}'
 if m=='ld4':
  match=re.fullmatch(r'\{v(\d+)\.16b, v(\d+)\.16b, v(\d+)\.16b, v(\d+)\.16b\}, \[x(\d+)\]',i.op_str);assert match
  q0,q1,q2,q3,r=map(int,match.groups());assert(q1,q2,q3)==(q0+1,q0+2,q0+3)
  return '{unsigned char in[64];'+f'for(unsigned j=0;j<64;j++)readmem(s,s->x[{r}]+j,in+j,1);for(unsigned j=0;j<16;j++)for(unsigned k=0;k<4;k++)s->q[{q0}+k][j]=in[j*4+k];'+'}'
 if m in ('orr','and','eor')and o[0].startswith('v'):
  d,c,w=lane(o[0]);a,_,_=lane(o[1]);r,_,_=lane(o[2]);op=dict(orr='|',and_='&',eor='^').get(m,'&')
  return '{unsigned char out[16]={0};'+f'for(unsigned j=0;j<{c*w};j++)out[j]=s->q[{a}][j]{op}s->q[{r}][j];memcpy(s->q[{d}],out,16);'+'}'
 if m in ('mov','umov'):
  match=re.fullmatch(r'v(\d+)\.([bhsd])\[(\d+)\]',o[0]if o[0].startswith('v')else o[1])
  if match:
   q,typ,index=int(match[1]),match[2],int(match[3]);w=dict(b=1,h=2,s=4,d=8)[typ]
   if o[0].startswith('v'):return f'a={ns["reg"](o[1])};memcpy(s->q[{q}]+{w*index},&a,{w});'
   return f'a=0;memcpy(&a,s->q[{q}]+{w*index},{w});'+ns['target'](o[0],'a')
 if m=='str'and o[0].startswith('s'):
  q=int(o[0][1:]);return f'writemem(s,{ns["addr"](i,i.operands[1])},s->q[{q}],4);'
 raise ValueError((m,o))

pending_unsupported=[]
for pc,raw_word,reason in unsupported:
 i=next(cs.disasm(bytes.fromhex(raw_word),int(pc,16)))
 try:statement=vector(i)
 except (ValueError,AssertionError):pending_unsupported.append([pc,raw_word,reason]);continue
 prefix=f'case {int(pc,16):#x}ULL:'
 index=next(j for j,line in enumerate(cases)if line.startswith(prefix))
 cases[index]=prefix+' {'+statement+'break;'+'}'
(OUT/'unsupported-words.json').write_text(json.dumps(pending_unsupported,indent=2)+'\n')
assert not pending_unsupported,pending_unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16)for fn in receipts for w in fn['words']}
retained=[w for fn in old['functions']for w in fn['words']if int(w[0],16)not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)]),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in fn['words'])for fn in receipts))
for name in('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
(OUT/'map.c').write_text((OUT/'map.c').read_text().replace('if(step==100000)','if(step==1000000)'))
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
assert r.returncode==0,r.stderr
(OUT/'build-result.json').write_text(json.dumps(dict(result='PASS',retained_vm_map=str(retained_root),added_words=len(replaced-prior_pcs),scope_words=len(replaced),old_checks_reexecuted=False),indent=2)+'\n')



