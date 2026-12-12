"""Only new earlier entropy producer and same-Bus boolean-generator cases."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess,sys,struct
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_upl_lifetime','typed_heap','ane_sender','apfs_pageout'):sys.path.insert(0,str(HERE.parent/d))
sys.path.insert(0,str(HERE.parents[1]))
from driver_shared_resource import B,KC,RETURN,GPR,sign,auth
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from zone_submap_producer_check import blocks
from early_map_zone_check import section
from zone_random_seed_support import lab_entropy_args
from research.kernelcache_image import format8_members
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import unicorn as uc
from unicorn import arm64_const as ar

class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions generator buffer generated_words collected_bits'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
class EntropyResult(C.Structure):
 _fields_=[(n,C.c_ubyte*size)for n,size in [('digest',32),('key',32),('value',32),('early_random',8)]]+[('reseed_counter',U)]

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];pauth=[];calls=[];nested=[]
 @Read
 def rd(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def wr(_,pc,a,n,value):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(value&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def act(_,kind,pc,value,out):
  if kind==10:
   field,div={B+0x81384b0:(B+0xab2f6a0,0x33e4),B+0x81384cc:(B+0xab2f6b0,0xbfd8),B+0x81384e8:(B+0xab2f6a8,0x3e6a),B+0x8138504:(B+0xab2f6b8,0xd2a),B+0x8138524:(B+0xab2f6c8,0xef3d)}[pc]
   modifier=(field&((1<<48)-1))|(div<<48);out[0]=sign(value,modifier,'IA');pauth.append(dict(operation='PACIA',pc=pc,pointer=value,modifier=modifier,result=out[0]));return 1
  if kind==9:
   field,div={B+0x8138cc0:(B+0xab2f6b0,0xbfd8),B+0x8138c88:(B+0x79d83d8,0xedeb)}[pc]
   modifier=(field&((1<<48)-1))|(div<<48)
   try:out[0]=auth(0xd73f0911,value,modifier)
   except KeyError:strict.append([3,pc,value,0]);return 0
   pauth.append(dict(pc=pc,pointer=value,modifier=modifier,target=out[0],software_APIA=True));return 1
  assert kind==8
  if value==0xd53be0ca:
   known=bool(c.get('counter'))and not c['counter']['consumed'];v=c['counter']['value']if known else None
   if known:c['counter']['consumed']+=1
  else:
   assert value&0xffffffe0==0xd538d080
   known='tpidr_el1'in c['architecture'];v=c['architecture'].get('tpidr_el1')
  e=dict(kind=kind,pc=pc,operand=value,known=known)
  if known:e['value']=v;out[0]=v
  events.append(e);return int(known)
 bus=Bus(None,rd,rd,wr,act)
 @Invoke
 def inv(_,p,out):
  call=p.contents;calls.append(plain(call));v=Result()
  if call.target!=B+0x81379e4:
   out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target;return 0
  lib.vm_early_prng_drbg_generate(C.byref(bus),*call.arguments[:3],call.return_pc,C.byref(v))
  nested.append(plain(v));out.contents.value=v.value;out.contents.stop=v.stop;out.contents.status=v.status;out.contents.missing=v.missing;out.contents.width=v.width;out.contents.returned=v.returned
  return int(v.returned)
 r=Result()
 if c.get('semantic_bootstrap'):
  lib.vm_early_prng_bootstrap_reference(C.byref(bus),c['registers'][21],B+0xabe4498,RETURN,1,C.byref(r))
 else:lib.vm_early_prng_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['registers'][30],1,inv,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),accesses=accesses,strict=strict,architecture_events=events,pauth=pauth,calls=calls,nested=nested,blocks=blocks(cells),output_saved_before_compare=True)

def compare(a,c,t,label):
 out=a.output;co=out/'C'/label;co.mkdir(exist_ok=True,parents=True);so=co/'reference.so'
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'early_map_prng.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_prng_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_early_prng_drbg_generate.argtypes=[C.POINTER(Bus),U,U,U,U,C.POINTER(Result)]
 lib.vm_early_prng_bootstrap_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
 private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 if label=='entropy-bti-prepared-code':
  r=EntropyResult();lib.vm_early_prng_entropy_derive.argtypes=[C.POINTER(C.c_ubyte),U,C.POINTER(EntropyResult)]
  entropy=(C.c_ubyte*64)(*range(1,65));assert lib.vm_early_prng_entropy_derive(entropy,c['counter']['value'],C.byref(r))
  observed={n:bytes(getattr(r,n)).hex()for n in ('digest','key','value','early_random')};observed['reseed_counter']=r.reseed_counter
  save(co/'C-target.json',observed);tm=memory(t['blocks']);actual=lambda p,n:bytes(tm[p+j]for j in range(n))
  assert bytes(r.digest)==actual(B+0xabea7e1,32)
  assert bytes(r.key)==actual(B+0xab2f598,32)and bytes(r.value)==actual(B+0xab2f5d8,32)
  assert r.reseed_counter==int.from_bytes(actual(B+0xab2f618,8),'little')==2
  assert bytes(r.early_random)==t['frame']['x'][0].to_bytes(8,'little')
  assert actual(B+0x79d8e68+0x74,64)==bytes(64)
  check=dict(status='PASS_INDEPENDENT_SHA256_HMAC_DRBG',new_original_words=t['instructions'],comparison='semantic crypto function outputs: digest/key/value/reseed_counter/actual8B result/entropy clearance; inner crypto beats not projected',original_counter_consumed=t['counter']['consumed'],old_scopes_reexecuted=0)
 else:
  path=co/'C-target.json.gz'
  if not path.exists():compressed(path,reference(lib,c))
  g=load(path);gm,tm=memory(g['blocks']),memory(t['blocks']);ramdiff=[hex(p)for p in gm if not private(p)and gm[p]!=tm[p]]
  ga=[r for r in g['accesses']if not private(r[2])];ta=[r for r in t['accesses']if not private(r[2])]
  # Crypto internals are independently evaluated at semantic function boundaries.
  # The bool-gen init's own target accesses/writes remain exactly PC-bound.
  if label=='init':
   select=lambda rows:[r for r in rows if B+0x8138c34<=r[1]<B+0x8138cf4]
   ga,ta=select(ga),select(ta)
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(first_access=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5],counts=[len(ga),len(ta)],RAM=ramdiff[:12],Cstrict=g['strict'],strict=t['strict']);save(co/'difference.json',diff)
  assert not ramdiff,diff
  if label!='bootstrap':assert ga==ta,diff
  assert g['strict']==t['strict'],diff
  assert g['architecture_events']==t['architecture_events']
  if label.startswith('bits'):assert g['result']['value']==t['frame']['x'][0]
  check=dict(status='PASS_EARLY_PRNG_BUS_ALGORITHM',new_original_words=t['instructions'],RAM_bytes=sum(not private(p)for p in gm),reads=sum(r[0]=='r'for r in ga),writes=sum(r[0]=='w'for r in ga),strict=t['strict'],result=g['result'],crypto_inner_beats='semantic-only'if label in('init','bootstrap')else'not invoked',ordered_accesses_equal=label!='bootstrap',old_scopes_reexecuted=0,successful_callee_services=0)
 save(out/(label+'-checks.json'),check);print(json.dumps(check))

def add_bytes(c,a,data,role,source=None):
 old=memory(c['blocks']);assert not any(a+j in old for j in range(len(data))),(role,hex(a))
 c['blocks'].append(dict(address=a,data=data.hex()));c.setdefault('admissions',[]).append(dict(address=hex(a),data=data.hex(),role=role,source=source))

def original(c,k,out):
 """Fresh original-word oracle; readonly image admissions are phase-scoped."""
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
 m=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
 cells=memory(c['blocks']);initial=dict(cells);pages=set();words={};decoded={};functions={};admissions=[];accesses=[];events=[];trace=[];strict=[]
 def mapped(a,n):
  for p in range(a&~4095,(a+n+4095)&~4095,4096):
   if p not in pages:m.mem_map(p,4096);pages.add(p)
 def putmem(a,data):mapped(a,len(data));m.mem_write(a,data)
 for row in c['blocks']:putmem(row['address'],bytes.fromhex(row['data']))
 for reg,v in zip(GPR,c['registers'],strict=True):m.reg_write(reg,v)
 m.reg_write(ar.UC_ARM64_REG_SP,c['sp']);m.reg_write(ar.UC_ARM64_REG_NZCV,c['initial_nzcv'])
 for j in range(32):m.reg_write(ar.UC_ARM64_REG_Q0+j,int.from_bytes(bytes.fromhex(c['initial_q'])[j*16:j*16+16],'little'))
 m.reg_write(ar.UC_ARM64_REG_PC,c['entry'])
 # Bind the known crypto call graph before single-stepping: an unmapped
 # return target otherwise causes Unicorn to take a synthetic fetch exception.
 entries={0x81383c4,0x8138c34,0x8138d14,0x8701d38,0x8125b54,0x7fc0000,0x7fc0224,0x7fc0284,0x7fc0204,0x7fc021c,0x7fc0808,0x7fc0c00,0x7fc0c80,0x7fc0a50,
  0x8137904,0x81379e4,0x8137bc8,0x8137c48,0x8137c88,0x8137cb4,0x8137688,0x8137884,0x7fc040c,0x8137e8c,0x8724e98,0x802fb84}
 scanned=set()
 while entries-scanned:
  start=min(entries-scanned);scanned.add(start);f=k.function(B+start,'com.apple.kernel');lo,hi=int(f['entry'],16),int(f['end'],16);functions[lo]=hi
  for p in range(lo,hi,4):
   raw=k.word(p)[0];i=next(cs.disasm(raw,p));words[p]=raw;decoded[p]=(i.mnemonic,i.op_str)
   if i.mnemonic in('b','bl')and i.op_str.startswith('#'):
    to=int(i.op_str[1:],16)-B
    if (0x7fc0000<=to<0x7fc1000 or 0x8137600<=to<0x81383c4 or 0x8724e98<=to<0x8725000)and not lo<=B+to<hi:
     entries.add(int(k.function(B+to,'com.apple.kernel')['entry'],16)-B)
 for p in range(B+0x814f6f8,B+0x814f718,4):
  raw=k.word(p)[0];i=next(cs.disasm(raw,p));words[p]=raw;decoded[p]=(i.mnemonic,i.op_str)
 for p,raw in words.items():putmem(p,raw)
 putmem(c.get('stop_pc',c['registers'][30]),bytes.fromhex('c0035fd6'))
 src=SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-(B+0x7004000):a-(B+0x7004000)+n])
 fixups=format8_members(src,cache_base=B+0x7004000) if c.get('cold_crypto_image') else {}
 def admit(a,n):
  if not c.get('cold_crypto_image'):return False
  try:data,proof=section(k,a,n)
  except KeyError:return False
  allowed=(proof['segment']in('__DATA_CONST','__TEXT') and proof['section']not in('__text','__stubs'))
  allowed|=B+0xab2f6d0<=a and a+n<=B+0xab2f6e0
  if not allowed:return False
  data=bytearray(data)
  for f in sorted({p&~7 for p in range(a,a+n)}&fixups.keys()):
   r=fixups[f];v=r['target']
   if r['auth']:
    assert r['key']==0
    modifier=f if f==B+0x79c4000 else ((f&((1<<48)-1))|(r['diversity']<<48))if r['addrdiv']else r['diversity']
    v=sign(v,modifier,'IA')
   encoded=v.to_bytes(8,'little')
   for p in range(max(f,a),min(f+8,a+n)):data[p-a]=encoded[p-f]
  for j,v in enumerate(data):
   if a+j not in cells:cells[a+j]=v;initial[a+j]=v
  admissions.append(dict(address=a,data=bytes(data).hex(),source=proof,phase='explicit cold immutable crypto image/fixup profile'))
  putmem(a,bytes(cells[a+j]for j in range(n)));return True
 class Fault(Exception):pass
 def mem(_,access,a,n,v,user):
  pc=m.reg_read(ar.UC_ARM64_REG_PC)
  if any(a+j not in cells for j in range(n)):
   if access!=uc.UC_MEM_READ or not admit(a,n):strict.append([1 if access==uc.UC_MEM_READ else 2,pc,a,n]);raise Fault()
  if access==uc.UC_MEM_READ:
   d=bytes(cells[a+j]for j in range(n));m.mem_write(a,d);accesses.append(['r',pc,a,n,d.hex()])
  else:
   d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()])
 def invalid(_,access,a,n,v,user):mapped(a,n);return True
 m.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,mem)
 m.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED|uc.UC_HOOK_MEM_WRITE_UNMAPPED,invalid)
 def frame():return dict(x=[m.reg_read(r)for r in GPR],pc=m.reg_read(ar.UC_ARM64_REG_PC),sp=m.reg_read(ar.UC_ARM64_REG_SP),nzcv=m.reg_read(ar.UC_ARM64_REG_NZCV)>>28,q=b''.join(m.reg_read(ar.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32)).hex())
 first=frame();retired=0
 for step in range(1500000):
  pc=m.reg_read(ar.UC_ARM64_REG_PC)
  if pc==c.get('stop_pc',c['registers'][30]):break
  if pc not in words:
   f=k.function(pc,'com.apple.kernel');lo=int(f['entry'],16) if f else 0;hi=int(f['end'],16) if f else 0
   off=pc-B
   if not (0x8137600<=off<0x8138e8c or 0x7fc0000<=off<0x7fc0d20 or 0x8701d38<=off<0x8701df0 or 0x814f6f8<=off<0x814f718 or 0x8724e98<=off<0x8725000 or 0x802fb84<=off<0x802fbd0):
    strict.append([4,pc,pc,0]);break
   # Copy publisher is an interior slice, never bind its huge arm_init parent.
   if 0x814f6f8<=off<0x814f718:lo,hi=B+0x814f6f8,B+0x814f718
   if not lo<=pc<hi:strict.append([4,pc,pc,0]);break
   functions[lo]=hi
   for p in range(lo,hi,4):
    raw=k.word(p)[0];i=next(cs.disasm(raw,p));words[p]=raw;decoded[p]=(i.mnemonic,i.op_str)
   mapped(lo,hi-lo)
   for p in range(lo,hi,4):m.mem_write(p,words[p])
  op,args=decoded[pc];word=int.from_bytes(words[pc],'little');trace.append(pc)
  if op=='mrs':
   if 'tpidr_el1'in args:v=c['architecture'].get('tpidr_el1')
   elif 'cntvctss_el0'in args:
    ledger=c.get('counter');v=ledger['value']if ledger and not ledger['consumed']else None
    if v is not None:ledger['consumed']+=1
   else:v=None
   e=dict(kind=8,pc=pc,operand=word,known=v is not None)
   if v is not None:e['value']=v
   events.append(e)
   if v is None:strict.append([3,pc,word,0]);break
   m.reg_write(GPR[word&31],v);m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
  elif op=='bti'and c.get('software_BTI_disabled')is True:m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
  elif op in('pacibsp','autibsp'):m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
  elif op=='retab':m.reg_write(ar.UC_ARM64_REG_PC,m.reg_read(GPR[30]))
  elif op=='pacia':
   rd=word&31;rm=(word>>5)&31;v=sign(m.reg_read(GPR[rd]),m.reg_read(GPR[rm]),'IA');m.reg_write(GPR[rd],v);m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
  elif op=='blraa':
   rn=(word>>5)&31;rm=word&31
   try:v=auth(word,m.reg_read(GPR[rn]),m.reg_read(GPR[rm]))
   except KeyError:strict.append([3,pc,word,0]);break
   m.reg_write(GPR[30],pc+4);m.reg_write(ar.UC_ARM64_REG_PC,v)
  elif op=='wfe':strict.append([3,pc,word,0]);break
  else:
   try:m.emu_start(pc,0,count=1)
   except Fault:break
   except uc.UcError:
    if m.reg_read(ar.UC_ARM64_REG_PC)!=pc:retired+=1;continue
    strict.append([3,pc,word,0]);break
  retired+=1
 else:raise RuntimeError('new PRNG original scope exhausted')
 final=frame();status=strict[0][0]if strict else 0
 result=dict(status=status,stop=final['pc'],strict=strict,initial_frame=first,frame=final,instructions=retired,trace=trace,
  accesses=accesses,architecture_events=events,Device=[],blocks=blocks(cells),initial_image_blocks=blocks(initial),
  image_admissions=admissions,counter=c.get('counter'),source_functions=[[lo,hi]for lo,hi in functions.items()],target_saved_before_C=True)
 compressed(out,result)
 return result

def next_case(c,t,name,entry):
 q=copy.deepcopy(c);f=t['frame'];q.update(name=name,entry=entry,registers=list(f['x']),sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks'])
 if t.get('counter')is not None:q['counter']=copy.deepcopy(t['counter'])
 q['registers'][30]=RETURN;q['stop_pc']=RETURN;return q

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-early-map-prng'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--case',choices=['native','publisher','entropy','entropy-bti','init','bits','bits-again','bootstrap'],default='native');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual earlier entropy publisher/DRBG/random_bool_init can produce real KISS state then allocator random bits on the retained earlier Bus',native_unknown='BootArgs entropy, nonce, effective APIA and PRNG lifecycle',software_inputs='independent Args entropy1..64, one counter123456789abc, explicit AP LAB APIA, cold C image declarations',old_passed_scopes_reexecuted=0,foreign_RAM=0,successful_callee_services=0))
 name=a.case;label=name+'-address-restored'if name=='native'else name+'-prepared-code'if name=='entropy-bti'else name
 ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
 if name=='bootstrap':
  if not ip.exists():
   c=load(out/'publisher-input.json.gz');c['semantic_bootstrap']=True;c['stop_pc']=RETURN;c['counter']=dict(value=0x123456789abc,consumed=0,native=False,pc=B+0x8138544,word=0xd53be0ca)
   cm=memory(c['blocks'])
   for stage in('entropy','entropy-bti-prepared-code','init'):
    # Only source declarations and immutable admission bytes, never a target's
    # newly written random output, DRBG state, caller pointer or cache value.
    sc=load(out/(stage+'-input.json.gz'));st=load(out/(stage+'-target.json.gz'))
    sources=list(sc.get('admissions',[]))+st.get('image_admissions',[])
    for row in sources:
     if 'data'not in row:continue
     a0=int(row['address'],16)if isinstance(row['address'],str)else row['address'];data=bytes.fromhex(row['data'])
     for j,v in enumerate(data):
      if a0+j not in cm:cm[a0+j]=v
   c['blocks']=blocks(cm);c['composition']='actual publisher + actual early_random + actual random_bool_init; new C semantic crypto scope'
   compressed(ip,c)
   scopes=[load(out/(stage+'-target.json.gz'))for stage in('publisher','entropy','entropy-bti-prepared-code','init')]
   t=copy.deepcopy(scopes[-1]);t.update(instructions=sum(x['instructions']for x in scopes),initial_frame=scopes[0]['initial_frame'],accesses=[r for s in scopes for r in s['accesses']],architecture_events=[r for s in scopes for r in s['architecture_events']],composed_from_cached_new_targets=True)
   compressed(tp,t)
  if not a.targets_only:compare(a,load(ip),load(tp),label)
  return
 if not ip.exists():
  seed=load(out.parent/'vm-early-map-allocate/seed-input.json.gz')
  if name=='native':
   t=load(out.parent/'vm-early-map-allocate/seed-target.json.gz');c=next_case(seed,t,name,t['frame']['pc']);c['sp']=t['frame']['sp'];c['registers'][30]=t['frame']['x'][30]
   assert t['trace'][-2:]==[B+0x8138c4c,B+0x8138c50]
   c['registers'][8]=B+0x79d8000
   c['fault_register_reconstruction']=dict(writer=B+0x8138c4c,word=k.word(B+0x8138c4c)[0].hex(),register='X8',value=B+0x79d8000,source='immediately retired ADRP before faulting LDR W8 aliases base')
   d,proof=section(k,B+0x79d83e8,4);assert d==bytes(4);add_bytes(c,B+0x79d83e8,d,'target cold prng_ready=0 before register_and_init_prng',proof)
  elif name=='publisher':
   c=copy.deepcopy(seed);c.update(name=name,entry=B+0x814f6f8,stop_pc=B+0x814f718,private_ranges=[[0x8d00000,0x8d10000]],sp=0x8d0ff00,cold_crypto_image=True,admissions=[])
   add_bytes(c,0x8d00000,bytes([0xcc])*0x10000,'new independent entropy/crypto caller stack')
   add_bytes(c,0x8e00000,lab_entropy_args(bytes(range(1,65))),'explicit software64B entropy within independent Args-shaped input')
   add_bytes(c,B+0x79d8e68,bytes([0xcc])*0x188,'actual Args publisher output storage');add_bytes(c,B+0x7ad54b0,bytes([0xcc])*8,'actual publisher slot storage')
   c['registers'][21]=0x8e00000;c['registers'][30]=RETURN
  else:
   prior={'entropy':'publisher','entropy-bti':'entropy','init':'entropy-bti','bits':'init','bits-again':'bits'}[name]
   priorlabel=prior+'-prepared-code'if prior=='entropy-bti'else prior
   old=load(out/(priorlabel+'-input.json.gz'));t=load(out/(priorlabel+'-target.json.gz'))
   if name!='entropy-bti':assert not t['status']
   if name=='entropy-bti':
    assert t['stop']==B+0x7fc021c
    c=next_case(old,t,name,t['stop']);c['sp']=t['frame']['sp'];c['registers'][30]=t['frame']['x'][30];c['software_BTI_disabled']=True
    compressed(ip,c)
    if not tp.exists():original(load(ip),k,tp)
    t=load(tp);print(json.dumps(dict(status='TARGET_STORED',case=name,words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])));return
   c=next_case(old,t,name,B+({'entropy':0x81383c4,'init':0x8138c34,'bits':0x8138d14,'bits-again':0x8138d14}[name]))
   if name=='entropy':
    for a0,n in((B+0xab2f590,0x140),(B+0xabea7e0,0x21),(B+0x79d83e8,4)):
     d,proof=section(k,a0,n);assert not any(d);add_bytes(c,a0,d,'target cold early-random C declaration before first use',proof)
    add_bytes(c,B+0xab4d000,(0x4b1d6a7e53c90821).to_bytes(8,'little'),'explicit software stack guard input, not native guard')
    cpu=B+0xab4c630
    if cpu+0x50 not in memory(c['blocks']):add_bytes(c,cpu+0x50,bytes(8),'explicit CPU timebase offset0 for one software nonce')
    c['counter']=dict(value=0x123456789abc,consumed=0,native=False,pc=B+0x8138544,word=0xd53be0ca)
   else:
    state=B+0xabe4498
    if name=='init':
     d,proof=section(k,state,0x30);assert not any(d);add_bytes(c,state,d,'actual CPU0 boolean generator cold C storage',proof);c['registers'][0]=state
    else:c['registers'][:4]=[state,state+0x28,2,8]
  compressed(ip,c)
 c=load(ip)
 if not tp.exists():original(c,k,tp)
 t=load(tp)
 if not a.targets_only and name not in('publisher','entropy'):compare(a,c,t,label)
 else:print(json.dumps(dict(status='TARGET_STORED',case=name,words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])))

if __name__=='__main__':main()
