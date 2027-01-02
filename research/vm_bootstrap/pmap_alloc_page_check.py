"""Same exhausted PTD recipient -> actual SPTM pmap_page_alloc and VM queue."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import pmap_pte_page_check as pte
import pmap_boot_data_check as data
import secure_dt_check as dt
from pmap_pte_page_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
from early_map_inventory_check import replay_read_proof
HERE=Path(__file__).resolve().parent
ENTRY=B+0x814cde8;PAGE=B+0x18200000;PHYSICAL=data.PA+0x100000
INIT=B+0x810680c;INITEND=B+0x810683c;RELEASE=B+0x8106ccc;INITSP=0xa707f00
HEAD=B+0xab5de40;RETURN=pte.RETURN
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions page physical stolen'.split()]+[(n,C.c_uint)for n in'status returned initialized enqueued'.split()]

def bind(k):
 w,d,_=pte.bind(k);cs=data.Cs(data.CS_ARCH_ARM64,data.CS_MODE_ARM)
 spans=[(0x814cde8,0x814d03c),(0x810c2f0,0x810cba8),(0x8726ff8,0x87270fc),
  (0x810680c,0x810683c),(0x8106ccc,0x8106f9c)]
 for lo,hi in spans:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(build='21G93',spans=spans,words=[[pc,v.hex(),*d[pc]]for pc,v in sorted(w.items())],
  public_source=['osfmk/arm64/sptm/pmap/pmap_data.c:455','osfmk/vm/vm_resident.c:2607,3191,3890'],
  original_entry_correction='814CDE8 is SPTM pmap_page_alloc(ppa,options), not PPL pmap_alloc_page_for_kern(options)')

def original(c,w,d):
 # Reuse the active-PAuth original-word oracle, retaining its explicit
 # independent physical PAuth CPU and exact old software keys/control inputs.
 outer=inspect.getsource(pte.original)
 marker=" ns=dict(vars(data.raw_oracle));ns.update(configure=configure,pac=pac)"
 patch=''' text=text.replace("if pc==c['registers'][30]:", "if pc==c['stop_pc']:")
 text=text.replace("if op=='mrs':", """if op=='mrs'and 'daif'in args:
            known='daif'in c['architecture'];event=dict(kind=9,pc=pc,operand=word,known=known)
            if known:
                value=c['architecture']['daif'];assert not value&~0x3c0
                machine.reg_write(ar.UC_ARM64_REG_PSTATE,(machine.reg_read(ar.UC_ARM64_REG_PSTATE)&~0x3c0)|value)
                machine.emu_start(pc,0,count=1);event['value']=machine.reg_read(GPR[word&31])
            events.append(event)
            if not known:status=3;missing=word;break
        elif op=='mrs':""")
'''
 assert marker in outer;outer=outer.replace(marker,patch+marker)
 ns=dict(vars(pte));exec(compile(outer,__file__+':original-source-DAIF','exec'),ns)
 return ns['original'](c,w,d)

def page_inputs(k,c):
 from early_map_zone_check import section
 data.admit(c,PAGE,b'\xa5'*0x40);data.admit(c,INITSP,b'\xa5'*0x100)
 for a,n in[(B+0x700eae0,16),(B+0x700e780,16)]:data.admit(c,a,section(k,a,n)[0])
 data.admit(c,data.THREAD+0x200,bytes(0x300));put(c,data.THREAD+0x4a0,0x2345678,4)
 hp=((HEAD-B)>>6)&0xffffffff
 for a,v,n in[(B+0xaba0fbc,0,4),(B+0xab5dbc4,0,4),(B+0xaba0bf0,0,4),(B+0xaba0bec,0,4),
  (B+0x79d88e0,0,8),(B+0xab81af0,0,8),(B+0x79d68f8,0,8),(B+0xaba0fa4,0,4),
  (B+0xab60ef0,0,4),(HEAD,hp|(hp<<32),8),(B+0xab481a0,0,8),(B+0xab48198,0,4),
  (B+0xab5dc14,0,4),(B+0xab81e48,0,8),(B+0xab9a420,1,4),(B+0xab5dbe4,1,4)]:data.admit(c,a,v.to_bytes(n,'little'))
 c['page_resource_ABI']=dict(native=False,old_LAB_imported=False,physical=PHYSICAL,record=PAGE,
  descriptor_bytes='raw A5; actual KC vm_page_init writes owner/offset/busy/PPN',
  queue='explicit one-color empty self-linked header and cold counters; actual release_startup produces page links/qstate/count',
  physical_inventory='one explicit software ppnum in the existing software32MiB range, above bootstrap allocations; no native DRAM ownership claim',
  SPTM_frame_metadata='absent; no readiness/range/kind success injected')

def original_stage(c,entry,args,sp,stop):
 z=copy.deepcopy(c);z.update(entry=entry,sp=sp,stop_pc=stop,sequence=[dict(entry=entry,args=args)])
 z['registers']=[0x1122000000000000+i for i in range(31)];z['registers'][:len(args)]=args;z['registers'][30]=stop
 if entry==INIT:z['registers'][8]=PHYSICAL>>14;z['registers'][10]=0;z['registers'][11]=PAGE;z['registers'][12]=0
 return z

def reference(lib,c,w):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];stages=[]
 machine=pte.uc.Uc(pte.uc.UC_ARCH_ARM64,pte.uc.UC_MODE_ARM);machine.ctl_set_cpu_model(pte.ar.UC_CPU_ARM64_MAX);pte.configure(machine,c)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  if kind in(17,18):e=pte.pac(machine,c,kind,pc,operand,out[0],w);out[0]=e['value'];events.append(e);return 1
  assert kind in(8,9),(kind,hex(pc),hex(operand))
  key='tpidr_el1'if kind==8 else'daif';known=key in c['architecture'];e=dict(kind=kind,pc=pc,operand=operand,known=known)
  if known:out[0]=e['value']=c['architecture'][key]
  events.append(e);return int(known)
 @Invoke
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 todo=[]
 if c.get('produce_page'):
  todo=[original_stage(c,INIT,[],INITSP,INITEND),original_stage(c,RELEASE,[PAGE],INITSP,RETURN)]
 todo.append(c)
 for s in todo:
  r=Result();f=pte.State()
  lib.vm_pmap_alloc_page_reference(C.byref(bus),s['entry'],(U*31)(*s['registers']),s['sp'],s['stop_pc'],8,invoke,None,C.byref(r),C.byref(f));stages.append(vr.pl.serial(r))
  if r.status:
   if not strict:strict.append([r.status,r.stop,r.missing,r.width])
   break
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(f),stages=stages,strict=strict,calls=calls,architecture_events=events,accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors={};tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['accesses']=dict(index=j,target=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors['RAM']=ram[:20]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict']]
 if t['architecture_events']!=g['architecture_events']:errors['architecture']=[t['architecture_events'],g['architecture_events']]
 f=g['state'];diff=[j for j in range(31)if f['known_mask']>>j&1 and f['x'][j]!=t['frame']['x'][j]]
 if diff or f['sp']!=t['frame']['sp']:errors['known_CPU']=[diff,f,t['frame']]
 if t['pending']:
  q=t['pending'][-1];p=g['result']['pending']
  if any(p[n]!=q[n]for n in('pc','target','return_pc')):errors['pending']=[q,p]
 save(path,errors);assert not errors,(c['name'],errors)
 get=lambda a,n:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],
  RAM_bytes=sum(not private(a)for a in tm),ordered_accesses=len(ta),PAC_actions=sum(e['kind']in(17,18)for e in g['architecture_events']),
  free_count=get(B+0xaba0fa4,4)if c.get('produce_page')else None,qstate=get(PAGE+0x24,4)>>16&15 if c.get('produce_page')else None,
  page=hex(g['result']['page']),physical=hex(g['result']['physical']),returned=g['result']['returned'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-ptd-page-allocation'));p.add_argument('--parent',type=Path,default=Path('../../pmap-pte-page-inventory/active-pac-v2'));p.add_argument('--bootstrap',type=Path,default=Path('../../pmap-boot-data'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v2');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 k=KC(a.kernel);w,d,source=bind(k);save(out/'source.json',source)
 save(out/'experiment.json',dict(hypothesis='same exhausted PTD caller can enter real pmap_page_alloc and consume an actually initialized/released software page before unsourced SPTM metadata; post-boot IRQ-disabled allocation returns shortage through the true outer PTD RETAB',expected='producer free count0->1 then grab1->0 and qstate3->4; no-page native case stays strict; actual DAIF/PAC and complete stack RAM match',reject='completed queue/page or target RAM imported into C, successful allocator services, any ordered access/RAM/arch difference',old_guest_scopes_reexecuted=0,native_boot_admission=False))
 old=next(c for c in load(a.parent/'inputs.json.gz')if c['name']=='bootstrap-entire629-stock-then-real-allocation');ot=load(a.parent/(old['name']+'-target.json.gz'))
 ip=out/'inputs.json.gz'
 if not ip.exists():
  # All old guest reads are checked on these raw inputs before effects replay.
  raw=copy.deepcopy(load(a.bootstrap/'inputs.json.gz')[-1]);pt=load(a.bootstrap/(raw['name']+'-target.json.gz'))
  base=copy.deepcopy(raw);proof=replay_read_proof(base,pt['accesses']);pte.declare(base);proof+=replay_read_proof(base,ot['accesses'])
  save(out/'ancestor-read-proof.json',dict(passed=True,accesses=proof,old_guest_words_reexecuted=0))
  f=ot['frame'];base.update(entry=ENTRY,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=RETURN,
   sequence=[dict(entry=ENTRY,args=[])],pauth=pte.PAUTH,pte_profile=8,profile=1,retained_actual_caller=True,old_LAB_state_imported=False,native_boot_admission=False)
  base['architecture']['daif']=0
  rows=[]
  c=copy.deepcopy(base);c['name']='same-exhausted-PTD-native-free-inventory-missing';rows.append(c)
  c=copy.deepcopy(base);c.update(name='same-exhausted-PTD-source-page-release-and-dequeue',produce_page=True);page_inputs(k,c);rows.append(c)
  c=copy.deepcopy(base);c['name']='same-exhausted-PTD-postboot-IRQ-disabled-real-return';c['architecture']['daif']=0x80;data.admit(c,B+0x7a92e04,struct.pack('<I',16));rows.append(c)
  compressed(ip,rows)
 inputs=load(ip)
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():
   z=copy.deepcopy(c);stages=[]
   if c.get('produce_page'):
    for label,entry,args,sp,end in [('initialize',INIT,[],INITSP,INITEND),('release',RELEASE,[PAGE],INITSP,RETURN)]:
     s=original_stage(z,entry,args,sp,end);compressed(out/(label+'-input.json.gz'),s);t=original(s,w,d);assert not t['status'],t['strict'];compressed(out/(label+'-target.json.gz'),t);stages.append(t);z['blocks']=t['blocks']
   t=original(z,w,d);t['accesses']=[x for s in stages for x in s['accesses']]+t['accesses'];t['architecture_events']=[e for s in stages for e in s['architecture_events']]+t['architecture_events'];t['instructions']+=sum(s['instructions']for s in stages);compressed(tp,t)
 if a.targets_only:print([dict(name=c['name'],words=load(out/(c['name']+'-target.json.gz'))['instructions'],strict=load(out/(c['name']+'-target.json.gz'))['strict'])for c in inputs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=[HERE/(s+'.c')for s in('pmap_alloc_page','pmap_pte_page','pmap_boot_data','secure_dt','arm_vm_handoff')]+[HERE.parent/'vm_upl_lifetime'/(s+'.c')for s in('page_grab','page_release','delayed_queue','delayed_work')]
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));sig=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p]
 lib.vm_pmap_alloc_page_reference.argtypes=sig+[C.POINTER(Result),C.POINTER(pte.State)];lib.vm_pmap_pte_page_state_reference.argtypes=sig+[C.POINTER(pte.Result),C.POINTER(pte.State)];lib.vm_pmap_boot_data_reference.argtypes=sig+[C.POINTER(data.Result)];lib.vm_secure_dt_reference.argtypes=sig+[C.POINTER(dt.Result)]
 raw=copy.deepcopy(load(a.bootstrap/'inputs.json.gz')[-1]);own=data.reference(lib,raw);compressed(co/'bootstrap-from-raw-C.json.gz',own);ownbase=copy.deepcopy(raw);ownbase['blocks']=own['blocks'];pte.declare(ownbase)
 stock=copy.deepcopy(old);stock['blocks']=ownbase['blocks'];own=pte.reference(lib,stock,w);compressed(co/'consume629-from-own-stock-C.json.gz',own)
 assert own['result']['stop']==ENTRY and own['status']==4
 rows=[]
 for c in inputs:
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():
   z=copy.deepcopy(c);z['blocks']=copy.deepcopy(own['blocks']);z['registers']=own['state']['x'];z['sp']=own['state']['sp']
   if c.get('produce_page'):page_inputs(k,z)
   if c['architecture']['daif']:data.admit(z,B+0x7a92e04,struct.pack('<I',16))
   compressed(cp,reference(lib,z,w))
  rows.append(compare(c,load(out/(c['name']+'-target.json.gz')),load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_PMAP_PAGE_ALLOCATION_PRODUCER',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),old_guest_words_reexecuted=0,C_imported_target_RAM=False,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
if __name__=='__main__':main()
