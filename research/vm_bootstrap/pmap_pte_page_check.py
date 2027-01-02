"""21G93 PTE/PTD consumers of independently produced pmap_data_bootstrap stock."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import pmap_boot_data_check as data
import secure_dt_check as dt
from pmap_boot_data_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
from early_map_inventory_check import replay_read_proof
from unicorn import arm64_const as ar
import unicorn as uc
HERE=Path(__file__).resolve().parent
ENTRY=B+0x814105c;ALLOC=B+0x814e924;PMAP=B+0xab81820
RETURN=0x110000;SP=0xa607f00;ATTR=0xa620000;GEOMETRY=ATTR+0x100
TABLE=data.ARENA+0xc000;VA=0xfffffe0123456789
# Explicit software architecture inputs. These keys are fixture constants.
PAUTH=dict(scr_el3=0x30401,hcr_el2=0x30080000000,pstate=5,
 sctlr_el1=1<<30,tcr_el1=16|(16<<16)|(1<<37)|(1<<38),
 apibkeylo_el1=0x123456789abcdef0,apibkeyhi_el1=0xfedcba9876543210)

class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions ptd pvh'.split()]+[(n,C.c_uint)for n in'status returned'.split()]
class State(C.Structure):
 _fields_=[('x',U*31),('known_mask',U),('sp',U),('nzcv',U),('sp_known',C.c_uint),('nzcv_known',C.c_uint)]

def configure(machine,c):
 # Flat sparse KC execution has no native TTBR producer. PAC instructions are
 # PC independent and execute on a separate explicit active-PAuth CPU at a
 # low physical alias; original operands/SP and resulting LR/PC are retained.
 pcu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pcu.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
 pcu.mem_map(0x200000,0x1000);machine._pac_cpu=pcu
 p=c['pauth']
 for name,enc in dict(scr_el3=(3,6,1,1,0),hcr_el2=(3,4,1,1,0),sctlr_el1=(3,0,1,0,0),
  tcr_el1=(3,0,2,0,2),apibkeylo_el1=(3,0,2,1,2),apibkeyhi_el1=(3,0,2,1,3)).items():pcu.cpr_write(*enc,p[name])
 pcu.reg_write(ar.UC_ARM64_REG_PSTATE,p['pstate'])

def pac(machine,c,kind,pc,operand,modifier,w):
 assert kind in(17,18,22)
 if kind==22:assert w[pc]==bytes.fromhex('ff2303d5')
 pcu=machine._pac_cpu;pcu.mem_write(0x200000,w[pc]);pcu.ctl_remove_cache(0x200000,0x200004)
 pcu.reg_write(ar.UC_ARM64_REG_LR,operand);pcu.reg_write(ar.UC_ARM64_REG_SP,modifier)
 try:pcu.emu_start(0x200000,0,count=1)
 except uc.UcError:
  # RETAB has completed and published its authenticated PC. The auxiliary
  # physical CPU has no backing/translation for the KC recipient instruction.
  if kind!=18 or pcu.reg_read(ar.UC_ARM64_REG_PC)==0x200000:raise
 destination=ar.UC_ARM64_REG_PC if kind==18 else ar.UC_ARM64_REG_LR
 value=pcu.reg_read(destination)
 machine.reg_write(destination,value)
 if kind!=18:machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
 return dict(kind=kind,pc=pc,word=int.from_bytes(w[pc],'little'),operand=operand,modifier=modifier,value=value)

def bind(k):
 w={};d={};cs=data.Cs(data.CS_ARCH_ARM64,data.CS_MODE_ARM)
 spans=[(0x814105c,0x814122c),(0x814e924,0x814eac8),(0x8726990,0x8726c8c),
  (0x802fb84,0x802fbd0),(0x813cad8,0x813cb50)]
 for lo,hi in spans:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(build='21G93',spans=spans,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  source='Apple xnu-10063.141.1 osfmk/arm64/sptm/pmap/{pmap.c:6204,pmap_data.c:1670,1801,1867}',
  native_boot_admission=False,allocation_services=0)

def abi(c,entry=ENTRY,args=(PMAP,TABLE,VA,3,1)):
 x=[0x1122000000000000+i for i in range(31)];x[:len(args)]=args;x[30]=RETURN
 return dict(entry=entry,registers=x,sp=SP,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def declare(c):
 # Earlier bootstrap's private compiler frame is excluded; every byte of the
 # new consumer's separate stack is compared, including nested helper frames.
 data.admit(c,SP-0x4000,b'\xa5'*0x4000)
 for a,raw in[(B+0x7a64c70,struct.pack('<Q',data.PA)),(PMAP,b'\xcc'*0x30),
  (ATTR,struct.pack('<Q',GEOMETRY)),(GEOMETRY,b'\xcc'*(3*0x38))]:data.admit(c,a,raw)
 put(c,PMAP+0x20,ATTR,8);put(c,GEOMETRY+2*0x38+8,0x1ffffff,8)
 # This existing software mapping covers the arena; its range bounds belong
 # to the same explicit libsptm mapping ABI used by the bootstrap producer.
 put(c,B+0x7ad6490,data.ARENA,8);put(c,B+0x7ad6498,data.ARENA+0x4000000,8)
 c.update(abi(c));c.update(pauth=PAUTH,profile=1,pte_profile=8,
  software_ABI='separate consumer function ABI, kernel-pmap identity and geometry records; source producer owns PVH/PTD root/count/offset/lock',
  native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0)
 return c

def original(c,w,d):
 # The CPU executes only the original KC words. Sequence steps are explicit
 # caller ABI calls after actual RETAB to RETURN; no callee result is supplied.
 text=inspect.getsource(data.raw_oracle.original).replace('for _ in range(500):','for _ in range(100000):')
 text=text.replace('initial=frame()',"configure(machine,c);initial=frame();completed=[];step=0")
 text=text.replace("if pc==c['registers'][30]:break", """if pc==c['registers'][30]:
            completed.append(frame())
            if step+1>=len(c['sequence']):break
            step+=1;s=c['sequence'][step]
            for j,value in enumerate(s['args']):machine.reg_write(GPR[j],value)
            machine.reg_write(ar.UC_ARM64_REG_LR,c['registers'][30]);machine.reg_write(ar.UC_ARM64_REG_PC,s['entry']);continue""")
 text=text.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)", """elif op=='pacibsp':
            if c['pte_profile']!=8:status=3;missing=word;break
            events.append(pac(machine,c,17,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))""")
 text=text.replace("elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))", """elif op=='retab':
            events.append(pac(machine,c,18,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))""")
 text=text.replace("elif op=='paciza':", "elif op in('wfe','autibsp'):status=3;missing=word;break\n        elif op=='paciza':")
 text=text.replace('trace=trace,architecture_events=events,','trace=trace,completed=completed,architecture_events=events,')
 ns=dict(vars(data.raw_oracle));ns.update(configure=configure,pac=pac)
 exec(compile(text,__file__+':original-CPU','exec'),ns)
 return ns['original'](c,w,d)

def reference(lib,c,w):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];completed=[]
 machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
 pages={pc&~0xfff for pc in w}|{RETURN&~0xfff}
 for page in pages:machine.mem_map(page,0x1000)
 for pc,word in w.items():machine.mem_write(pc,word)
 configure(machine,c)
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
  if kind in(17,18):
   if c['pte_profile']!=8:return 0
   event=pac(machine,c,kind,pc,operand,out[0],w);out[0]=event['value'];events.append(event);return 1
  if kind==8:
   known='tpidr_el1'in c['architecture'];e=dict(kind=kind,pc=pc,operand=operand,known=known)
   if known:out[0]=e['value']=c['architecture']['tpidr_el1']
   events.append(e);return int(known)
  return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);x=list(c['registers']);sp=c['sp']
 for step in c['sequence']:
  x[:len(step['args'])]=step['args'];x[30]=RETURN;r=Result();f=State()
  lib.vm_pmap_pte_page_state_reference(C.byref(bus),step['entry'],(U*31)(*x),sp,RETURN,c['pte_profile'],invoke,None,C.byref(r),C.byref(f))
  if r.status:
   if not strict:strict.append([r.status,r.stop,r.missing,r.width])
   break
  x=list(f.x);sp=f.sp;completed.append(dict(x=x.copy(),sp=sp,known_mask=f.known_mask))
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(f),completed=completed,strict=strict,
  architecture_events=events,calls=calls,accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks']);errors={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['accesses']=dict(index=j,target=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors['RAM']=ram[:20]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict']]
 if t['architecture_events']!=g['architecture_events']:errors['architecture']=[t['architecture_events'][:15],g['architecture_events'][:15]]
 if len(t['completed'])!=len(g['completed']):errors['completed']=[len(t['completed']),len(g['completed'])]
 for i,(tf,gf)in enumerate(zip(t['completed'],g['completed'])):
  diff=[j for j in range(31)if gf['known_mask']>>j&1 and tf['x'][j]!=gf['x'][j]]
  if diff or tf['sp']!=gf['sp']:errors['CPU']=[i,diff,tf,gf];break
 if t['pending']:
  q=t['pending'][-1];p=g['result']['pending']
  if any(q[n]!=p[n]for n in('pc','target','return_pc'))or any(p['defined_argument_mask']>>j&1 and p['arguments'][j]!=q['arguments'][j]for j in range(8)):errors['pending']=[q,p]
 save(path,errors);assert not errors,(c['name'],errors)
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],completed_returns=len(t['completed']),
  stop=hex(t['stop']),strict=t['strict'],ordered_accesses=len(ta),RAM_bytes=sum(not private(a)for a in tm),PAC_actions=sum(e['kind']in(17,18)for e in t['architecture_events']))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-pte-page-inventory/active-pac-v2'));p.add_argument('--parent',type=Path,default=Path('../../pmap-boot-data'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v2');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 k=KC(a.kernel);w,d,source=bind(k);save(out/'source.json',source)
 save(out/'experiment.json',dict(hypothesis='Existing bootstrap stock supplies actual pop/init/PVH publication and real PAuth return; all629 PTDs can be consumed and next allocation stops at814CDE8',expected='same-Bus root/count/PVH writes, complete RAM including consumer stacks, actual PACIBSP/RETAB, no successful allocation service',reject='access/RAM/PAuth/CPU/pending difference or target RAM imported by C',old_passed_guest_scopes_reexecuted=0))
 raw=copy.deepcopy(load(a.parent/'inputs.json.gz')[-1]);prefix=load(a.parent/(raw['name']+'-target.json.gz'))
 # Reuse only the saved producer's ordered effects after proving every read
 # against these same raw inputs. The C side runs its own producer from raw.
 target=copy.deepcopy(raw);proof=replay_read_proof(target,prefix['accesses']);save(out/'bootstrap-read-proof.json',dict(passed=True,accesses=proof,old_original_words_reexecuted=0,source=str(a.parent/(raw['name']+'-target.json.gz'))))
 declare(target);ip=out/'inputs.json.gz'
 if not ip.exists():
  rows=[]
  def add(name,sequence,profile=8,unknown_thread=False):
   c=copy.deepcopy(target);c.update(name=name,sequence=sequence,pte_profile=profile);first=sequence[0];c.update(abi(c,first['entry'],first['args']))
   if unknown_thread:c['architecture'].pop('tpidr_el1',None)
   rows.append(c)
  init=dict(entry=ENTRY,args=[PMAP,TABLE,VA,3,1]);alloc=dict(entry=ALLOC,args=[1])
  add('bootstrap-stock-init-pvh-and-reuse',[init,dict(entry=ENTRY,args=[PMAP,TABLE,VA+0x8000000,3,0])])
  add('bootstrap-entire629-stock-then-real-allocation',[alloc]*630)
  add('bootstrap-stock-current-thread-unknown',[init],unknown_thread=True)
  add('bootstrap-stock-PAuth-profile-unknown',[init],profile=0)
  compressed(ip,rows)
 inputs=load(ip)
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
 if a.targets_only:
  print([dict(name=c['name'],words=load(out/(c['name']+'-target.json.gz'))['instructions'],strict=load(out/(c['name']+'-target.json.gz'))['strict'])for c in inputs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(HERE/(n+'.c'))for n in('pmap_pte_page','pmap_boot_data','secure_dt','arm_vm_handoff')]+['-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));sig=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p]
 lib.vm_pmap_pte_page_state_reference.argtypes=sig+[C.POINTER(Result),C.POINTER(State)]
 lib.vm_pmap_boot_data_reference.argtypes=sig+[C.POINTER(data.Result)];lib.vm_secure_dt_reference.argtypes=sig+[C.POINTER(dt.Result)]
 own=data.reference(lib,raw);compressed(co/'bootstrap-from-raw-C.json.gz',own);assert own['status']==4
 ownbase=copy.deepcopy(raw);ownbase['blocks']=own['blocks'];declare(ownbase)
 rows=[]
 for c in inputs:
  z=copy.deepcopy(c);z['blocks']=copy.deepcopy(ownbase['blocks'])
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,z,w))
  rows.append(compare(c,load(out/(c['name']+'-target.json.gz')),load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_PMAP_PTE_PTD_INVENTORY',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),
  old_passed_original_words_reexecuted=0,C_imported_target_RAM=False,successful_allocation_services=0,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
if __name__=='__main__':main()
