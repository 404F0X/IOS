"""Actual post-data-bootstrap ASID carveout and virtual-space publications."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import arm_vm_sptm_composed_check as ancestor
import pmap_boot_data_check as data
import pmap_pte_page_check as pte
import pmap_steal_mapping_check as steal
from early_map_inventory_check import replay_read_proof
from early_map_zone_check import section
from pmap_boot_data_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
HERE=Path(__file__).resolve().parent
ENTRY=B+0x8141be4;END=B+0x8141c88;SP=0xa907f00;STEALSP=0xaa07f00
RAW_ARENA=B+0x40250000;RAW_BYTES=0x10000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions bitmap_pa bitmap_va bitmap_bytes virtual_start virtual_end'.split()]+[(n,C.c_uint)for n in'status returned published'.split()]

def bind(k):
 w,d,old=steal.bind(k);nw,nd,r=vr.source(k,[B+0x8141acc,B+0x8726c8c]);w.update(nw);d.update(nd);cs=data.Cs(data.CS_ARCH_ARM64,data.CS_MODE_ARM)
 for pc in range(B+0x7fc0c00,B+0x7fc0d28,4):
  raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 r.update(build='21G93',entry=hex(ENTRY),end=hex(END),reused=old,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  algorithm='SPTM pmap.c1649..1665, same libsptm24B row algorithm as arm_vm_handoff.c; exact raw GPR/stack/zero/DC/PAC effects from KC',
  caller_boundary='explicit mid-function slice ABI after8141BE0; no claim blocked pmap_data_bootstrap returned')
 return w,d,r

def original(c,w,d):
 # Reuse the original-word strict Bus/DC-ZVA runner. Only its existing opaque
 # PAuth cases change to the explicit active CPU used by the new caller ABI.
 src=inspect.getsource(data.original);marker=' ns=dict(vars(raw_oracle));exec('
 patch=''' text=text.replace('initial=frame();before=initial;zva_seen=set()', 'configure(machine,c);initial=frame();before=initial;zva_seen=set()')
 text=text.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)", """elif op=='pacibsp':
            events.append(pac(machine,c,17,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))""")
 text=text.replace("elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))", """elif op=='retab':
            events.append(pac(machine,c,18,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))""")
'''
 assert marker in src;src=src.replace(marker,patch+' ns=dict(vars(raw_oracle));ns.update(configure=configure,pac=pac);exec(')
 ns=dict(vars(data));ns.update(configure=pte.configure,pac=pte.pac);exec(compile(src,__file__+':active-PAuth-DC-original','exec'),ns)
 return ns['original'](c,w,d)

def read_int(c,a,n):
 m=memory(c['blocks']);return int.from_bytes(bytes(m[a+j]for j in range(n)),'little')

def ancestral_targets(k,parent,out,asids):
 """Re-prove all old reads; execute only scopes affected by changed raw Args."""
 dest=out/('ancestor-asids-'+str(asids));dest.mkdir(exist_ok=True)
 raw=load(parent/'producer-input.json.gz');raw=copy.deepcopy(raw)
 if asids:put(raw,ancestor.handoff.SPTM+0x68,asids,8)
 compressed(dest/'raw-input.json.gz',raw)
 work=copy.deepcopy(raw);manifest=[];stages=[]
 changed_binders={'args-copy':ancestor.handoff.bind,'pmap-initialize':ancestor.pmap.bind}
 for info in load(parent/'stages.json'):
  name=info['name'];p=copy.deepcopy(load(parent/(name+'-input.json.gz')));p['blocks']=work['blocks'];old=load(parent/(name+'-target.json.gz'))
  tp=dest/(name+'-target.json.gz');proofpath=dest/(name+'-read-proof.json')
  if tp.exists():t=load(tp)
  else:
   candidate=copy.deepcopy(p)
   try:proof=replay_read_proof(candidate,old['accesses'])
   except AssertionError as exc:
    assert asids and name in changed_binders,(name,exc)
    w,d,r=changed_binders[name](k);save(dest/(name+'-changed-source.json'),r)
    t=ancestor.layout.original(p,w,d);t['new_changed_original']=True
    save(dest/(name+'-changed-input.json'),dict(raw_change=dict(address=hex(ancestor.handoff.SPTM+0x68),width=8,value=asids),first_old_read_difference=str(exc),new_original_words=t['instructions']))
   else:
    t=copy.deepcopy(old);t['blocks']=candidate['blocks'];t['new_changed_original']=False
    save(proofpath,dict(unchanged_ordered_reads=True,accesses=len(proof),old_original_words_reexecuted=0))
   compressed(tp,t)
  work['blocks']=t['blocks'];row=dict(info,new_changed_original=t['new_changed_original']);manifest.append(row);stages.append((p,t))
 save(dest/'stages.json',manifest);compressed(dest/'recipient.json.gz',work)
 return raw,work,manifest,stages

def declare(k,c,*,backing=False):
 c=copy.deepcopy(c);c.update(entry=ENTRY,sp=SP,stop_pc=END,pauth=pte.PAUTH,pte_profile=8,profile=1,
  initial_q=bytes((j*7+23)&255 for j in range(512)).hex(),initial_nzcv=0x20000000,
  new_midfunction_ABI=True,native_boot_admission=False,old_LAB_imported=False,successful_callee_services=0)
 c['new_inputs']=[]
 for a,n,role in[(SP-0x4000,0x4200,'new raw mid-function caller stack'),(STEALSP-0x4000,0x4100,'separate raw stolen-memory caller stack'),
  (B+0x79d87d0,8,'raw ASID bitmap pointer output'),(B+0xab819a0,16,'raw pmap list output'),
  (B+0xab81b48,8,'raw virtual_space_start output'),(B+0xab819b0,8,'raw virtual_space_end output')]:
  data.admit(c,a,(b'\xa5'if a< B else b'\xcc')*n,raw=True);c['new_inputs'].append(dict(address=hex(a),bytes=n,role=role))
 raw,proof=section(k,B+0xabea830,8);data.admit(c,B+0xabea830,raw);c['new_inputs'].append(dict(address=hex(B+0xabea830),bytes=8,role='actual cold next-page count/initialization declaration',source=proof))
 if backing:
  data.admit(c,RAW_ARENA,b'\xa5'*RAW_BYTES);c['new_inputs'].append(dict(address=hex(RAW_ARENA),bytes=RAW_BYTES,role='explicit new raw software bitmap write backing; no DRAM/native ownership claim'))
  c['cpu_profile']=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
 x=[0x3344000000000000+j for j in range(31)];x[19]=c['vstart_source'];x[23]=steal.PMAP;x[25]=((read_int(c,B+0x79d87b4,4)+63)>>3)&0x1ffffff8;x[29]=SP+0x60;x[30]=ENTRY;c['registers']=x
 return c

def target_cases(k,parent,out,w,d):
 groups={}
 for asids in(0,2048):
  raw,recipient,manifest,stages=ancestral_targets(k,parent,out,asids)
  recipient['vstart_source']=load(parent/'pmap-initialize-input.json.gz')['registers'][0]
  groups[asids]=(raw,recipient,manifest,stages)
 rows=[]
 for name,asids,backing,consume in [('parent-zero-ASIDs-real-zero-length-bzero',0,False,True),('changed-raw-ASIDs2048-missing-bitmap-backing',2048,False,False),('changed-raw-ASIDs2048-bitmap-zero-publish-and-steal',2048,True,True)]:
  ip=out/(name+'-input.json.gz');tp=out/(name+'-target.json.gz')
  if not ip.exists():
   c=declare(k,groups[asids][1],backing=backing);c.update(name=name,asids_source=asids,backing=backing,consume_steal=consume);compressed(ip,c)
  c=load(ip)
  if not tp.exists():compressed(tp,original(c,w,d))
  t=load(tp)
  if consume:
   assert not t['status']and t['stop']==END,(name,t['strict'])
   sp=out/(name+'-steal-input.json.gz');st=out/(name+'-steal-target.json.gz')
   if not sp.exists():z=steal_input(c,t['blocks']);compressed(sp,z)
   if not st.exists():compressed(st,original(load(sp),w,d))
  rows.append(c)
 return groups,rows

def steal_input(c,blocks):
 z=copy.deepcopy(c);x=[0x5566000000000000+j for j in range(31)];x[:2]=[0x4000,0];x[30]=steal.RETURN
 z.update(blocks=blocks,entry=steal.ENTRY,registers=x,sp=STEALSP,stop_pc=steal.RETURN);return z

def reference(lib,c,w,*,steal_call=False):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[]
 machine=pte.uc.Uc(pte.uc.UC_ARCH_ARM64,pte.uc.UC_MODE_ARM);machine.ctl_set_cpu_model(pte.ar.UC_CPU_ARM64_MAX);pte.configure(machine,c)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  if kind in(17,18):e=pte.pac(machine,c,kind,pc,operand,out[0],w);out[0]=e['value'];events.append(e);return 1
  assert kind==10 and pc==B+0x7fc0c48,(kind,hex(pc))
  if 'cpu_profile'not in c:return 0
  assert c['cpu_profile']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
  a=operand&~63
  if any(a+j not in cells for j in range(64)):out[0]=2;return 0
  events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=a,bytes=64))
  for j in range(64):assert write(None,pc,a+j,1,0)
  return 1
 @Invoke
 def invoke(_,p,out):out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=steal.Result()if steal_call else Result();f=steal.State();q=struct.unpack('<64Q',bytes.fromhex(c['initial_q']))
 fn=lib.vm_pmap_steal_mapping_reference if steal_call else lib.vm_pmap_bootstrap_virtual_reference
 fn(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['stop_pc'],(U*64)(*q),c['initial_nzcv']>>28,8,invoke,None,C.byref(r),C.byref(f))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(f),strict=strict,architecture_events=events,accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors={};tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['ordered_accesses']=dict(index=j,target=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 diff=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if diff:errors['RAM']=diff[:24]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict']]
 if t['architecture_events']!=g['architecture_events']:errors['architecture']=[t['architecture_events'],g['architecture_events']]
 tf=t['strict_before_frame']if t['status']else t['frame'];f=g['state'];diff=[j for j in range(31)if f['known_mask']>>j&1 and f['x'][j]!=tf['x'][j]]
 if diff or f['sp']!=tf['sp']or(f['nzcv_known']and f['nzcv']!=tf['nzcv']):errors['CPU']=[diff,f,tf]
 if struct.pack('<64Q',*f['q']).hex()!=tf['q']:errors['Q']='SIMD differs'
 save(path,errors);assert not errors,(c['name'],errors)
 return dict(status='PASS',original_words=t['instructions'],ordered_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),all31_GPR_SP_NZCV_Q_compared=True,stop=hex(t['stop']),strict=t['strict'],PAC_actions=sum(e['kind']in(17,18)for e in t['architecture_events']),DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']))

def build(out):
 units=['pmap_bootstrap_virtual','pmap_steal_mapping','pmap_alloc_page','sptm_debug_header','arm_vm_offsets','arm_vm_protection','arm_vm_layout','arm_vm_handoff','kernel_collection','macho_query','secure_dt','pe_bootstrap','bootkc_ranges','sptm_shared_args','libsptm_initialize','pmap_initialize','pmap_boot_data']
 paths=[HERE/(n+'.c')for n in units]+[HERE.parent/'vm_upl_lifetime'/(n+'.c')for n in('page_grab','page_release','delayed_queue','delayed_work')];so=out/'reference.so'
 p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,paths),'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));sig=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p]
 for name,typ in [('sptm_debug_header',ancestor.monitor.Result),('arm_vm_offsets',ancestor.offsets.Result),('arm_vm_protection',ancestor.prot.Result),('arm_vm_layout',ancestor.layout.Result),('arm_vm_handoff',ancestor.handoff.Result),('kernel_collection',ancestor.kc.Result),('secure_dt',ancestor.dt.Result),('pe_bootstrap',ancestor.pe.Result),('bootkc_ranges',ancestor.boot.Result),('sptm_shared_args',ancestor.shared.Result),('libsptm_initialize',ancestor.library.Result),('pmap_initialize',ancestor.pmap.Result)]:getattr(lib,'vm_'+name+'_reference').argtypes=sig+[C.POINTER(typ)]
 new_sig=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p]
 lib.vm_pmap_bootstrap_virtual_reference.argtypes=new_sig+[C.POINTER(Result),C.POINTER(steal.State)];lib.vm_pmap_steal_mapping_reference.argtypes=new_sig+[C.POINTER(steal.Result),C.POINTER(steal.State)]
 return lib

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-bootstrap-virtual'));p.add_argument('--parent',type=Path,default=Path('../../arm-vm-pmap-composed'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v1');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 k=KC(a.kernel);w,d,r=bind(k);save(out/'source.json',r)
 save(out/'experiment.json',dict(hypothesis='real post-call slice translates its ASID bitmap twice and zeroes it before publishing virtual-space bounds; produced bounds feed a real steal call up to missing first_avail',raw_change='separate asids2048 software case changes only original SPTMArgs+68/8B; affected original Args COPY and pmap entry rerun, unchanged scopes use every-read proof',expected='actual zero-length parent bzero retained; changed nonzero bitmap must need raw backing and execute DC/PAC before bounds; C recomputes all ancestral public state from its own raw input',reject='completed bounds, successful translation/zero services, C target-RAM/Frame import, or access/RAM/CPU mismatch',native_boot_admission=False,old_passed_guest_scopes_reexecuted=0))
 groups,inputs=target_cases(k,a.parent,out,w,d)
 if a.targets_only:print([dict(name=c['name'],words=load(out/(c['name']+'-target.json.gz'))['instructions'],strict=load(out/(c['name']+'-target.json.gz'))['strict'])for c in inputs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);lib=build(co);own={}
 for asids,(raw,recipient,manifest,stages)in groups.items():
  cp=co/('ancestor-asids-'+str(asids)+'-own-raw-C.json.gz')
  if not cp.exists():compressed(cp,ancestor.reference(lib,raw,manifest,stages))
  own[asids]=load(cp)
 rows=[]
 for c in inputs:
  g0=own[c['asids_source']];z=copy.deepcopy(c);z['blocks']=g0['blocks'];z['vstart_source']=next(r['dynamic_memory_begin']for r in g0['stage_results']if'dynamic_memory_begin'in r);z=declare(k,z,backing=c['backing']);z.update(name=c['name'],asids_source=c['asids_source'],backing=c['backing'],consume_steal=c['consume_steal'])
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,z,w))
  g=load(cp);row=dict(name=c['name'],prefix=compare(c,load(out/(c['name']+'-target.json.gz')),g,co/(c['name']+'-difference.json')))
  if c['consume_steal']:
   s=steal_input(z,g['blocks']);cp=co/(c['name']+'-steal-C.json.gz')
   if not cp.exists():compressed(cp,reference(lib,s,w,steal_call=True))
   row['steal']=compare(s,load(out/(c['name']+'-steal-target.json.gz')),load(cp),co/(c['name']+'-steal-difference.json'))
   assert g['result']['published']and g['result']['virtual_start']==z['registers'][19]
   row['virtual_start']=hex(g['result']['virtual_start']);row['virtual_end']=hex(g['result']['virtual_end']);row['bitmap_bytes']=g['result']['bitmap_bytes']
  rows.append(row)
 changed=sum(t['instructions']for _,_,_,stages in groups.values()for _,t in stages if t['new_changed_original']);new=sum(v['original_words']for r in rows for v in(r['prefix'],r.get('steal',{}))if'original_words'in v)
 result=dict(status='PASS_PMAP_BOOTSTRAP_VIRTUAL_PUBLICATION',rows=rows,new_original_words=new,changed_ancestor_original_words=changed,old_unchanged_guest_words_reexecuted=0,C_imported_target_RAM_or_Frame=False,successful_translation_or_zero_services=0,native_boot_admission=False,stolen_count_published=False)
 save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
