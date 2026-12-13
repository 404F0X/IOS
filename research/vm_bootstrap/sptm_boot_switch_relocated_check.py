"""Relocated89098 active-layout publication on own actualMMU/full438 recipient."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import secure_dt_check as adt
from sptm_page_permissions_relocated_check import State
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q;M=live.M
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions phase_flags converted'.split()]+[(n,C.c_uint)for n in ('status','returned')]
ATOMIC_DOMAIN=dict(processing_elements=1,memory='Normal RAM',synchronous=True,DMA_or_async_observers=False,operation='real LDSETL release RMW; serial software visibility')

def declare_inputs(k,c,*,atomic=True,duplicate=False):
 del k
 B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&M
 node_pa=c['bootargs_address']+0x1000;wrapper_pa=c['bootargs_address']+0x2000;stack=dt+0x4000;sp=high(stack+0x3000)
 props={'name':b'memory-map\0'}
 for name in ('SPTM-ro','BootKC-ro','TXM-ro'):props[name]=struct.pack('<QQ',*c['plan']['memory_map'][name])
 node=adt.encode_node(props);x={str(n):0x61ab000000000000+n*0x01010101 for n in range(31)}
 x.update({'19':0x1919191919191919,'20':0x2020202020202020,'21':B+0xa53f8,'23':B+0x5b000,'24':B+0x59000,'27':B+0xa5000,'29':sp+0xc0,'30':B+0x89098})
 phase=0x173 if duplicate else 0x73
 c.update(name='duplicate-phase-real-diagnostic'if duplicate else'unknown-release-atomic-domain'if not atomic else'serialized-phase-to-real-DSB',helper_abi=dict(entry=B+0x89098,ret=B+0x893a4,x=x,sp=sp,q=(b'\x7d'*512).hex(),nzcv=2),helper_blocks=[dict(address=node_pa,data=node.hex()),dict(address=wrapper_pa,data=struct.pack('<QQ',high(node_pa),len(node)).hex()),dict(address=stack,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0x586f8),data=struct.pack('<Q',high(node_pa)).hex()),dict(address=live.fixups.pa(c,0x589a0),data=struct.pack('<Q',high(wrapper_pa)).hex()),dict(address=live.fixups.pa(c,0xa53f8),data=struct.pack('<Q',phase).hex()),dict(address=live.fixups.pa(c,0xa5a58),data=struct.pack('<I',1).hex()),dict(address=live.fixups.pa(c,0xa5a60),data=struct.pack('<QQII',phys,virt,c['fields']['mem_size']>>14,0).hex())],helper_ranges=[[0x89098,0x893a4],[0x89be0,0x89c40],[0x89d10,0x89d58],[0x726a0,0x72924],[0x6be10,0x6bef8],[0x6dc94,0x6dc9c]],helper_action_kinds={'retab':18},switch_atomic_domain=copy.deepcopy(ATOMIC_DOMAIN)if atomic else None,switch_known_mask=0x7fffffff&~(1<<4),switch_geometry=dict(base=B,node=high(node_pa),wrapper=high(wrapper_pa),sp=sp,phase=phase),helper_input_scope='explicit89098 active88770 outer-frame/raw phase/region/node ABI after independently generated actualMMU/full438; actual regions producer and main caller not asserted',native_boot_admission=False,actual_main_continuity=False,hardware_barrier_domain=None)
 return c['switch_geometry']
def fixture(**kw):
 c=live.boot.fixture();declare_inputs(None,c,**kw);return c
def cases():return[fixture(),fixture(atomic=False),fixture(duplicate=True)]
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)
def atomic_known(c,pc,word):return pc==live.fixups.base(c)+0x8909c and word==0xf86832a8 and c.get('switch_atomic_domain')==ATOMIC_DOMAIN
def switch_event(c,pc,word):
 known=atomic_known(c,pc,word);return dict(kind=11,pc=pc,operand=word,word=word,known=known,domain='single-PE synchronous Normal RAM release atomic'if known else'unknown architecture domain',hardware_completion=False)

def original(c,parent,out,*,resume=None):
 if resume is not None:
  resume=copy.deepcopy(resume)
  if resume.get('status')not in(1,2):resume['strict_before_frame']=copy.deepcopy(resume['frame'])
 text=inspect.getsource(live.original).replace('def original(c,parent,out,*,bind_fn=bind):','def original(c,parent,out,*,bind_fn=bind,resume=None):').replace("return ns['original'](c,parent,out)","return ns['original'](c,parent,out,resume=resume)");marker='    ns=dict(vars(fixups));'
 patch=r'''    raw=" declare_raw(reader,c)\n caller=caller_frame(c,f['x'],f['sp'],f['nzcv']>>28,f.get('q'))\n f.update(caller);f['PSTATE']=(f['PSTATE']&~(15<<28))|(caller['nzcv']<<28)"
    assert raw in text
    text=text.replace(raw,' if resume is None:\n'+''.join(' '+line+'\n'for line in raw.splitlines()).rstrip('\n'))
    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index','assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     rn=inst.reg_name(mem.index);index=before['x'][int(rn[1:])]
     if rn[0]=='w':index&=0xffffffff
     shift=inst.operands[-1].shift
     if shift.type:index=(index<<shift.value)&M
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('  try:u.emu_start(pc,0,count=1)',"""  if op in('ldsetl','dsb','isb'):
   word=int.from_bytes(w[pc],'little');ev=switch_event(c,pc,word);events.append(ev)
   if not ev['known']:code(u,pc,4,None);strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);text=text.replace('declare_raw=declare_raw)','declare_raw=declare_raw,switch_event=switch_event)');ns=dict(vars(live),switch_event=switch_event);exec(compile(text,__file__+':actual-original','exec'),ns);t=ns['original'](c,parent,out,bind_fn=bind,resume=resume)
 if t['status']==4:
  pc=t['trace'][-1];assert t['frame']['x'][30]==pc+4
  t['pending']=[dict(pc=pc,target=t['stop'],return_pc=pc+4,arguments=t['frame']['x'][:8],defined_argument_mask=1)]
 return t

def extra_action(kind,pc,operand,out,h):
 if kind!=11:return False
 ev=switch_event(h['domain'].c,pc,operand);h['helper_events'].append(ev)
 if not ev['known']:h['helper_strict'].append([3,pc,operand,0])
 return ev['known']
def bindlib(lib):
 lib.vm_sptm_boot_switch_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_boot_switch_state_at_reference.restype=C.c_int;return lib
def build(out):
 out.mkdir(parents=True,exist_ok=True);units=('sptm_boot_switch.c','sptm_debug_header.c')
 for name in [*units,*[n[:-2]+'.h'for n in units]]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def rawcall(lib,h,*,state=None,entry=None):
 c=h['domain'].c;f=h['helper_frame'];r=Result();s=State()
 if state is None:state=State((U*31)(*f['x']),c['switch_known_mask'],f['sp'],f['nzcv'],1,1)
 lib.vm_sptm_boot_switch_state_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc']if entry is None else entry,C.byref(state),8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

def reference(lib,c,stages,out):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s);return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)
def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-1):j+3],C=own[key][max(0,j-1):j+3])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 calls=own['calls']
 if len(t['pending'])!=len(calls):errors.append('pending count')
 for a,b in zip(t['pending'],calls):
  for key in('pc','target','return_pc','defined_argument_mask'):
   if a[key]!=b[key]:errors.append('pending '+key)
  for n in range(8):
   if b['defined_argument_mask']>>n&1 and a['arguments'][n]!=b['arguments'][n]:errors.append('pending argument '+str(n))
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[j for j in range(31)if s['known_mask']>>j&1 and f['x'][j]!=s['x'][j]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),phase_flags=r['phase_flags'],converted=r['converted'],returned=r['returned'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],old_passed_guest_scopes_reexecuted=0,hardware_completion=False,actual_main_continuity=False)
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-switch-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed result required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual89098 phase release atomic and890B0..892F0 real DT helpers publish converted loader image addresses and format3; first unresolved architecture operation retained',expected='explicit single-PE Normal RAM atomic case stops89384 DSB; unknown atomic stops8909C without RAM mutation; duplicate bit commits RMW then real94A84 diagnostic; all RAM/VA-PA/PAuth/knownCPU match',reject='target outputs as C inputs; successful missing hardware/helper; guest ancestor rerun; invented native phase/regions; changed ancestor barrier_domain',atomic_software_domain=ATOMIC_DOMAIN,native_boot_admission=False,old_passed_guest_scopes_reexecuted=0))
 items=cases();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not tp.exists():
   _,_,source=bind(c);save(co/'source.json',source);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  row=compare(c,t,load(cp),co);rows.append(row);print(row,flush=True)
 result=dict(status='PASS_SPTM_BOOT_SWITCH'if all(not r['errors']for r in rows)else'FAIL',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),old_guest_scopes_reexecuted=0,target_state_imported_into_C=False);save(co/'checks.json',result);save(out/'checks.json',result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
