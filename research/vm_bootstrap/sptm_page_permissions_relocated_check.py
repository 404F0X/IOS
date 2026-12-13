"""87100/877A8 raw function ABI on independently produced actualMMU/full438."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions leaf_slot old_pte new_pte'.split()]+[(n,C.c_uint)for n in ('status','returned')]
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]

def declare_inputs(k,c,*,writer=False,missing=False):
 del k
 B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 stack=dt+0x4000;sp=high(stack+0x3000);tables=[dt+0x10000,dt+0x14000,dt+0x18000];va=high(dt+0x24000)
 blocks=[dict(address=stack,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0xa53f8),data=struct.pack('<Q',0x100).hex()),dict(address=live.fixups.pa(c,0x5bb30),data=struct.pack('<Q',tables[0]).hex()),dict(address=live.fixups.pa(c,0xa5a58),data=struct.pack('<I',1).hex()),dict(address=live.fixups.pa(c,0xa5a60),data=struct.pack('<QQII',dt,high(dt),0x20,0).hex())]
 reader=live.LoaderBacking(c['plan']);slots=[]
 try:
  for level,pa in enumerate(tables,1):
   shift,mask=struct.unpack('<QQ',reader.read(live.fixups.pa(c,0xfc80+level*0x38+0x10),16));slot=pa+(((va&mask)>>(shift&63))&0xffffffff)*8;slots.append(slot)
   if missing and level>=2:continue
   pte=(tables[level]if level<3 else dt+0x28000)|3
   blocks.append(dict(address=slot,data=struct.pack('<Q',pte).hex()))
 finally:reader.close()
 x={str(n):0x61ec000000000000+n*0x01010101 for n in range(31)};x.update({'0':va,'1':5,'29':sp+0xc0,'30':B+0x736b8})
 c.update(name='writer-strict-dsb'if writer else'leaf-missing-intermediate'if missing else'leaf-three-level',helper_abi=dict(entry=B+(0x877a8 if writer else 0x87100),ret=B+0x736b8,x=x,sp=sp,q=(b'\x7d'*512).hex(),nzcv=2),helper_blocks=blocks,helper_ranges=[[0x87100,0x872b0],[0x877a8,0x8789c]],helper_action_kinds={'retab':18},permissions_geometry=dict(base=B,sp=sp,query=va,tables=tables,slots=slots,slot_VA=high(slots[-1]),missing=missing,writer=writer),helper_input_scope='explicit raw page-table/region/function ABI after own actualMMU/full438; distinct from CPU TTBR tables',native_boot_admission=False,actual_main_continuity=False,target_outputs_imported=False)
 return c['permissions_geometry']
def fixture(**kw):
 c=live.boot.fixture();declare_inputs(None,c,**kw);return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)
def original(c,parent,out):
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    execute='  try:u.emu_start(pc,0,count=1)'
    text=text.replace(execute,"""  if op in('dsb','isb'):
   word=int.from_bytes(w[pc],'little');code(u,pc,4,None)
   events.append(dict(kind=11,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);break
"""+execute)
    text=text.replace('except uc.UcError as error:', 'except uc.UcError as error:\n   if strict:break')
    text=text.replace('   reader.read(a,n)\n   page=a&~0xfff', "   try:reader.read(a,n)\n   except Unbacked as error:\n    strict.append([1,u.reg_read(A.UC_ARM64_REG_PC),a,n,str(error)]);return False\n   page=a&~0xfff")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns);return ns['original'](c,parent,out,bind_fn=bind)
def extra_action(kind,pc,operand,out,h):
 assert kind==11;h['helper_events'].append(dict(kind=kind,pc=pc,operand=operand,known=False));h['helper_strict'].append([3,pc,operand,0]);return False

def bindlib(lib):
 args=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_page_permissions_at_reference.argtypes=args;lib.vm_sptm_page_permissions_at_reference.restype=C.c_int
 lib.vm_sptm_page_permissions_state_at_reference.argtypes=args+[C.POINTER(State)];lib.vm_sptm_page_permissions_state_at_reference.restype=C.c_int;return lib

def build(out):
 out.mkdir(parents=True,exist_ok=True)
 for name in ('sptm_page_permissions.c','sptm_page_permissions.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed source requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_page_permissions.c'),'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))

def rawcall(lib,h,*,frame=None,base=None,ret=None):
 f=frame or h['helper_frame'];c=h['domain'].c;B=live.fixups.base(c)if base is None else base;r=Result();s=State()
 lib.vm_sptm_page_permissions_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret']if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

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
 if t['pending']or own['calls']:errors.append('unexpected callee/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 geo=c['permissions_geometry']
 if not t['status']and(r['value']!=geo['slot_VA']or not r['returned']):errors.append('leaf return')
 if geo['writer']and not(r['new_pte']and t['strict'][0][:2]==[3,geo['base']+0x87824]):errors.append('PTE store before real DSB')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=len([e for e in t['architecture_events']if e['kind']in(17,18)]),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),returned=r['returned'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-page-permissions-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed Q junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='87100 actual leaf walker returns raw level3 slot under region bit100; missing level2 backing stops precise read;877A8 commits PTE then strictly stops real87824 DSB',expected='actual MMU/full438/active PAuth; every private stack access, all RAM, VA-PA, known CPU and key bank match independently recomputed C',reject='ancestor guest rerun, target RAM/keys/CPU supplied to C, hidden private stack, identity auth, successful missing callee or guessed barrier',native_boot_admission=False,actual_main_continuity=False))
 items=[fixture(),fixture(missing=True),fixture(writer=True)];ip=out/'inputs.json.gz'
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
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_PAGE_PERMISSIONS_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
