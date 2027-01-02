"""Complete877A8 writer using actual same-live-CPU VAALE1IS and RETAB."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_permissions_tlb_relocated_check as prior
import sptm_tlbi_cpu_domain as cpu_domain
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
live=prior.live;HERE=prior.HERE;Q=prior.Q;State=prior.State;Result=prior.Result
OLD=Q/'sptm-permissions-tlb-relocated'
def fixture():
 c=load(OLD/'input.json.gz');c.update(name='real-VAALE1IS-post-barriers-authenticated-writer-return',tlbi_cpu_domain=copy.deepcopy(cpu_domain.CONTEXT),permissions_tlb_post_domain=copy.deepcopy(cpu_domain.POST_CONTEXT));return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return prior.bind(c)

def replay_writer(c,parent,out):
 oldc=load(OLD/'input.json.gz');t=load(OLD/'target.json.gz');assert t['instructions']==224 and t['stop']==live.fixups.base(c)+0x86ee0
 for key in ('plan','fields','helper_abi','helper_blocks','helper_ranges','software_dsb_domain','permissions_tlb_known_mask'):assert oldc[key]==c[key],key
 w,d,_=bind(c);f=live.caller_frame(c,parent['frame']['x'],parent['frame']['sp'],parent['frame']['nzcv']>>28,parent['frame'].get('q'))
 assert all(f[k]==t['initial_frame'][k]for k in ('x','sp','pc','nzcv','q'))
 assert parent['frame']['standard_pauth_keys']==t['standard_pauth_keys']
 reader=live.LoaderBacking(c['plan']);count=0
 try:
  for p in parent['overlays']:reader.write(p['address'],bytes.fromhex(p['data']))
  live.declare_raw(reader,c);regs=parent['architecture']['registers']
  for fetch in t['fetches']:
   pc=fetch['pc'];pa,path=live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
   assert pa==fetch['physical']and path==fetch['path']and reader.read(pa,4)==w[pc]==bytes.fromhex(fetch['word'])
  for a,p in zip(t['accesses'],t['translated_accesses']):
   mode,pc,va,n,data=a;pa,path=live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if va>>63 else'ttbr0_el1'],va);raw=bytes.fromhex(data)
   assert(pa,path)==(p['PA'],p['path'])
   if mode=='r':assert reader.read(pa,n)==raw;count+=1
   else:reader.write(pa,raw)
  assert reader.state()['overlays']==t['overlays']
 finally:reader.close()
 save(out/'writer-prefix-read-proof.json',dict(status='PASS',target=str(OLD/'target.json.gz'),retired_words=224,read_words=count,accesses=len(t['accesses']),all_fetch_and_access_VA_PA_equal=True,full_private_RAM_equal=True,guest_words_reexecuted=0,keys_unchanged=True))
 # The old last event represents a rejected/unretired TLBI; its fetch was also
 # outside the224 retired words. The real resumed issue replaces this event.
 r=copy.deepcopy(t);assert r['architecture_events'][-1]==dict(kind=20,pc=t['stop'],operand=t['frame']['x'][9],word=0xd50883e9,known=False)
 r['architecture_events'].pop();r['strict_before_frame']=copy.deepcopy(t['frame']);return r

def original(c,parent,out,*,resume):
 text=inspect.getsource(live.original).replace('def original(c,parent,out,*,bind_fn=bind):','def original(c,parent,out,*,bind_fn=bind,resume=None):').replace("return ns['original'](c,parent,out)","return ns['original'](c,parent,out,resume=resume)")
 marker='    ns=dict(vars(fixups));'
 patch=r'''    raw=" declare_raw(reader,c)\n caller=caller_frame(c,f['x'],f['sp'],f['nzcv']>>28,f.get('q'))\n f.update(caller);f['PSTATE']=(f['PSTATE']&~(15<<28))|(caller['nzcv']<<28)"
    assert raw in text;text=text.replace(raw,' if resume is None:\n'+''.join(' '+line+'\n'for line in raw.splitlines()).rstrip('\n'))
    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index','assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     rn=inst.reg_name(mem.index);index=before['x'][int(rn[1:])]
     if rn[0]=='w':index&=0xffffffff
     shift=inst.operands[-1].shift
     if shift.type:index=(index<<shift.value)&M
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('  try:u.emu_start(pc,0,count=1)',"""  if op in('tlbi','dsb','isb'):
   word=int.from_bytes(w[pc],'little');kind=20 if op=='tlbi'else 11;operand=u.reg_read(rid(9))if kind==20 else word
   ev=cpu_domain.issue_event(c,base(c),kind,pc,word,operand);events.append(ev)
   if not ev['known']:code(u,pc,4,None);strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker).replace('declare_raw=declare_raw)','declare_raw=declare_raw,cpu_domain=cpu_domain)');ns=dict(vars(live),cpu_domain=cpu_domain);exec(compile(text,__file__+':actual-original','exec'),ns);return ns['original'](c,parent,out,bind_fn=bind,resume=resume)

def extra_action(kind,pc,operand,out,h):
 c=h['domain'].c;B=live.fixups.base(c)
 if kind==11 and pc==B+0x87824:return prior.extra_action(kind,pc,operand,out,h)
 word=int.from_bytes(h['helper_words'][pc],'little')
 if kind not in(11,20):return False
 if kind==11:assert word==operand
 ok,event=cpu_domain.step(h['domain'].cpu,c,B,kind,pc,word,operand);h['helper_events'].append(event)
 if not ok:h['helper_strict'].append([3,pc,word,0])
 return ok

def bindlib(lib):
 lib.vm_sptm_permissions_tlb_cpu_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_permissions_tlb_cpu_state_at_reference.restype=C.c_int;return lib
def build(out):
 out.mkdir(parents=True,exist_ok=True);units=('sptm_permissions_tlb_cpu.c','sptm_permissions_tlb.c','sptm_page_permissions.c','sptm_tlb_dispatch.c')
 for name in [*units,*[n[:-2]+'.h'for n in units]]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 p=out/'sptm_tlbi_cpu_domain.py'
 if not p.exists():p.write_bytes((HERE/'sptm_tlbi_cpu_domain.py').read_bytes())
 assert p.read_bytes()==(HERE/'sptm_tlbi_cpu_domain.py').read_bytes(),'changed domain requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def rawcall(lib,h,*,state=None,entry=None,ret=None):
 c=h['domain'].c;f=h['helper_frame'];r=Result();s=State()
 if state is None:state=State((U*31)(*f['x']),c['permissions_tlb_known_mask'],f['sp'],f['nzcv'],1,1)
 lib.vm_sptm_permissions_tlb_cpu_state_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc']if entry is None else entry,C.byref(state),c['helper_abi']['ret']if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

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
 if t['pending']or own['calls']:errors.append('unexpected helper service')
 f=t['frame'];wrong=[j for j in range(31)if s['known_mask']>>j&1 and f['x'][j]!=s['x'][j]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if s['known_mask']>>4&1:errors.append('unknown X4 promoted')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 B=live.fixups.base(c);sequence=[e['pc']-B for e in own['architecture_events']if e['kind']in(11,20,18)]
 if sequence[-5:]!=[0x86ee0,0x86ef4,0x87840,0x87844,0x87854]:errors.append('actual TLBI->dispatcher RETAB->DSB->ISB->writer RETAB order')
 if not(r['returned']and r['stage']==4 and r['dispatch']['returned']and r['dispatch']['emitted']==1 and r['stop']==c['helper_abi']['ret']):errors.append('full real caller return')
 row=dict(status='FAIL'if errors else'PASS_SPTM_PERMISSIONS_TLB_CPU',errors=errors,new_original_words=t['newly_executed_words'],reused_original_words=t['reused_current_scope_words'],total_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),TLBI_issued=r['dispatch']['emitted'],returned=r['returned'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],old_passed_guest_scopes_reexecuted=0,target_state_imported_into_C=False,hardware_completion=False)
 save(out/'difference.json',dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-permissions-tlb-cpu');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed result required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='the actual existing writer/dispatcher stops before VAALE1IS; probed same-live-CPU action20 admits that word and real dispatcher/writer epilogues authenticate caller return',expected='12 new original words, own C recomputes224-word chain and completes same instructions via true CPU actions; all RAM/accesses/PAuth/knownCPU match',reject='host TLB flush/replacement CPU, guessed hardware completion, unknown X4 promoted, target state supplied to C, old guest words rerun',tlbi_cpu_domain=cpu_domain.CONTEXT,post_domain=cpu_domain.POST_CONTEXT,native_boot_admission=False))
 c=fixture();assert not cpu_domain.is_known({},live.fixups.base(c),20,live.fixups.base(c)+0x86ee0,0xd50883e9);unknown=copy.deepcopy(c);unknown.pop('permissions_tlb_post_domain');assert not cpu_domain.is_known(unknown,live.fixups.base(c),11,live.fixups.base(c)+0x87840,0xd5033b9f)
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);resume=replay_writer(c,parent,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=bind(c);save(out/'source.json',source);compressed(tp,original(c,parent,out,resume=resume))
 t=load(tp);print(dict(new=t['newly_executed_words'],total=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 row=compare(c,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True)
 if row['errors']:raise SystemExit(1)
if __name__=='__main__':main()
