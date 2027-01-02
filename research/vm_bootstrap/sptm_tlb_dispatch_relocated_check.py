"""Relocated86C4C TLBI operand/dispatch; actual MMU and PAuth, unknown issue."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_tables_relocated_check as tables
from research.sptm.startup_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions metadata frame_kind format opcode operand emitted'.split()]+[(n,C.c_uint)for n in ('status','returned')]

def declare_inputs(k,c,*,kind=8,pages=1,selector=1,asid=0,misaligned=False,granule=0):
 del k
 B=live.fixups.base(c);phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];dt=c['plan']['memory_map']['DeviceTree'][0]
 high=lambda a:(virt+a-phys)&live.M
 stack=dt+0x4000;sp=high(stack+0x3000);root=dt+0x10000;meta=dt+0x18000;index=(root-phys)>>14;metabase=(high(meta)-index*16)&live.M
 raw=bytearray(b'\xcc'*16);raw[2]=kind;struct.pack_into('<H',raw,4,asid);raw[10]=granule
 va=virt+0x600000+int(misaligned)
 blocks=[dict(address=stack,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0x5bb40),data=struct.pack('<QQ',phys,phys+c['fields']['mem_size']).hex()),dict(address=live.fixups.pa(c,0x594e0),data=struct.pack('<Q',metabase).hex()),dict(address=meta,data=raw.hex())]
 x={str(j):0x71bc000000000000+j*0x01010101 for j in range(31)};x.update({str(j):v for j,v in enumerate([root,va,pages,selector])});x.update({'29':sp+0xc0,'30':B+0x87840})
 name='kind%d-span%d-selector%d%s'%(kind,pages,selector,'-misaligned'if misaligned else'')
 c.update(name=name,helper_abi=dict(entry=B+0x86c4c,ret=B+0x87840,x=x,sp=sp,q=(b'\x7d'*512).hex(),nzcv=2),helper_blocks=blocks,helper_ranges=[[0x86c4c,0x86f88],[0x8c08c,0x8c154]],helper_action_kinds={'retab':18},
  tlb_geometry=dict(base=B,kind=kind,pages=pages,selector=selector,ASID=asid,granule_selector=granule,root_physical=root,metadata_physical=meta,metadata_virtual=high(meta),VA=va,sp=sp),
  helper_input_scope='explicit raw function ABI, dense metadata and stack; own actual-MMU/full438 ancestor supplies geometry pointers and source bytes',native_boot_admission=False,TLB_issue_policy='unknown',TLB_completion_supplied=False)
 return c['tlb_geometry']

def fixture(**kw):
 c=live.boot.fixture();declare_inputs(None,c,**kw);return c
def cases():return[fixture(),fixture(kind=18,pages=37),fixture(kind=17,asid=0xabcd),fixture(kind=17,pages=4096,selector=4,asid=0x1234),fixture(pages=0),fixture(kind=17,asid=0x1234,misaligned=True)]
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):
 w,d,receipt=live.bind(c);B=live.fixups.base(c)
 for pc,raw in w.items():
  if B+0x86c4c<=pc<B+0x86ef8 or B+0x8c08c<=pc<B+0x8c154:assert int.from_bytes(raw,'little')==WORDS[pc-B][0],hex(pc)
 return w,d,receipt

def original(c,parent,out):
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index','assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     rn=inst.reg_name(mem.index);index=before['x'][int(rn[1:])]
     if rn[0]=='w':index&=0xffffffff
     shift=inst.operands[-1].shift
     if shift.type:index=(index<<shift.value)&M
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('  try:u.emu_start(pc,0,count=1)', """  if op in('tlbi','sys'):
   word=int.from_bytes(w[pc],'little');events.append(dict(kind=20,pc=pc,operand=u.reg_read(rid(9)),word=word,known=False));strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)""")
    text=text.replace('strict.append([4,pc,pc,0]);break',"""strict.append([4,pc,pc,0])
   if trace and d[trace[-1]][0]=='bl':pending.append(dict(pc=trace[-1],target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]))
   break""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind)

def bindlib(lib):
 fn=lib.vm_sptm_tlb_dispatch_state_at_reference;fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];fn.restype=C.c_int;return lib
def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in ['sptm_tlb_dispatch.c','sptm_tlb_dispatch.h']:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_tlb_dispatch.c'),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def extra_action(kind,pc,operand,out,h):
 if kind==20:
  word=int.from_bytes(h['helper_words'][pc],'little');h['helper_events'].append(dict(kind=20,pc=pc,operand=operand,word=word,known=False));h['helper_strict'].append([3,pc,word,0]);return 0
 h['helper_strict'].append([3,pc,operand,0]);return 0
def rawcall(lib,h,*,frame=None,base=None,ret=None):
 f=frame or h['helper_frame'];c=h['domain'].c;B=live.fixups.base(c)if base is None else base;ret=c['helper_abi']['ret']if ret is None else ret
 s=State();s.x[:]=f['x'];s.known_mask=h['helper_defined_mask'];s.sp=f['sp'];s.sp_known=1;s.nzcv=f['nzcv'];s.nzcv_known=1;r=Result();end=State()
 lib.vm_sptm_tlb_dispatch_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],C.byref(s),ret,8,h['helper_invoke'],None,C.byref(r),C.byref(end));return r,end
def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,tlb_result=r,tlb_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)
def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-2):j+3],C=own[key][max(0,j-2):j+3])
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('status/strict')
 if t['pending']!=[dict(pc=p['pc'],target=p['target'],return_pc=p['return_pc'],arguments=p['arguments'])for p in own['calls']]:errors.append('pending')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[j for j in range(31)if s['known_mask']>>j&1 and f['x'][j]!=s['x'][j]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and f['sp']!=s['sp']:errors.append('known SP')
 if s['nzcv_known']and f['nzcv']!=s['nzcv']:errors.append('known NZCV')
 if not t['status']and(not r['returned']or r['value']!=f['x'][0]):errors.append('return')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),returned=r['returned'],opcode=hex(r['opcode']),operand=hex(r['operand']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']))
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-tlb-dispatch-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='dense root-frame metadata and source geometry on own actual-MMU/full438 ancestor determine full86C4C TLBI/SYS dispatch with real signed-LR stacks',expected='kind8/18 allASID, kind17 ASID; span0 returns, span1 and multi-page range preserve actual operand and strict action20; misalignment reaches actual diagnostic; all private accesses/PA paths/RAM/PAC/knownCPU agree',reject='identityPAC, target outputs into C, opaque successful TLBI, ancestor guest rerun, private stack exclusions',native_boot_admission=False,hardware_issue_policy='unknown'))
 items=cases();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items;stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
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
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_TLB_DISPATCH_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=32234,old_passed_guest_words_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,TLB_issue_or_completion_supplied=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
