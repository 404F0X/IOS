"""Source BootKC-rs workspace -> explicit layout ABI on one live MMU Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct
from pathlib import Path
import sptm_layout_reserve_check as reserve
import sptm_boot_workspace_relocated_check as workspace
import sptm_main_workspace_check as mainworkspace
from vnode_reference_check import U,load,save,compressed
live=reserve.live;inventory=reserve.inventory;layout=inventory.first.workspace
entry=layout.entry;allocate=inventory.first.allocate;HERE=Path(__file__).resolve().parent;Q=live.Q
State=inventory.State;Result=reserve.Result

def fixture():
 c=layout.fixture(full_ram=True);B=live.fixups.base(c);pa,n=c['plan']['memory_map']['BootKC-rs'];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda p:(p-phys+virt)&live.M
 bounds=[live.fixups.pa(c,o)for o in(0x59250,0x59218)]
 c['helper_blocks']=[b for b in c['helper_blocks']if b['address']not in bounds]
 c['layout_abi']=copy.deepcopy(c['helper_abi']);c['layout_abi']['ret']=B+0x89028
 # Same raw pair drives both the actual required-property query and this
 # explicitly declared descriptor ABI. Assigned VA is left rawA5.
 for b in c['helper_blocks']:
  if b['address']==live.fixups.pa(c,0xa5418):
   raw=bytearray.fromhex(b['data']);off=2*40;struct.pack_into('<Q',raw,off,B+0x677f);raw[off+8]=2;struct.pack_into('<Q',raw,off+16,pa);struct.pack_into('<I',raw,off+32,(n+0x3fff)>>14);raw[off+36]=0x41;b['data']=raw.hex()
 ws=copy.deepcopy(c);workspace.declare_inputs(None,ws,cpu=True)
 # The existing73878 internal-block ABI takes a raw serialized memory-map
 # node/wrapper, its two carrier pointers, and raw virt/phys fields. It
 # executes actual property traversal; no completed query return is supplied.
 for b in ws['helper_blocks']:
  if b['address']in bounds or b['address']==pa:continue
  c['helper_blocks'].append(copy.deepcopy(b))
 for b in c['helper_blocks']:
  for address in bounds:assert not(b['address']<address+8 and address<b['address']+len(bytes.fromhex(b['data']))),'workspace output prefilled'
 x=copy.deepcopy(c['layout_abi']['x']);x['30']=B+0x73694
 c['helper_abi']=dict(entry=B+0x73878,ret=B+0x73914,x=x,sp=c['layout_abi']['sp'],q=c['layout_abi']['q'],nzcv=2)
 c['helper_ranges'] += [[0x73878,0x73914],[0x72858,0x72924],[0x726a0,0x727c4],[0x6dc94,0x6dc9c],[0x6be10,0x6bef8],[0x6dcb4,0x6dcd8],[0x88770,0x89028],[0x87334,0x877a8],[0x89bc8,0x89c08],[0x87de4,0x8810c]]
 c.update(name='source-BootKC-rs-workspace-layout',workspace_geometry=dict(source_pair=[pa,n],start=high(pa),begin_PA=pa+0x4000,end_PA=pa+n,expected_pool1_pages=(n>>14)-1,metadata_PA=c['layout_geometry']['parameters'][2],metadata_bytes=0x40000),
  raw_bounds_removed=[B+0x59250,B+0x59218],source_descriptor=dict(index=2,name=B+0x677f,physical=pa,pages=(n+0x3fff)>>14,kind=2,flags=0x41,assigned_VA='rawA5'),
  helper_input_scope='actual73878 query/clear/publication then explicit raw88770 function-ABI join on same reader/domain; all raw phase/descriptor/storage/query ABI declarations precede workspace; no same-main claim',actual_same_main=False,native_boot_admission=False)
 return c

def bind(c):return layout.bind(c)
def abi(c,stage='workspace'):return copy.deepcopy(c['layout_abi']if stage=='layout'else c['helper_abi'])
def prepare(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c,'changed raw input requires a new result directory'
 _,_,receipt=bind(c)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 stages,parent=live.boot.replay_prefix(c,out);return c,stages,parent
context=prepare

def join_frame(c,f):
 """Explicit software function dispatch; no memory declaration or copy."""
 own=copy.deepcopy(f);a=c['layout_abi'];own.update(pc=a['entry'],sp=a['sp'],nzcv=a['nzcv'],q=a['q']);own['x']=[a['x'][str(i)]for i in range(31)];return own
def original(c,parent,out,*,resume=None):
 """New scopes only; successful originals are cached before reference C."""
 out=Path(out);wp=out/'workspace-target.json.gz'
 if not wp.exists():compressed(wp,layout.original(c,parent,out))
 w=load(wp);assert not w['status']and w['stop']==live.fixups.base(c)+0x73914
 cc=copy.deepcopy(c);cc['helper_abi']=copy.deepcopy(c['layout_abi'])
 if resume is None:
  failed=sorted(out.glob('harness-failure-*.json.gz'))
  if failed:resume=load(failed[-1]);resume['status']=1
  else:
   resume=copy.deepcopy(w);resume['frame']=join_frame(c,w['frame']);resume['strict_before_frame']=copy.deepcopy(resume['frame'])
   save(out/'function-abi-join.json',dict(kind='explicit software function-ABI dispatch73914->88770',raw_abi=c['layout_abi'],source_workspace_target=str(wp),memory_copies=0,raw_memory_redeclarations=0,actual_main_continuity=False))
 # The longer workspace now reaches indexed byte metadata loads not reached
 # by the former raw-bound case. Decode their address from the before Frame;
 # the saved failed hook has retired no access/instruction at this PC.
 previous=reserve.inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=previous.getsource(fn)
   if fn is live.original:
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", "virtual=(start+(before['x'][int(inst.reg_name(mem.index)[1:])]if mem.index else 0)+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M")
   return text
 try:
  reserve.inspect=ScopedInspect
  return reserve.original(cc,parent,resume,out)
 finally:reserve.inspect=previous

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 libs=dict(workspace=workspace.build(out/'workspace'),layout=layout.build(out/'layout'),allocate=allocate.build(out/'allocate'),inventory=inventory.build(out/'inventory'),reserve=reserve.build(out/'reserve'))
 w=libs['workspace'];w.vm_sptm_boot_workspace_state_at_reference.argtypes=[C.POINTER(live.Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,live.Invoke,C.c_void_p,C.POINTER(mainworkspace.State),C.POINTER(workspace.Result)];w.vm_sptm_boot_workspace_state_at_reference.restype=C.c_int
 return libs

def snapshot(h,r,s,scope):
 data=copy.deepcopy(live.finish(h,r));data.update(scope=scope,final_state=live.fixups.main.image.vr.pl.serial(s));return data
def reference(c,stages,out,*,continuation=None,libs=None):
 if libs is None:libs=build(out)
 mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor');B=live.fixups.base(c)
 def checkpoint(h,r,s,scope):return dict(scope=scope,result=live.fixups.main.image.vr.pl.serial(r),final_state=live.fixups.main.image.vr.pl.serial(s),access_count=len(h['helper_accesses']),event_count=len(h['helper_events']))
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=workspace.mmu_extra_action);f=h['helper_frame'];r=workspace.Result();s=mainworkspace.State()
  libs['workspace'].vm_sptm_boot_workspace_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),live.M>>33,f['sp'],B+0x73914,8,h['helper_invoke'],None,C.byref(s),C.byref(r))
  stages_out=[checkpoint(h,r,s,'workspace')]
  if r.status:return dict(stages=stages_out,final=snapshot(h,r,s,'workspace'))
  jf=join_frame(c,f);er,es=entry.rawcall(libs['layout'],h,frame=jf);stages_out.append(checkpoint(h,er,es,'layout-entry'))
  if er.status:return dict(stages=stages_out,final=snapshot(h,er,es,'layout-entry'))
  wr,ws=layout.rawcall(libs['layout'],h,state=es);stages_out.append(checkpoint(h,wr,ws,'layout-workspace'))
  if wr.status:return dict(stages=stages_out,final=snapshot(h,wr,ws,'layout-workspace'))
  x=(U*31)(*ws.x);x[30]=B+0x88d20;ar=allocate.Result();astate=State()
  libs['allocate'].vm_sptm_boot_allocate_state_at_reference(C.byref(h['helper_bus']),B,B+0x87334,x,ws.sp,B+0x88d20,8,h['helper_invoke'],None,C.byref(ar),C.byref(astate));stages_out.append(checkpoint(h,ar,astate,'first-allocation'))
  if ar.status:return dict(stages=stages_out,final=snapshot(h,ar,astate,'first-allocation'))
  ir,istate=inventory.rawcall(libs['inventory'],h,state=astate);stages_out.append(checkpoint(h,ir,istate,'inventory'))
  if ir.status:return dict(stages=stages_out,final=snapshot(h,ir,istate,'inventory'))
  rr=Result();rs=State();libs['reserve'].vm_sptm_boot_layout_reserve_state_at_reference(C.byref(h['helper_bus']),B,B+0x88f14,C.byref(istate),8,h['helper_invoke'],None,C.byref(rr),C.byref(rs));data=snapshot(h,rr,rs,'reserve')
  data['producer_bounds']=dict(start=r.start,end=r.end,span=r.span);data['layout_workspace_products']=live.fixups.main.image.vr.pl.serial(wr)
  if continuation is not None:data['continuation']=continuation(dict(h,reserve_result=rr,reserve_state=rs))
  return dict(stages=stages_out,final=data)
 return live.fixups.reference(mainlib,c,stages[0],stages[2],ancestor,continuation=run)

def composed(g):return g['continuation']['continuation']['final']
def compare(c,t,g,out):
 own=composed(g);r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    j=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=j,target=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):errors.append('strict/stop')
 if t['pending']or own['calls']:errors.append('pending/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s.get('sp_known',True)and s['sp']!=f['sp']:errors.append('SP')
 if s.get('nzcv_known',False)and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('SIMD')
 B=live.fixups.base(c);bounds={n:[a for a in t['accesses']if a[0]=='w'and a[2]==B+off]for n,off in [('begin',0x59250),('end',0x59218)]}
 if any(len(v)!=1 for v in bounds.values()):errors.append('workspace bounds writer count')
 if bounds['begin']and bounds['begin'][0][1]!=B+0x738cc:errors.append('begin producer PC')
 if bounds['end']and bounds['end'][0][1]!=B+0x738d8:errors.append('end producer PC')
 def final_word(off):
  writes=[a for a in t['accesses']if a[0]=='w'and a[2]==B+off]
  return int.from_bytes(bytes.fromhex(writes[-1][4]),'little')if writes else None
 begin,end=final_word(0x59250),final_word(0x59218);start,used=final_word(0x59210),final_word(0x59214)
 physical=c['fields']['phys_base'];virt=c['fields']['virt_base'];pa,n=c['workspace_geometry']['source_pair']
 if(begin,end)!=((pa+0x4000-physical+virt)&live.M,(pa+n-physical+virt)&live.M):errors.append('source workspace bounds')
 if start!=(pa+0x4000-physical)>>14 or used is None or not 0<used<=c['workspace_geometry']['expected_pool1_pages']:errors.append('source workspace pool1 consumption')
 row=dict(status='FAIL'if errors else'PASS_SOURCE_WORKSPACE_LAYOUT',errors=errors,new_original_words=t['instructions'],workspace_original_words=load(out.parent/'workspace-target.json.gz')['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(isinstance(e['kind'],int)for e in t['architecture_events']),DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),producer_bounds=own.get('producer_bounds'),source_pair=c['workspace_geometry']['source_pair'],workspace_pool1_pages=c['workspace_geometry']['expected_pool1_pages'],reserve_result=r,raw_bounds_writes=0,old_guest_scopes_reexecuted=0,reused_original_ancestor_words=32234,target_state_imported_into_C=False,actual_same_main=False)
 row.update(pool1_start_index=start,pool1_used_pages=used,pool1_first_allocation_PA=physical+(start<<14),root_PA=final_word(0x5bb30),second_root_PA=final_word(0x5bb38),retired_current_scope_words_resumed=t.get('reused_current_scope_words',0))
 save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f,bounds_writes=bounds));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-source-workspace');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same source21 BootKC-rs pair drives real73878 workspace publication and a matching rawkind2 descriptor, then fullram layout/inventory/reserve consume its14mapped pool1 pages',expected='workspace target saved before C; all ordered VA/PA/privateRAM/PAuth/knownCPU/strict match and bounds only written at738CC/738D8, no helper raw bounds',reject='guess map, alter old missing-map case, import target state to C, redeclare/copy workspace outputs, claim actualmain or service success',native_boot_admission=False))
 c,stages,parent=prepare(out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
