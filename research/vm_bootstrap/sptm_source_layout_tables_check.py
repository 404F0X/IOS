"""Own source/layout inventory -> real reserve and serialized descriptor commit."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect
from pathlib import Path
import sptm_source_layout_check as source
import sptm_layout_commit_check as commit
import sptm_boot_barriers as barriers
from vnode_reference_check import U,Bus,Action,load,save,compressed
live=source.live;reserve=source.prior.reserve;State=source.State;Q=source.Q;HERE=source.HERE
SOURCE=Q/'sptm-source-layout'

def fixture(source_dir=SOURCE):
 c=copy.deepcopy(load(source_dir/'input.json.gz'));B=live.fixups.base(c)
 assert c==source.fixture(),'frozen source input must match the completed source producer'
 c['layout_abi']['ret']=B+0x89094
 c['helper_ranges'] += [[0x88f14,0x89094],[0x87de4,0x8829c],[0x87100,0x87334]]
 c.update(leaf_commit_barrier_domain=copy.deepcopy(barriers.PROFILE),barrier_image_base=B,
  tables_scope='same own-source metadata/root recipient, actual88F14 reserve then89028 descriptor commit; explicit serial Normal-RAM leaf barrier domain',actual_same_main=False,native_boot_admission=False)
 return c

def readproof(c,parent,t,out):
 """Replay all old ordered data reads/writes and fetched words, no guest CPU.

 This reader is original-only evidence. It is closed before independent C
 reconstruction and is never an input to reference(). Translation cache is
 used only while none of its witnessed page-table slots is written.
 """
 receipt=out/'source-layout-read-proof.json'
 if receipt.exists():return load(receipt)
 raw=copy.deepcopy(load(SOURCE/'input.json.gz'));reader=live.LoaderBacking(raw['plan'])
 try:
  for block in parent['overlays']:reader.write(block['address'],bytes.fromhex(block['data']))
  p=source.publish(raw,reader.read,reader.write,'original');assert p==t['producer']
  words,_,_=source.bind(c);regs=parent['architecture']['registers'];cache={};slots=set();accesses=t['accesses'];translated=t['translated_accesses'];j=0
  def translate(va):
   page=va&~0x3fff;key=(int(bool(va>>63)),page)
   if key not in cache:
    pa,path=live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if va>>63 else'ttbr0_el1'],va)
    assert pa is not None;cache[key]=(pa-(va-page),path);slots.update(row['slot']for row in path)
   base,path=cache[key]
   return base+(va-page),path
  assert len(t['fetches'])==len(t['trace'])
  for pc,fetch in zip(t['trace'],t['fetches']):
   assert pc==fetch['pc'] and bytes.fromhex(fetch['word'])==words[pc]
   pa,path=translate(pc);assert pa==fetch['physical']and path==fetch['path']
   assert reader.read(pa,4)==words[pc],hex(pc)
   while j<len(accesses)and accesses[j][1]==pc:
    row=accesses[j];tr=translated[j];mode,_,va,n,data=row;pa,path=translate(va)
    assert (mode,pc,va,n,pa,path)==(tr['mode'],tr['pc'],tr['VA'],tr['bytes'],tr['PA'],tr['path']),(j,hex(pc))
    data=bytes.fromhex(data)
    if mode=='r':assert reader.read(pa,n)==data,(j,hex(pc),hex(pa))
    else:
     reader.write(pa,data)
     if any(pa<slot+8 and slot<pa+n for slot in slots):cache.clear();slots.clear()
    j+=1
  assert j==len(accesses)and reader.state()['overlays']==t['overlays']
  result=dict(status='PASS_COMPLETE_SOURCE_LAYOUT_ORDERED_READ_PROOF',original_words_reexecuted=0,fetched_words=len(t['trace']),ordered_data_accesses=j,source_producer_recomputed_on_original_proof_reader=True,all_original_mutable_RAM_reproduced=True,target_state_imported_into_C=False)
  save(receipt,result);return result
 finally:reader.close()

def context(out,source_dir=SOURCE):
 c=fixture(source_dir);t=load(source_dir/'target.json.gz');B=live.fixups.base(c)
 assert not t['status']and t['stop']==B+0x88f14
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);readproof(c,parent,t,out)
 _,_,receipt=source.bind(c);save(out/'source.json',receipt)
 return c,stages,parent,t

def original(c,parent,t,out):
 """Only resume this original's own88F14 state. No raw declarations at join."""
 code=inspect.getsource(commit.original)
 # The existing serialized runner normally enters from its strict first DMB.
 # This experiment declares that same domain before its new reserve scope.
 old="""    if serialized:
        t=copy.deepcopy(t);last=t['architecture_events'].pop()
        assert last==dict(kind=11,pc=live.fixups.base(c)+0x88208,operand=0xd5033bbf,known=False)
"""
 assert old in code;code=code.replace(old,'')
 # Keep one architecture event per retired barrier. The historic runner used
 # the shared PAuth event variable and appended a barrier a second time.
 code=code.replace("barrier_event=barriers.event(pc,word,accesses);events.append(barrier_event)","barrier_event=barriers.event(pc,word,accesses);events.append(barrier_event);event=None")
 ns=dict(vars(commit));exec(compile(code,__file__+':actual-own-source-tables','exec'),ns)
 own=copy.deepcopy(t)
 if not own.get('status'):own['strict_before_frame']=copy.deepcopy(own['frame'])
 return ns['original'](c,parent,own,out,serialized=True)

def prefix_reference(c,stages,out,continuation):
 """Add a live callback to the frozen source wrapper without changing it."""
 out.mkdir(parents=True,exist_ok=True)
 if 'continuation'in inspect.signature(source.reference).parameters:
  return source.reference(c,stages,out,continuation=continuation)
 code=inspect.getsource(source.reference)
 code=code.replace('def reference(c,stages,out):','def reference(c,stages,out,continuation):')
 marker="data.update(producer=p,layout_workspace_products=live.fixups.main.image.vr.pl.serial(wr));return data"
 replacement="data.update(producer=p,layout_workspace_products=live.fixups.main.image.vr.pl.serial(wr));data['continuation']=continuation(dict(h,inventory_result=ir,inventory_state=istate));return data"
 assert marker in code;code=code.replace(marker,replacement)
 ns=dict(vars(source));exec(compile(code,__file__+':live-frozen-source-prefix','exec'),ns)
 return ns['reference'](c,stages,out,continuation)

def reference(c,stages,out,*,continuation=None):
 """Recompute raw source/MMU/layout, then export this same live Bus/state.

 A continuation receives h plus reserve_result/state and commit_result/state.
 No ABI re-seeding, raw storage redeclaration or target state is involved.
 """
 rlib=reserve.build(out/'reserve');clib=commit.build(out/'commit');domain=barriers.SerialDomain(c);B=live.fixups.base(c)
 def run(h):
  assert not h['inventory_result'].status and h['inventory_result'].stop==B+0x88f14
  rr=reserve.Result();rs=State()
  rlib.vm_sptm_boot_layout_reserve_state_at_reference(C.byref(h['helper_bus']),B,B+0x88f14,C.byref(h['inventory_state']),8,h['helper_invoke'],None,C.byref(rr),C.byref(rs))
  reserve_snapshot=copy.deepcopy(live.finish(h,rr));reserve_snapshot['final_state']=live.fixups.main.image.vr.pl.serial(rs)
  save(out/'reserve-summary.json',dict(result=reserve_snapshot['result'],accesses=len(h['helper_accesses'])))
  if rr.status:return dict(scope='source-layout-reserve',final=reserve_snapshot)
  old=h['helper_bus'];old_action=old.action
  @Action
  def action(opaque,kind,pc,operand,value):
   if kind==11:
    event=domain.event(pc,operand,h['helper_accesses']);h['helper_events'].append(event)
    if event['known']:value[0]=0;return 1
    h['helper_strict'].append([3,pc,operand,0]);return 0
   return old_action(opaque,kind,pc,operand,value)
  bus=Bus(old.opaque,old.read,old.physical,old.write,action);cr=commit.Result();cs=State()
  clib.vm_sptm_boot_layout_commit_state_at_reference(C.byref(bus),B,B+0x89028,C.byref(rs),8,h['helper_invoke'],None,C.byref(cr),C.byref(cs))
  data=copy.deepcopy(live.finish(h,cr));data.update(final_state=live.fixups.main.image.vr.pl.serial(cs),reserve_result=live.fixups.main.image.vr.pl.serial(rr),scope='source-layout-tables')
  if continuation is not None and not cr.status:
   data['continuation']=continuation(dict(h,helper_bus=bus,reserve_result=rr,reserve_state=rs,commit_result=cr,commit_state=cs))
  return dict(scope='source-layout-tables',final=data)
 return prefix_reference(c,stages,out/'prefix',run)

def composed(g):return g['continuation']['continuation']['continuation']['final']

def compare(c,t,g,out):
 own=composed(g);r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={};B=live.fixups.base(c)
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    i=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=i,target=a[max(0,i-2):i+3],C=b[max(0,i-2):i+3],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[x[:4]for x in t['strict']])!=(r['status'],r['stop'],[x[:4]for x in own['strict']]):errors.append('strict/stop')
 f=t['strict_before_frame']if t['status']in (1,2,3)else t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 if t['pending']or own['calls']:errors.append('pending/service')
 if not r['status']and r['stop']!=B+0x89094:errors.append('commit boundary')
 row=dict(status='FAIL'if errors else'PASS_SOURCE_LAYOUT_TABLES',errors=errors,
  new_original_words=t['instructions']-65508,total_scope_words=t['instructions'],old_guest_words_reexecuted=0,
  ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),
  PAuth_events=sum(isinstance(e['kind'],int)and e['kind']!=11 for e in t['architecture_events']),
  DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),
  barrier_events=[e for e in own['architecture_events']if e['kind']==11],stop=hex(t['stop']),strict=t['strict'],
  reserve=own.get('reserve_result'),commit=r,known_mask=hex(s['known_mask']),actual_same_main=False,
  native_boot_admission=False,target_state_imported_into_C=False,software_barrier_profile=barriers.PROFILE)
 prefix=g['continuation']['continuation'];producer=prefix['producer']
 def written(off):
  rows=[a for a in own['accesses']if a[0]=='w'and a[2]==B+off]
  return int.from_bytes(bytes.fromhex(rows[-1][4]),'little')
 row.update(source_top=hex(producer['top']),metadata_PA=hex(prefix['layout_workspace_products']['metadata_physical']),root_PA=hex(written(0x5bb30)),second_root_PA=hex(written(0x5bb38)))
 save(out/'difference.json',dict(errors=errors,differences=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-source-layout-tables');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own source SPTM-ro/BootKC-rs descriptor pair consumes own top-derived metadata and roots through actualreserve and serializedleafcommit',expected='target first; only new88F14 suffix executes, frozen source prefix complete ordered readproof; C reconstructs all own raw producers then matches every VA/PA/RAM/PAuth/knownCPU/epoch',reject='oldroot or metadata/region patches, rawnewpages, targetstate to C, native/main claim or successful service',barrier_domain=barriers.PROFILE,actual_same_main=False,native_boot_admission=False))
 c,stages,parent,t=context(out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,t,out))
 t=load(tp);print(dict(total_words=t['instructions'],new_words=t['instructions']-65508,stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 for name in ('sptm_source_layout_tables_check.py','sptm_source_layout_tables_check.md'):
  dst=co/name
  if not dst.exists():dst.write_bytes((HERE/name).read_bytes())
  assert dst.read_bytes()==(HERE/name).read_bytes()
if __name__=='__main__':main()
