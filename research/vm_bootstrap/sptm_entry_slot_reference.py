"""Resume own passed independent-C88A78 recipient through inventory/tables.

No original target, raw ancestor rerun, caller ABI reset or completed tables
are accepted. Inventory is frozen separately before reserve/commit starts.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,gc,inspect,traceback
from pathlib import Path
from types import SimpleNamespace
import sptm_main_source_regions_check as restore
import sptm_main_source_inventory_check as inventory
import sptm_main_source_commit_check as commit
from vnode_reference_check import Bus,Read,Write,Action,Invoke,load,save,compressed

Q=inventory.Q;fixups=inventory.fixups
SOURCE=Q/'sptm-entry-slot-copy/layout/C-v1/C.json.gz'
GROUPS=('accesses','translated_accesses','architecture_events','errors','strict','calls')

def saved_recipient(path):
 """Extract only the own independent-C post-layout snapshot and CPU context."""
 root=load(path);own=root
 while own.get('scope')!='same-main-post-cold-ctrr-layout':own=own['continuation']
 assert own['result']['status']==0
 saved=dict(result=own['result'],final_state=own['final_state'],overlays=own['overlays'],
  standard_pauth_keys=own['standard_pauth_keys'],architecture={k:root['architecture'][k]for k in('PSTATE','registers')},
  source=str(path),original_state_imported=False)
 del root,own;gc.collect();return saved

def restore_context(c,saved):
 """Restore own CPU/key/TTBR storage, returning a live strict helper Bus."""
 B=fixups.base(c);assert saved['result']['stop']==B+0x88a78
 reader,domain=restore.restore_C(c,saved)
 rows=[];paths=[];events=[];errors=[];strict=[];calls=[]
 h=dict(reader=reader,domain=domain,helper_accesses=rows,helper_translated=paths,
  helper_events=events,helper_errors=errors,helper_strict=strict,helper_calls=calls)
 def translate(a,n):
  physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
  if physical is None:raise restore.live.Unbacked(a,n,'own C-produced translation missing')
  return physical,path
 @Read
 def read(_,pc,a,n,v):
  physical=a
  try:physical,path=translate(a,n);data=reader.read(physical,n)
  except restore.live.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
  v[0]=int.from_bytes(data,'little');rows.append(['r',pc,a,n,data.hex()]);paths.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
 @Write
 def write(_,pc,a,n,v):
  physical=a
  try:physical,path=translate(a,n);data=(v&((1<<(8*n))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
  except restore.live.Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
  rows.append(['w',pc,a,n,data.hex()]);paths.append(dict(mode='w',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
 @Action
 def action(_,kind,pc,operand,v):
  try:
   if kind in(16,17):v[0]=domain.pac(kind,pc,operand,v[0]);events.append(copy.deepcopy(domain.pac_events[-1]));return 1
   if kind in(18,19):
    assert domain.main_decoded[pc][0]in('retab','retaa');modifier=v[0]
    domain.cpu.reg_write(fixups.rid(30),operand);domain.cpu.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);domain.cpu.emu_start(pc,0,count=1);v[0]=domain.cpu.reg_read(fixups.A.UC_ARM64_REG_PC)
    events.append(dict(kind=kind,pc=pc,word=int.from_bytes(domain.main_words[pc],'little'),operand=operand,modifier=modifier,value=v[0],execution='actual original Unicorn PAuth instruction'));return 1
   if kind==10:return int(inventory.cpu.mmu_extra_action(kind,pc,operand,v,h))
   raise ValueError('unresolved resumed architecture action '+str(kind))
  except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(domain.main_words[pc],'little'),0]);return 0
 @Invoke
 def invoke(_,p,r):
  call=p.contents;calls.append(fixups.main.image.vr.pl.serial(call));r.contents.status=4;r.contents.stop=call.target;r.contents.missing=call.target;return 0
 bus=Bus(None,read,read,write,action)
 state=restore.state_from(saved['final_state'],inventory.main.layout.State)
 ctx=dict(reader=reader,domain=domain,post_layout_result=SimpleNamespace(**saved['result']),post_layout_state=state,
  ctrr_bus=bus,ctrr_callbacks=(read,write,action,invoke),workspace_accesses=rows,workspace_translated=paths,
  workspace_events=events,workspace_errors=errors,workspace_strict=strict,workspace_calls=calls)
 return ctx

def reference(c,saved_layout_path,out):
 """Return compact root -> inventory -> unchanged serial commit result.

 inventory.json.gz contains only inventory-layer data, before its continuation.
 stream.json/stream/* retain the existing commit stream schema and ordering.
 """
 saved=saved_recipient(saved_layout_path);ctx=restore_context(c,saved)
 def resumed_main(cc,stages,folder,*,continuation=None):
  assert cc==c and continuation is not None
  return dict(scope='restored-own-C88A78',architecture=saved['architecture'],own_C_predecessor=saved['source'],
   old_C_producers_reexecuted=0,original_state_imported=False,continuation=continuation(ctx))
 previous_main=inventory.main.reference;previous_inventory=inventory.reference
 text=inspect.getsource(previous_inventory)
 marker="  if continuation is not None:data['continuation']=continuation(dict(ctx,inventory_result=r,inventory_state=state))"
 assert marker in text
 insertion="  compressed(inventory_output,data)\n  print(dict(C_inventory_stop=hex(r.stop),status=r.status,accesses=len(data['accesses'])),flush=True)\n"
 text=text.replace(marker,insertion+marker)
 ns=dict(vars(inventory),inventory_output=out/'inventory.json.gz');exec(compile(text,__file__+':freeze-own-inventory','exec'),ns)
 try:
  inventory.main.reference=resumed_main;inventory.reference=ns['reference']
  return commit.reference(c,[],out)
 finally:
  inventory.main.reference=previous_main;inventory.reference=previous_inventory;ctx['reader'].close()

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-entry-slot-tables');a.add_argument('--source',type=Path,default=SOURCE);a.add_argument('--reference-name',default='C-v1');args=a.parse_args()
 out=args.output/args.reference_name;out.mkdir(exist_ok=True);path=out/'C.json.gz'
 if path.exists():print(dict(existing_result=str(path)),flush=True);return
 c=load(args.output/'input.json.gz')
 try:
  result=reference(c,args.source,out);compressed(path,result);own=commit.find(result)
  print(dict(C_stop=hex(own['result']['stop']),status=own['result']['status'],reserve_calls=own['reserve']['reserve_calls'],commit=own['commit'],stream=own['stream']['totals']),flush=True)
 except BaseException:save(out/'failure.json',dict(traceback=traceback.format_exc()));raise

if __name__=='__main__':main()
