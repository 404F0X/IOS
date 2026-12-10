"""Only the new explicit884c8 producer, original words and readable C."""
import argparse,copy,ctypes as C,json,subprocess,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.apfs_pageout import available_retype as target
from research.apfs_pageout.page_ownership import checkpoint
from research.sptm_startup_memory.boot_layout_check import phase
B=target.B;U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Maintain=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U)
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('maintain',Maintain)]
class Result(C.Structure):_fields_=[(name,U)for name in('stop_pc','pages','retyped','pte_writes','maintenance')]


def run(a):
 out=a.run_root;out.mkdir(parents=True,exist_ok=True)
 (out/'experiment.json').write_text(json.dumps(dict(
  hypothesis='complete real884c8 AVAILABLE0->11 can execute as an explicit component ABI with actual existing metadata/page tables, preserving flags17b',
  expected='real87b68 metadata and877a8 PTE/TLBI/barrier writes return; complete raw state and readable C persistent RAM agree',
  reject='host kind/flag/descriptor injection or missing real architecture resource'),indent=2)+'\n')
 p,arch,kb,ka,saved=target.prepare(a.artifact_root,a.checkpoint)
 initial=bytes(p.backing.data);entry=copy.deepcopy(p.state)
 try:report,before,frame=phase(p,arch,kb,ka,target.RETURN,'available-retype-component',out)
 except BaseException:
  (out/'partial.ram.bin').write_bytes(p.backing.data);raise
 assert before==initial and p.state['pc']==target.RETURN,report
 effects=json.loads((out/'available-retype-component-raw-effects.json').read_text())
 sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
 from panic_target import images,image_read
 sources=images(a.artifact_root);words={}
 for pc in report['unique_pcs']:
  pc=int(pc,16);word,text=arch.code_words[pc-B];assert image_read(sources,pc,4)==word.to_bytes(4,'little')
  words[hex(pc)]=[hex(word),text]
 (out/'source-receipt.json').write_text(json.dumps(words,indent=2)+'\n')
 so=out/'available_retype.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_name('available_retype_readable.c'))],check=True)
 lib=C.CDLL(str(so));lib.available_retype_component.argtypes=[C.POINTER(Services),U,U,U,U,C.POINTER(Result)]
 ram=bytearray(initial);errors=[];maintenance=[];writes=[]
 @Read
 def rd(ctx,address,dest,n):
  if not B<=address<=B+len(ram)-n:errors.append(('r',hex(address),n));return -1
  C.memmove(dest,bytes(ram[address-B:address-B+n]),n);return 0
 @Write
 def wr(ctx,address,source,n):
  if not B<=address<=B+len(ram)-n:errors.append(('w',hex(address),n));return -1
  data=C.string_at(source,n);ram[address-B:address-B+n]=data;writes.append((address,data.hex()));return 0
 @Maintain
 def maintain(ctx,root,va):maintenance.append((root,va));return 0
 services=Services(None,rd,wr,maintain);result=Result()
 rc=lib.available_retype_component(C.byref(services),B,entry['x'][0],entry['x'][1],entry['x'][2],C.byref(result))
 assert rc==0 and not errors,(rc,hex(result.stop_pc),errors)
 stack_low=entry['sp']-0x1000
 differences=[i for i,(x,y)in enumerate(zip(ram,p.backing.data))if x!=y and not stack_low<=B+i<entry['sp']]
 assert not differences,[hex(B+i)for i in differences[:20]]
 persistent_writes=[(address,data)for kind,pc,address,data in effects if kind=='w'and not stack_low<=address<entry['sp']]
 assert writes==persistent_writes,'C actual metadata/PTE ordered stores'
 assert [va for root,va in maintenance]==[r['va']for r in p.finite.requests]
 assert result.maintenance==len(p.finite.requests) and not arch.window
 assert int.from_bytes(p.backing.data[0xa53f8:0xa5400],'little')==0x17b
 continuation=checkpoint(p,arch,saved);continuation.update(target.component_provenance())
 continuation.update(source_checkpoint=str(a.checkpoint),component_abi=dict(pc=hex(target.ENTRY),
  name=hex(entry['x'][0]),old_kind=0,new_kind=11,return_pc=hex(target.RETURN)),
  explicit_architecture='accepted complete finite inventory; every entry is invalid; a real TLBI with zero selected entries is recorded and completed by actual DSB/ISB')
 (out/'continued.ram.bin').write_bytes(p.backing.data)
 (out/'continued.json').write_text(json.dumps(continuation,indent=2)+'\n')
 check=dict(result='PASS',new_cases=1,scope=target.SCOPE,caller=target.CALLER,unmet_boot=target.UNMET_BOOT,
  phase=report,flags='0x17b',complete_writer_return=True,authenticated_component_return=hex(target.RETURN),
  readable_c=dict(result='PASS',persistent_ram_equal=True,ordered_persistent_stores_equal=True,
   pages=result.pages,retyped=result.retyped,pte_writes=result.pte_writes,maintenance=result.maintenance),
  new_ram_inputs=[],old_checks_reexecuted=False,checkpoint=str(out/'continued.json'))
 (out/'checks.json').write_text(json.dumps(check,indent=2)+'\n');print(json.dumps({k:check[k]for k in('result','scope','readable_c','checkpoint')},indent=2))


if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
 parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-shared-export/20261210T091840.862618Z/continued.json')
 parser.add_argument('--run-root',type=Path,default=ROOT/'runs/apfs-available-retype');a=parser.parse_args()
 try:run(a)
 except BaseException:a.run_root.mkdir(parents=True,exist_ok=True);(a.run_root/'failure.txt').write_text(traceback.format_exc());raise
