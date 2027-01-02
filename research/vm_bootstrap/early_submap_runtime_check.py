"""Locate the current same-Bus submap predecessors; execute no guest or C.

The complete map function ABI is not kernel_map publication. This receipt
keeps the real paused vm_map_init Frame and records why VA-only submap/
metadata entry is not a reachable next startup stage on the current Bus.
"""
from __future__ import annotations
import argparse,copy,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for directory in ('ane_ap_notify','vm_upl_lifetime','typed_heap'):
 sys.path.insert(0,str(HERE.parent/directory))
from driver_shared_resource import B,KC
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import compressed
from abort_range_check import memory
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

WINDOWS=((0x8733a28,0x8733a6c),(0x873519c,0x87351c4),
 (0x8733e94,0x8733f0c),(0x87320c0,0x87321e0),
 (0x8731ac0,0x8731b5c),(0x8731cc8,0x8731d84),
 (0x8732308,0x873232c),(0x80c8e84,0x80c8efc))

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-runtime'))
 p.add_argument('--output',type=Path,default=Path('../../vm-early-submap-runtime'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 # This is a source/data-availability receipt, never another runtime oracle.
 c=load(a.parent/'checkpoint.json.gz');cells=memory(c['blocks']);k=KC(a.kernel)
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words=[]
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc))
   words.append([pc,raw.hex(),i.mnemonic,i.op_str])
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(
  target='21G93 / xnu10063.142.1~1',kernel=str(a.kernel),words=words,
  windows=WINDOWS,original_words_executed=0,C_executions=0,
  primary_source='target KC executable sections; public XNU10063.141.1 names only'))
 def field(address,size,reader,producer):
  defined=all(address+i in cells for i in range(size))
  return dict(address=hex(address),bytes=size,defined=defined,
   value=bytes(cells[address+i]for i in range(size)).hex()if defined else None,
   reader=reader,producer=producer)
 fields=[
  field(B+0xab5dbfc,4,'87351A0 LDR W10,[X9,#BFC]',
   'pmap_steal_memory8106340:8106484 after successful actual pmap_enter'),
  field(B+0xab81d94,4,'87351B0 LDR W10,[X9,#D94]',
   'vm_page_bootstrap8735988:8736484 calls pmap_startup810651C; actual87364FC writer'),
  field(B+0x7ad2798,8,'873230C LDR X0,[X8,#798]',
   'kmem_init8733E94:8733F00 calls actual map_create with pmap_kernel and target bounds;8733F08 publishes kernel_map'),
  field(B+0xac68db8,4,'8733EB8 LDR W8,[X9,#DB8]',
   'early_map_count declaration and actual vm_map_will_allocate_early_map registrations; current Bus declares no count'),
  field(B+0xab81820,0x28,'kmem_init8733EF0 passes kernel_pmap_store; map association later consumes+20',
   'pmap_bootstrap8141ACC writes kernel pmap/native_pt_attr before kmem_init'),
  field(B+0xac1be10,8,'zone_init8731B14 LDR X8,[X8,#E10]',
   'zone_set_map_sizes87321B4 writes preliminary packing hint; kmem_range_init assigns registered VA ranges'),
  field(B+0x7ad5568,8,'zone_set_map_sizes87320D8 loads PE_state.bootArgs',
   'PE_init_platform8702EB0 publishes actual caller BootArgs'),
  field(B+0xab9a148,8,'zone_set_map_sizes8732108/8732114 loads sane_size',
   'arm_vm_init: sane_size=mem_size-(avail_start-gPhysBase), after real physical bootstrap'),
  field(B+0x79d3b40,8,'zone_metadata_init8731D00 loads zone_submaps[0]',
   'zone_submap_init87323D8 after real kmem_suballoc and both guard vm_map_enter calls')]
 original=copy.deepcopy(c['retained_vm_map_init_frame'])
 result=dict(status='BLOCKED_ACTUAL_STARTUP_PREDECESSOR_NO_NEW_EXECUTION',
  hypothesis='VA-only zone submap/metadata can follow the current map/entry stock without missing physical/bootstrap producers',
  conclusion='not reachable: original vm_map_init must return before kmem_init; native kernel_map and zone sizes/ranges are not produced',
  ancestor=str(a.parent/'checkpoint.json.gz'),paused_frame=original,
  strict=c['retained_vm_map_init_strict'],fields=fields,
  actual_order=['8733A28 BL vm_map_init8735094','87351A0 missing stolen_count;87351B0 next wired_initial',
   '8733A64 BL kmem_init8733E94 only after original vm_map_init return',
   '8733F00 map_create(kernel_pmap_store,K,FFFFFE8FFFFFFFFF,0);8733F08 kernel_map publication',
   'KMEM/FIRST zone_set_map_sizes87320C0;KMEM/THIRD kmem_range_init',
   'ZALLOC/FIRST zone_init8731AC0 ->8731B50 zone_submap_init87321E0',
   '8732328 kmem_suballoc80C8E84 -> actual map_create -> actual map_enter',
   '8731B58 BL zone_metadata_init8731CC8 after all submap calls return'],
  ordinary_map=dict(pointer=c['check']['map'],holes=c['check']['holes'],
   actual_arguments='map_create_options(NULL,0,100000,8)',kernel_map_publication=False),
  original_words_executed=0,C_executions=0,old_scopes_reexecuted=0,
  new_BootArgs_or_count_or_physical_inventory=0,foreign_RAM=0,
  next_executable_work='continue real physical/bootstrap producer on its own existing ancestor; do not enter later callbacks through this paused caller')
 save(a.output/'result.json',result)
 if not(a.output/'paused-checkpoint.json.gz').exists():
  checkpoint=copy.deepcopy(c);checkpoint.update(frame=original,strict=c['retained_vm_map_init_strict'],
   ordinary_map_function_result_frame=c['frame'],source_checkpoint=str(a.parent/'checkpoint.json.gz'),
   restored_sameBus_paused_frame=True,executed_new_words=0,submap_result=result['status'])
  compressed(a.output/'paused-checkpoint.json.gz',checkpoint)
 print(dict(status=result['status'],pc=hex(original['pc']),strict=result['strict'],
  ordinary_map=result['ordinary_map']['pointer'],new_original_words=0,new_C_executions=0))

if __name__=='__main__':main()
