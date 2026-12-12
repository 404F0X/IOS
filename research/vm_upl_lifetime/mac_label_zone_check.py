"""Locate the real MAC-label reserved zone and its native startup predecessors.

Static KC/public-source evidence only. No zone allocation or runtime inventory
is manufactured; existing passed scopes are never rerun.
"""
from __future__ import annotations
import argparse,json,struct
from pathlib import Path
from types import SimpleNamespace
import vnode_reference_check as vr
from vnode_ops_initialize_check import format8_members
from early_map_zone_check import section
from rebind_21g93 import commands
B=vr.B

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../mac-label-zone'));a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
 k=vr.KC(a.kernel);base=B+0x7004000
 fix=format8_members(SimpleNamespace(data=k.raw,read=lambda address,n:k.raw[address-base:address-base+n]),cache_base=base)
 def read(addr,n):
  raw,proof=section(k,addr,n);data=bytearray(raw);members=[]
  for field in sorted(fix):
   if addr<=field and field+8<=addr+n:data[field-addr:field-addr+8]=fix[field]['target'].to_bytes(8,'little');members.append(dict(field=hex(field),**fix[field]))
  return dict(address=hex(addr),raw=raw.hex(),decoded=data.hex(),source=proof,fixups=members)
 # Map the literal through actual file-backed Mach-O sections.
 names=[];at=0
 while True:
  at=k.raw.find(b'MAC Labels\0',at)
  if at<0:break
  for m in k.members.values():
   for cmd,pos,_ in commands(k.raw,m['header']):
    if cmd!=0x19:continue
    for j in range(struct.unpack_from('<I',k.raw,pos+64)[0]):
     row=struct.unpack_from('<16s16sQQIIIIIIII',k.raw,pos+72+j*80)
     if row[4]<=at and at+11<=row[4]+row[3]:names.append(row[2]+at-row[4])
  at+=11
 specs=[]
 for field,row in fix.items():
  if row['target']not in names:continue
  s=read(field-8,48);d=bytes.fromhex(s['decoded']);var,name,size,flags=struct.unpack_from('<QQQQ',d);zid=struct.unpack_from('<H',d,32)[0];setup=struct.unpack_from('<Q',d,40)[0]
  if zid==4:s.update(var=hex(var),name=hex(name),size=size,flags=hex(flags),zid=zid,setup=hex(setup));specs.append(s)
 assert len(specs)==1,specs
 spec=specs[0];specaddr=int(spec['address'],16);records=[]
 for field,row in fix.items():
  if row['target']==specaddr:
   r=read(field-16,24);d=bytes.fromhex(r['decoded']);sub,rank,callback,arg=struct.unpack('<IIQQ',d)
   r.update(subsystem=sub,rank=rank,callback=hex(callback),argument=hex(arg));records.append(r)
 assert len(records)==1,records
 callback=int(records[0]['callback'],16)
 entries=[callback,B+0x808a2f8,B+0x8731ac0,B+0x8731cc8,B+0x87321e0,B+0x8085140,B+0x8089564,B+0x808534c,B+0x808de5c]
 w,d,src=vr.source(k,entries)
 # All original words retained; compact terminal output names exact bindings.
 result=dict(status='STATIC_NATIVE_PREDECESSORS_LOCATED',zone_id=4,zone=hex(B+0xab60f40+4*0xc0),stats_field=hex(B+0xab60f40+4*0xc0+8),
  size=spec['size'],reciprocal=hex(0xffffffff//spec['size']+1),name_addresses=[hex(x)for x in names],specification=spec,startup_records=records,
  actual_startup_callback=hex(callback),zone_create_ext=hex(B+0x808a2f8),zone_init=hex(B+0x8731ac0),
  existing_earlymap_scope='reserved normal VM zones15..18; readonly flag branch deliberately strict at808A6E4',
  native_inventory='zone_init rankFIRST must finish submaps/metadata, permanent zones1/2 and stats migration before zone4 rankFOURTH',
  current_ancestor='Q/vm-early-submap-runtime/paused-checkpoint.json.gz preserves vm_map_init87351A0 missing stolen_count; wire_count_initial follows',
  new_original_executions=0,new_C_executions=0,old_scopes_reexecuted=0,native_zone_or_slab_produced=False)
 prior=[]
 for field,row in fix.items():
  if row['target']==B+0x8731ac0:
   item=read(field-8,24)
   if item['source']['section']!='__init_entry_set':continue
   data=bytes.fromhex(item['decoded']);sub,rank,fn,arg=struct.unpack('<IIQQ',data)
   item.update(subsystem=sub,rank=rank,callback=hex(fn),argument=hex(arg));prior.append(item)
 assert len(prior)==1 and prior[0]['subsystem']==7 and prior[0]['rank']==0
 chain=dict(zone_init_records=prior,callback_phase='dispatcher writes subsystem-1=6 during ZALLOC callbacks; completion upto7 follows all callbacks',
  zone4=dict(spec=hex(specaddr),name=spec['name'],size=32,flags=spec['flags'],zone=hex(B+0xab61240),security=hex(B+0x79d69b8),ro_size_params=hex(B+0x79d8858)),
  actual_writers=[dict(pc=hex(B+pc),operation=op)for pc,op in[
   (0x873193c,'zone_create_ext(MAC Labels,32,0x02800000,4,NULL)'),
   (0x808a6b8,'read zone2.z_self atAB610C0 to choose permanent-percpu stats'),
   (0x808a6d0,'call8085140(zone2,32,7); must return actual stats pointer'),
   (0x808a6e0,'store actual stats pointer at zone4+8=AB61248'),
   (0x808a7e4,'store element size32 at zone4+34'),
   (0x808a7fc,'store quotient magic08000000 at zone4+28'),
   (0x808a808,'store alignment magic08000000 at zone4+30'),
   (0x808a860,'write readonly submap index1 at79D69B8'),
   (0x808a874,'write reciprocal08000000/size20 at79D8858/79D885C'),
   (0x808a9e0,'publish zone4.z_self=AB61240 after real initialization')]],
  stock_chain=[dict(pc=hex(B+pc),operation=op)for pc,op in[
   (0x8731b50,'zone_init calls actual submap producer87321E0 in loop'),
   (0x8731b58,'call actual metadata producer8731CC8'),
   (0x8731b80,'create permanent zone1 via808A2F8'),
   (0x8731ba8,'create permanent-percpu zone2 via808A2F8'),
   (0x8731c84,'migrate early startup stats using zone2 permanent allocator8085140'),
   (0x80851b0,'permanent allocator reads real metadata head at zone+9C'),
   (0x80851ac,'missing stock expands actual zone via808534C; no supplied pointer'),
   (0x80859bc,'non-VM readonly/general VA allocation calls80C8148'),
   (0x8086068,'expansion calls actual vm_page_grab_options810C2F0'),
   (0x8085fac,'populate actual pages through80C895C'),
   (0x8085fc8,'zcram_and_lock80870F8 publishes actual metadata/free stock')]],
  reusable_implementations=['early_map_zone.c reserved defaults/all-zones lock/zone2 allocator invoke; readonly flag0x02800000 currently strict',
   'early_map_cram.c actual80870F8 metadata/bitmap core; requires legitimate zone-specific pages and metadata',
   'early_map_runtime.c genuine entropy/KISS algorithm; standalone software entropy domain cannot establish native page inventory',
   'thread_ro_initialize.c readonly zalloc/validation/protected-copy consumer; zone3 uses same startup wrapper/create constructor'],
  earliest_needed='same native physical-bootstrap ancestor before814CA60 mem_size, then stolen_count/wire_count_initial, kmem_init kernel_map, zone_map sizing and zone_init; existing ordinary map is a separate function ABI',
  required_native_inventory=['produced readonly/general/VM zone submaps and metadata','real permanent/percpu pages and CPU ordinal/statistics backing',
   'zone4-specific RO pages, metadata owner4, free queues/bitmap/cache and protection mapping','SPTM handoff for subsequent protected label update'],
  new_original_executions=0,new_C_executions=0,old_scopes_reexecuted=0,executable_C_added=False)
 for name,value in [('source.json',src),('result.json',result),('producer-chain.json',chain)]:
  path=a.output/name
  if path.exists():assert json.loads(path.read_text())==value,('immutable artifact exists',str(path))
  else:path.write_text(json.dumps(value,indent=2)+'\n')
 print(json.dumps({key:result[key]for key in('status','zone','size','reciprocal','actual_startup_callback','startup_records')}))
if __name__=='__main__':main()

