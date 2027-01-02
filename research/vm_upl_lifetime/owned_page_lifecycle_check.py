"""Only newly executed SPTM producer words and independent C comparison."""
from __future__ import annotations
import copy,ctypes as C,json,mmap,subprocess,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.vm_upl_lifetime.owned_page_lifecycle import args,prepare,B,RETURN
from research.sptm_startup_memory.mapped_view import PABackedMappedView
from research.sptm.owner_pac import authenticate48,qarma
import unicorn
from unicorn import arm64_const as A
U=C.c_uint64
RD=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
WR=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
MT=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U)
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',RD),('write',WR),('maintain',MT)]
class Result(C.Structure):_fields_=[(n,U)for n in('stop_pc','pages','retyped','pte_writes','maintenance')]
def beats(rows):return [(k,pc,a+i,v)for k,pc,a,h in rows for i,v in enumerate(bytes.fromhex(h))]
def raw(a,p,arch,initial,physical,stack):
 out=a.out;pb=mmap.mmap(-1,len(physical));pb[:]=physical;sb=mmap.mmap(-1,len(stack));sb[:]=stack
 pp=C.addressof(C.c_char.from_buffer(pb));sptr=C.addressof(C.c_char.from_buffer(sb))
 abi=p.backing.abi;physbase=abi['physical_base'];root=int.from_bytes(physical[0x5bb30:0x5bb38],'little')&0xfffffffff000
 def val(pa):
  if not physbase<=pa<=physbase+len(physical)-8:raise ValueError('page table outside actual physical ancestor')
  return int.from_bytes(physical[pa-physbase:pa-physbase+8],'little')
 def walk(va):
  table=root
  for level in(1,2,3):
   off=0xfc80+level*0x38;shift=int.from_bytes(physical[off+16:off+24],'little');mask=int.from_bytes(physical[off+24:off+32],'little')
   v=val(table+((va&mask)>>shift)*8)
   if v&3!=3:return None
   table=v&0xfffffffff000
  return(table&~0x3fff)|(va&0x3fff)
 u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);mappings=[]
 for r in abi['regions']:
  for i in range(r['pages']):
   va=r['virtual']+(i<<14);pa=walk(va)
   if pa is None:continue
   if pa!=r['physical']+(i<<14):raise ValueError('original page table / region disagreement')
   u.mem_map_ptr(va,0x4000,unicorn.UC_PROT_ALL,pp+pa-physbase);mappings.append([va,pa])
 u.mem_map_ptr(abi['lab_stack']['virtual'],len(stack),unicorn.UC_PROT_ALL,sptr)
 reg=lambda n:getattr(A,'UC_ARM64_REG_'+n.upper())
 for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
 for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
 u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
 visited=[];effects=[];actions=[]
 def ins(uc,pc,size,ctx):
  if pc==RETURN:uc.emu_stop();return
  word,text=arch.code_words[pc-B]
  if bytes(uc.mem_read(pc,4))!=word.to_bytes(4,'little'):raise ValueError('immutable opcode mismatch')
  visited.append(pc)
  if text=='pacibsp':
   key=arch.key_b;v=qarma.sign_canonical48(uc.reg_read(reg('x30')),uc.reg_read(reg('sp')),key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version']);uc.reg_write(reg('x30'),v);uc.reg_write(reg('pc'),pc+4)
  elif text in('retab','autibsp'):
   key=arch.key_b;v,ok=authenticate48(uc.reg_read(reg('x30')),uc.reg_read(reg('sp')),key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
   if not ok:raise ValueError('actual saved PAC mismatch')
   if text=='autibsp':uc.reg_write(reg('x30'),v)
   uc.reg_write(reg('pc'),v if text=='retab'else pc+4)
  elif text.startswith(('dsb ','tlbi ')) or text=='isb':
   # Same restored finite provider has no pending ordinary or async accesses.
   # Record real requests; independent ledger comparison below validates operands/order.
   if pc not in(B+0x87824,B+0x86ee0,B+0x87840,B+0x87844):raise ValueError('undeclared maintenance instruction')
   actions.append([pc,word,uc.reg_read(reg('x9')) if text.startswith('tlbi ')else None]);uc.reg_write(reg('pc'),pc+4)
 def mem(uc,kind,address,width,value,ctx):
  data=bytes(uc.mem_read(address,width))if kind==unicorn.UC_MEM_READ else(value&((1<<(width*8))-1)).to_bytes(width,'little')
  effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',uc.reg_read(reg('pc')),address,data.hex()])
 u.hook_add(unicorn.UC_HOOK_CODE,ins);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,mem)
 u.emu_start(initial['pc'],0,count=1000000)
 frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little').hex()for i in range(32)],sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
 result=dict(frame=frame,visited=visited,effects=effects,actions=actions,mappings=mappings)
 (out/'original-target.physical.bin').write_bytes(pb[:]);(out/'original-target.stack.bin').write_bytes(sb[:]);(out/'original-target.json').write_text(json.dumps(result)+'\n')
 del u;pb.close();sb.close();return result

def check(a):
 if(a.out/'checks.json').exists():
  print((a.out/'checks.json').read_text());return
 out=a.out;expected=json.loads((out/'producer-target.json').read_text());receipt=json.loads((out/'producer-receipt.json').read_text())
 if receipt['stop']['reason']!='RETURNED':raise ValueError('strict producer did not return; preserve actual target')
 p,arch,s,_=prepare(a);physical=(out/'producer-input.physical.bin').read_bytes();stack=(out/'producer-input.stack.bin').read_bytes();initial=json.loads((out/'producer-input.json').read_text())['frame'];initial['q']=[bytes.fromhex(q)for q in initial['q']]
 if (out/'original-target.json').exists():rawresult=json.loads((out/'original-target.json').read_text())
 else:rawresult=raw(a,p,arch,initial,physical,stack)
 assert rawresult['frame']=={k:expected['frame'][k]for k in rawresult['frame']},'full original Frame'
 assert (out/'original-target.physical.bin').read_bytes()==(out/'producer-target.physical.bin').read_bytes(),'all original PA'
 assert (out/'original-target.stack.bin').read_bytes()==(out/'producer-target.stack.bin').read_bytes(),'all original stack'
 events=json.loads((out/'producer-events.json').read_text());native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]for e in events if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
 assert beats(native)==beats(rawresult['effects']),'all original ordered accesses'
 req=receipt['new_requests'];actions=[]
 for r in req:actions += [[B+0x87824,0xd5033a9f,None],[B+0x86ee0,0xd50883e9,r['operand']],[B+0x87840,0xd5033b9f,None],[B+0x87844,0xd5033fdf,None]]
 assert rawresult['actions']==actions,'original finite architecture order'
 # C starts from actual ancestor; no target bytes become its inputs.
 so=out/'owned_page_lifecycle.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_name('owned_page_lifecycle.c'))],check=True)
 lib=C.CDLL(str(so));lib.owned_page_retype_reference.argtypes=[C.POINTER(Services),U,U,U,U,C.POINTER(Result)]
 stores=[dict(p.backing.storages[0],data=bytearray(stack))];view=PABackedMappedView(physical,p.backing.abi,stores);writes=[];maintenance=[];errors=[]
 @RD
 def rd(ctx,address,dest,n):
  try:C.memmove(dest,view.read(0,address,n),n);return 0
  except Exception as exc:errors.append(str(exc));return 1
 @WR
 def wr(ctx,address,src,n):
  try:
   data=C.string_at(src,n);view.write(0,address,data);writes.append((address,data.hex()));return 0
  except Exception as exc:errors.append(str(exc));return 1
 @MT
 def maintain(ctx,root,va):
  i=len(maintenance)
  if i>=len(req) or root!=int.from_bytes(physical[0x5bb30:0x5bb38],'little')or va!=req[i]['va']:errors.append('maintenance root/VA request mismatch');return 1
  maintenance.append((root,va));return 0
 svc=Services(None,rd,wr,maintain);r=Result();rc=lib.owned_page_retype_reference(C.byref(svc),B,*initial['x'][:3],C.byref(r))
 (out/'C-target.physical.bin').write_bytes(view.data);(out/'C-result.json').write_text(json.dumps(dict(rc=rc,result={n:getattr(r,n)for n,_ in r._fields_},writes=writes,maintenance=maintenance,errors=errors))+'\n')
 assert rc==0 and not errors,(rc,errors)
 assert view.data==(out/'producer-target.physical.bin').read_bytes(),'C complete physical RAM'
 slo=p.backing.abi['lab_stack']['virtual'];shi=slo+len(stack)
 rawwrites=[(addr,h)for kind,pc,addr,h in rawresult['effects']if kind=='w'and not slo<=addr<shi]
 assert writes==rawwrites,'C exact ordered nonprivate stores'
 assert len(maintenance)==r.maintenance==len(req)
 dense=view.integer(B+0x594e0);begin=view.integer(B+0x5bb40);selected=[]
 for ppn in range(begin>>14,view.integer(B+0x5bb48)>>14):
  row=dense+(ppn-(begin>>14))*16
  if view.integer(row+2,1)==11 and view.integer(row+8,4)==0 and view.integer(row+12,4)==0:selected.append(ppn<<14)
 report=dict(result='PASS',new_cases=1,new_original_instructions=len(rawresult['visited']),complete_original_cpu_simd_pa_stack_ordered_accesses=True,complete_C_physical_RAM_and_ordered_nonprivate_stores=True,retyped=r.retyped,pages=r.pages,maintenance=r.maintenance,pte_writes=r.pte_writes,available_kind11_zero_count_candidates=[hex(x)for x in selected],native_boot_gap='890b0 SPTM-ro loader property; original TTBR transition unexecuted',source='four-member restored rebuilt-sptm-boot-base; original lost available-retype RAM unused')
 (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


class ExportResult(C.Structure):_fields_=[('stop_pc',U),('fault_pc',U)]
def export_check(a):
 from types import SimpleNamespace
 parent=a.out;out=parent/'export';out.mkdir(exist_ok=True)
 if(out/'checks.json').exists():
  print((out/'checks.json').read_text());return
 p,arch,s,_=prepare(a);saved=json.loads((parent/'producer-target.json').read_text());initial=copy.deepcopy(saved['frame']);initial['q']=[bytes.fromhex(x)for x in initial['q']];initial['pc']=B+0x76024
 for reg,off in((8,0xa5070),(19,0x59000),(20,0x5b000)):initial['x'][reg]=B+off
 physical=(parent/'producer-target.physical.bin').read_bytes();stack=(parent/'producer-target.stack.bin').read_bytes()
 (out/'experiment.json').write_text(json.dumps(dict(hypothesis='actual76024 exporter must run after regional pointer publication, because restored earlier exported dense pointer is stale',old_exported_dense=hex(int.from_bytes(physical[0xa5128:0xa5130],'little')),actual_global_dense=hex(int.from_bytes(physical[0x594e0:0x594e8],'little')),new_inputs='only declared interior-function live address registers; no metadata writes',ancestor='../producer-target.json'),indent=2)+'\n')
 (out/'input.json').write_text(json.dumps(dict(initial,q=[v.hex()for v in initial['q']]))+'\n')
 if(out/'original-target.json').exists():t=json.loads((out/'original-target.json').read_text())
 else:t=raw(SimpleNamespace(out=out),p,arch,initial,physical,stack)
 so=out/'reference.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_name('owned_page_lifecycle.c'))],check=True)
 lib=C.CDLL(str(so));lib.owned_page_export_reference.argtypes=[C.POINTER(Services),U,C.POINTER(ExportResult)]
 stores=[dict(p.backing.storages[0],data=bytearray(stack))];v=PABackedMappedView(physical,p.backing.abi,stores);access=[]
 @RD
 def rd(_,address,dest,n):
  data=v.read(0,address,n);C.memmove(dest,data,n);access.append(['r',address,data.hex()]);return 0
 @WR
 def wr(_,address,src,n):
  data=C.string_at(src,n);v.write(0,address,data);access.append(['w',address,data.hex()]);return 0
 @MT
 def mt(*_):return 1
 svc=Services(None,rd,wr,mt);r=ExportResult();rc=lib.owned_page_export_reference(C.byref(svc),B,C.byref(r))
 (out/'C-target.physical.bin').write_bytes(v.data);(out/'C-accesses.json').write_text(json.dumps(access)+'\n')
 assert rc==0 and r.stop_pc==RETURN and v.data==(out/'original-target.physical.bin').read_bytes()
 semantic=lambda xs:[(k,addr+i,x)for k,addr,h in xs for i,x in enumerate(bytes.fromhex(h))]
 assert semantic(access)==semantic([[k,addr,h]for k,pc,addr,h in t['effects']])
 dense=v.integer(B+0x594e0);assert v.integer(B+0xa5128)==dense
 report=dict(result='PASS',new_cases=1,new_original_instructions=len(t['visited']),all_physical_RAM_and_ordered_accesses_equal=True,actual_exported_dense=hex(dense),libsptm_args=hex(B+0xa50e8),explicit_interior_ABI=True,original_boot_boundary='890b0 unchanged')
 (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

def ap_check(a):
 sys.path.insert(0,str(ROOT/'research/vm_upl_lifetime'))
 import page_lookup_check as lk
 from page_lifecycle_check import serial,INSERT_SP
 from object_lock_check import Result as Lock
 from object_unlock_check import UnlockResult as Unlock
 from page_insert_check import Result as Insert
 from page_free_check import Result as Free
 from page_grab_check import Result as Grab
 class APResult(C.Structure):
  _fields_=[('lock',Lock),('insert',Insert),('free_page',Free),('unlock',Unlock),('grab',Grab)]+[(n,U)for n in 'value stop missing width reads writes metadata_status'.split()]+[(n,C.c_uint)for n in 'status returned stage initialized metadata_initialized'.split()]
 out=a.out/'ap';c=lk.load(out/'input.json.gz');cp=out/'C-corrected-grab-unlock-PC.json.gz';targets=[]
 for name in('01-libsptm-init','02-page-init','03-object-lock','04-insert','05-full-free','06-object-unlock','07-grab','08-grab-complete'):targets.append(lk.load(out/(name+'-target.json.gz')))
 units=['owned_page_lifecycle','object_lock','object_unlock','page_insert','page_free','free_prepare_queues','free_prepare_object','page_remove','page_lookup','page_grab','page_release','delayed_queue','delayed_work','abort_finish','abort_range','error_completion']
 so=out/'reference.so';d=Path(__file__).parent
 if not cp.exists():
  subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(n+'.c'))for n in units],'-o',str(so)],check=True)
  lib=C.CDLL(str(so));lib.owned_page_retype_reference.argtypes=[C.POINTER(Services),U,U,U,U,C.POINTER(Result)];lib.owned_page_export_reference.argtypes=[C.POINTER(Services),U,C.POINTER(ExportResult)]
  # C composition really reruns algorithms from the complete original source
  # ancestor; no saved finished SPTM/AP bytes are installed into this view.
  p,arch,s,_=prepare(a);v=p.backing;producer_writes=[];maintenance=[];reql=json.loads((a.out/'producer-receipt.json').read_text())['new_requests']
  @RD
  def sread(_,addr,dest,n):C.memmove(dest,v.read(0,addr,n),n);return 0
  @WR
  def swrite(_,addr,src,n):
   data=C.string_at(src,n);v.write(0,addr,data);producer_writes.append([addr,data.hex()]);return 0
  @MT
  def smt(_,root,va):
   i=len(maintenance)
   if i>=len(reql)or va!=reql[i]['va']or root!=v.integer(B+0x5bb30):return 1
   maintenance.append([root,va]);return 0
  svc=Services(None,sread,swrite,smt);rr=Result();er=ExportResult()
  assert lib.owned_page_retype_reference(C.byref(svc),B,*p.state['x'][:3],C.byref(rr))==0
  assert lib.owned_page_export_reference(C.byref(svc),B,C.byref(er))==0
  # This comparison reads the oracle; it never supplies bytes to C.
  assert v.data==(a.out/'export/original-target.physical.bin').read_bytes()
  regions=[(r['address'],r['address']+r['bytes'])for r in c['source_projections']]
  projected=lambda addr,n:any(lo<=addr and addr+n<=hi for lo,hi in regions)
  cells=lk.memory([block for block in c['blocks']if not projected(block['address'],len(bytes.fromhex(block['data'])))])
  accesses=[];events=[];strict=[];calls=[]
  @lk.Read
  def rd(_,pc,addr,n,dest):
   if projected(addr,n):data=v.read(pc,addr,n)
   else:
    if any(addr+j not in cells for j in range(n)):strict.append([1,pc,addr,n]);return 0
    data=bytes(cells[addr+j]for j in range(n))
   dest[0]=int.from_bytes(data,'little');accesses.append(['r',pc,addr,n,data.hex()]);return 1
  @lk.Write
  def wr(_,pc,addr,n,value):
   if projected(addr,n)or any(addr+j not in cells for j in range(n)):strict.append([2,pc,addr,n]);return 0
   data=value.to_bytes(n,'little');cells.update(enumerate(data,addr));accesses.append(['w',pc,addr,n,data.hex()]);return 1
  @lk.Action
  def action(_,kind,pc,word,dest):
   if kind==8 and word&~31==0xd538d080:
    if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
    dest[0]=c['architecture']['tpidr_el1']
   elif kind==11 and pc in(lk.B+0x810c638,lk.B+0x810c83c)and word==0xd50339bf:dest[0]=0
   else:strict.append([3,pc,word,0]);return 0
   events.append(dict(kind=kind,pc=pc,operand=word,value=dest[0]));return 1
  @lk.Invoke
  def invoke(_,ptr,result):
   calls.append(serial(ptr.contents));r=result.contents;r.status=4;r.stop=ptr.contents.target;r.missing=r.stop;strict.append([4,r.stop,r.stop,0]);return 0
  bus=lk.Bus(None,rd,rd,wr,action);r=APResult()
  lib.owned_page_ap_reference.argtypes=[C.POINTER(lk.Bus),U,U,U,U,U,C.POINTER(U),U,U,C.c_uint,lk.Invoke,C.c_void_p,C.POINTER(APResult)]
  rc=lib.owned_page_ap_reference(C.byref(bus),c['libsptm_args'],lk.PAGE,c['owned_physical']>>14,lk.ARRAY,lk.ARRAY+0x90,(U*31)(*c['insert_registers'][0]),INSERT_SP,0x110000,1,invoke,None,C.byref(r))
  blocks=[]
  for block in c['blocks']:
   addr=block['address'];n=len(bytes.fromhex(block['data']));data=v.read(0,addr,n)if projected(addr,n)else bytes(cells[addr+j]for j in range(n));blocks.append(dict(address=addr,data=data.hex()))
  lk.compressed(cp,dict(status=rc,result=serial(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,blocks=blocks,SPTM_producer_result=serial(rr),SPTM_export_result=serial(er),SPTM_maintenance=maintenance,SPTM_ordered_stores=producer_writes))
 g=lk.load(cp);last=targets[-1];private=lambda addr:0x800000<=addr<INSERT_SP
 ga=[x for x in g['accesses']if not private(x[2])];ta=[x for t in targets for x in t['accesses']if not private(x[2])]
 ab=lambda rows:[(kind,pc,addr+j,value)for kind,pc,addr,n,h in rows for j,value in enumerate(bytes.fromhex(h))]
 gb,tb=ab(ga),ab(ta)
 if gb!=tb:
  i=next((i for i,(x,y)in enumerate(zip(gb,tb))if x!=y),min(len(gb),len(tb)));lk.save(out/'C-difference.json',dict(index=i,C=gb[max(0,i-8):i+24],original=tb[max(0,i-8):i+24],C_bytes=len(gb),original_bytes=len(tb)));raise AssertionError(('new joint C access order',i))
 assert(g['status'],g['result']['stop'],g['strict'])==(last['status'],last['stop'],last['strict']),(g['status'],g['result'],g['strict'],last['strict'])
 gm,tm=lk.memory(g['blocks']),lk.memory(last['blocks']);assert all(tm[addr]==v for addr,v in gm.items()if not private(addr)),'complete applicable AP and projected RAM'
 assert g['architecture_events']==[e for t in targets for e in t['architecture_events']],'all architecture requests'
 assert not g['calls'] and g['result']['returned'] and g['result']['value']==lk.PAGE
 get=lambda m,addr,n:int.from_bytes(bytes(m[addr+j]for j in range(n)),'little')
 assert get(gm,lk.PAGE+0x30,4)==c['owned_physical']>>14
 assert get(gm,lk.UPL_OBJECT+0x2c,4)==0 and get(gm,lk.UPL_OBJECT+0x20,8)==0 and get(gm,lk.B+0xaba0fa4,4)==0
 assert get(gm,c['owned_metadata_row']+2,1)==11
 original_mutations=[x for t in targets for x in t['accesses']if x[0]=='w'and any(lo<=x[2]<lo+n for lo,n in[(x['address'],x['bytes'])for x in c['source_projections']])]
 assert not original_mutations,'AP must only consume its actual source metadata'
 report=dict(result='PASS_SAME_DOMAIN_OWNED_PAGE_ROUNDTRIP',new_AP_original_instructions=sum(t['instructions']for t in targets),producer_original_instructions=json.loads((a.out/'checks.json').read_text())['new_original_instructions'],export_original_instructions=51,
  actual_physical=hex(c['owned_physical']),ppnum=hex(c['owned_physical']>>14),dense_row=hex(c['owned_metadata_row']),page=hex(lk.PAGE),returned_page=hex(g['result']['value']),all_applicable_RAM_and_ordered_bytes_equal=True,ordered_applicable_bytes=len(gb),architecture_requests=len(g['architecture_events']),DMB_requests=sum(e['kind']==11 for e in g['architecture_events']),
  real_SPТM_retype_export_and_AP_init_in_C=True,physical_queue_count_final=0,object_resident_final=0,successful_callee_services=0,old_original_scopes_reexecuted=0,source_projections=c['source_projections'],native_boot_gap='890b0 missingSPTM-ro / TTBR install unexecuted; AP virgin receiver and separate function calls explicitly declared')
 lk.save(out/'checks.json',report);print(json.dumps(report,indent=2))



if __name__=='__main__':
 a=args()
 try:
  if a.phase=='producer':check(a)
  elif a.phase=='export':export_check(a)
  else:ap_check(a)
 except BaseException:
  (a.out/('check-'+a.phase+'-failure.txt')).write_text(traceback.format_exc());raise
