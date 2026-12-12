"""Same independently produced pre-MMU Bus: reserve tables, commit one leaf, DMB."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_boot_layout_reuse_check as prefix
import sptm_boot_allocate_check as alloc
import sptm_page_permissions_check as permissions
from pmap_boot_data_check import admit
from early_map_inventory_check import replay_read_proof
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from research.sptm_startup_memory.io_map_words import WORDS as IO_WORDS
from research.sptm_startup_memory.unmap_words import WORDS as UNMAP_WORDS
from research.sptm.startup_words import WORDS as STARTUP_WORDS
HERE=Path(__file__).resolve().parent;B=prefix.B;RESERVE=B+0x87de4;COMMIT=B+0x8810c;RETURN=0x120000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions root leaf_slot pte'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 im=prefix.image.files(k)['sptm'];w,d,source=alloc.bind(k);nw,nd,receipt=permissions.bind(k);w.update(nw);d.update(nd);cs=prefix.vr.Cs(prefix.vr.CS_ARCH_ARM64,prefix.vr.CS_MODE_ARM);ranges=[]
 for inventory,lo,hi in [(IO_WORDS,0x87de4,0x8829c),(UNMAP_WORDS,0x87a74,0x87b68),(STARTUP_WORDS,0x8c08c,0x8c154)]:
  for off,(word,text)in inventory.items():
   if lo<=off<hi:
    raw,proof=im.read(B+off,4);assert int.from_bytes(raw,'little')==word,hex(off);i=next(cs.disasm(raw,B+off));w[B+off]=raw;d[B+off]=(i.mnemonic,i.op_str)
  ranges.append([B+lo,B+hi])
 source.update(tables_ranges=ranges,walker_source=receipt,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())]);return w,d,source

def declare_inputs(k,c):
 permissions.declare_inputs(k,c);im=prefix.image.files(k)['sptm'];kind=c['descriptors'][0]['kind'];a=B+0x5bb57+kind*0x38;raw,proof=im.read(a,1);admit(c,a,raw)
 c.setdefault('tables_sources',[]).append(dict(address=a,bytes=1,source=proof,role='actual first-descriptor kind attribute byte'))
 a=B+0x1ac000;admit(c,a,b'\xa5'*0x4000,raw=True);c['tables_sources'].append(dict(address=a,bytes=0x4000,role='explicit next pool2 table page raw backing; no PTE or allocation result'))
 return c

def abi(c,entry=RESERVE,*,frame=None):
 cells=memory(c['blocks']);read=lambda a:int.from_bytes(bytes(cells[a+j]for j in range(8)),'little');va=read(B+0xa5418+24);pa=read(B+0xa5418+16)
 x=list(frame['x'])if frame is not None else[0x44550000+j for j in range(31)]
 args=[va,2,0,9,3,0]if entry==RESERVE else[va,pa,1,16,0]
 x[:len(args)]=args;x[30]=RETURN
 return dict(entry=entry,registers=x,sp=frame['sp']if frame is not None else prefix.SP-0xb0,
  initial_q=frame['q']if frame is not None else bytes(512).hex(),initial_nzcv=frame['nzcv']<<28 if frame is not None else 0x20000000)

def prepare(k,parent,out):
 raw=load(parent/'input.json.gz');old=load(parent/'target.json.gz');declare_inputs(k,raw)
 assert all(raw[key]==old['initial_frame'][{'registers':'x','initial_q':'q','sp':'sp'}[key]]for key in('registers','sp','initial_q'))
 assert raw['initial_nzcv']==old['initial_frame']['nzcv']<<28 and raw['entry']==old['initial_frame']['pc']
 compressed(out/'raw-input.json.gz',raw);post=copy.deepcopy(raw);proof=replay_read_proof(post,old['accesses'])
 save(out/'prefix-read-proof.json',dict(original_words_reused=old['instructions'],original_words_reexecuted=0,CPU_entry_equal=True,all_ordered_reads_equal=True,ordered_accesses=len(proof),reads=sum(row[0]=='r'for row in proof),writes=sum(row[0]=='w'for row in proof),prefix_boundary=old['frame']['pc']))
 post.update(name='prefix-root-to-reserve',**abi(post,frame=old['frame']));post.pop('stop_pc',None);return raw,post,old

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):calls.append(prefix.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_boot_tables_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=prefix.vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def products(c):
 cells=memory(c['blocks']);read=lambda a,n=8:int.from_bytes(bytes(cells[a+j]for j in range(n)),'little');root=read(B+0x5bb30);base=read(B+0x5bb40);virtual=read(B+0x59220);meta=read(B+0x594e0);va=read(B+0xa5418+24);table=root;nodes=[]
 for level in range(1,4):
  g=B+0xfc80+level*0x38;slot=table-base+virtual+((va&read(g+0x18))>>(read(g+0x10)&63))*8;pte=read(slot);mp=meta+((table-base)>>14)*16
  nodes.append(dict(level=level,table_pa=table,slot=slot,pte=pte,metadata_address=mp,metadata=bytes(cells[mp+j]for j in range(16)).hex(),parent_entry_count=read(mp+8,2),child_reference_count=read(mp+6,2)))
  if level<3:table=pte&0xfffffffff000
 return dict(root_pa=root,levels=nodes,leaf_slot=nodes[-1]['slot'],leaf_pte=nodes[-1]['pte'],pool0_used=read(B+0x5920c,4),pool2_used=read(B+0x59204,4),phase_flags=read(B+0xa53f8))

def compare(c,t,g,out,label):
 r=g['result'];private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors=[];difference={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public accesses');difference=dict(index=j,original=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if t['pending']or r['pending']['target']:errors.append('callee dependency')
 if not t['status']and(not r['returned']or r['value']!=t['frame']['x'][0]):errors.append('return')
 save(out/(label+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:32],original_strict=t['strict'],C_strict=g['strict'],C_result=r))
 return dict(stage=label,status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],result=r)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-layout-reuse'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-tables'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C2');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same-Bus pre-MMU自产root/pools/metadata can produce real L2/L3 tables and one metadata-selected leaf before unknown DMB, with independent C prefix and PC-aware table adapters',expected='87DE4 allocates two real table pages, publishes PTEs and parent/child counts;8810C publishes one leaf/count and stops88208 action11 without retiring DMB',reject='any new-stage ordered-public-access/RAM/strict/arch/return difference, targetRAM transplanted intoC, hidden hardware completion or successful callee service',reused_prefix_words=40505,new_original_prefix_execution=0,prefix_comparison='existing data semantic API only; new table stages are PC-aware'))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 raw,post,old=prepare(a.firmware,a.parent,out);ip=out/'reserve-input.json.gz'
 if not ip.exists():compressed(ip,post)
 reserve_input=load(ip);rt=out/'reserve-target.json.gz'
 if not rt.exists():compressed(rt,permissions.original(reserve_input,w,d))
 reserve_target=load(rt);ci=out/'commit-input.json.gz'
 if not ci.exists():
  c=copy.deepcopy(post);c['blocks']=reserve_target['blocks'];c.update(name='reserved-tables-to-single-leaf',**abi(c,COMMIT,frame=reserve_target['frame']));compressed(ci,c)
 commit_input=load(ci);ct=out/'commit-target.json.gz'
 if not ct.exists():compressed(ct,permissions.original(commit_input,w,d))
 commit_target=load(ct)
 if a.targets_only:print([dict(stage=n,words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for n,t in [('reserve',reserve_target),('commit',commit_target)]]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';sources=[HERE/n for n in('sptm_boot_tables.c','sptm_boot_allocate.c','sptm_page_permissions.c')]+[HERE.parent/'sptm_startup_memory'/n for n in('boot_layout.c','allocator.c')]
 if not(co/'source.c').exists():(co/'source.c').write_bytes((HERE/'sptm_boot_tables.c').read_bytes())
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(p)for p in sources],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(prefix.Services),U,U,U,U,U,C.POINTER(prefix.Result)];lib.vm_sptm_boot_tables_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 pp=co/'prefix-C-result.json.gz'
 if not pp.exists():compressed(pp,prefix.reference(lib,raw))
 own_prefix=load(pp);assert not own_prefix['status']and own_prefix['stop']==prefix.BOUNDARY and not own_prefix['strict']and not own_prefix['calls'];private=lambda address:any(lo<=address<hi for lo,hi in raw['private_ranges']);om,tm=memory(own_prefix['blocks']),memory(post['blocks']);assert all(private(address)or om[address]==value for address,value in tm.items())
 own=copy.deepcopy(raw);own['blocks']=own_prefix['blocks'];own.pop('stop_pc',None);own.update(abi(own));rp=co/'reserve-C-result.json.gz'
 if not rp.exists():compressed(rp,reference(lib,own))
 reserve_C=load(rp);rows=[compare(reserve_input,reserve_target,reserve_C,co,'reserve')]
 own['blocks']=reserve_C['blocks'];own.update(abi(own,COMMIT));cp=co/'commit-C-result.json.gz'
 if not cp.exists():compressed(cp,reference(lib,own))
 commit_C=load(cp);rows.append(compare(commit_input,commit_target,commit_C,co,'commit'));tp=products(dict(raw,blocks=commit_target['blocks']));gp=products(dict(raw,blocks=commit_C['blocks']));assert tp==gp
 failures=[row['stage']for row in rows if row['errors']];checks=dict(status='FAIL'if failures else'PASS_SPTM_BOOT_TABLES',rows=rows,new_original_words=sum(t['instructions']for t in(reserve_target,commit_target)),reused_original_words=old['instructions'],old_original_words_reexecuted=0,prefix_C_rerun_from_earliest_raw_input=True,prefix_public_RAM_equal=True,prefix_data_semantics_only=True,products=tp,failures=failures,successful_callee_services=0,hardware_completion_supplied=False)
 save(co/'checks.json',checks)
 if not failures:save(out/'checks.json',checks)
 print(dict(status=checks['status'],new_original_words=checks['new_original_words'],reused_original_words=old['instructions'],failures=failures,products=tp));assert not failures,failures
if __name__=='__main__':main()
