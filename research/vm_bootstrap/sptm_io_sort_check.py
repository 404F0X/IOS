"""New semantic sorting ABIs: original SPTM words vs Apple Libc derivative."""
from __future__ import annotations
import argparse,ast,ctypes as C,hashlib,json,struct,subprocess,sys,urllib.request
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
from vnode_reference_check import load,save,compressed
from research.sptm_startup_memory.sort_words import WORDS
from research.ane.ane_inspect import macho
import unicorn as uc
from unicorn import arm64_const as ar
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
B=0xfffffff027000000;ENTRY=B+0x8a218;RETURN=B+0x8a234
ARRAY=0xe100000;STACK=0xe200000;SP=STACK+0x1ff00;GUARD=B+0xfb40
PIN='a61a5933206342413af76579500f313a045c1c33'
URL=f'https://raw.githubusercontent.com/apple-oss-distributions/Libc/{PIN}/stdlib/FreeBSD/qsort.c'

def source(a,out):
 p=out/'upstream-qsort.c'
 if not p.exists():p.write_bytes(urllib.request.urlopen(URL,timeout=20).read())
 data=p.read_bytes();receipt=dict(repository='apple-oss-distributions/Libc',commit=PIN,path='stdlib/FreeBSD/qsort.c',url=URL,bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
 raw=a.firmware.read_bytes();parsed=macho(raw);w={};d={};cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for offset,(expected,_)in WORDS.items():
  pc=B+offset
  segment=next(s for s in parsed['segments']if int(s['vmaddr'],16)<=pc< int(s['vmaddr'],16)+s['filesize'])
  at=segment['fileoff']+pc-int(segment['vmaddr'],16);word=raw[at:at+4];assert word==expected.to_bytes(4,'little'),hex(pc)
  i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str)
 save(out/'source.json',dict(upstream=receipt,firmware=str(a.firmware),uuid=parsed['uuid'],words=[[pc,h.hex(),*d[pc]]for pc,h in sorted(w.items())],
  target_variant=['remove depth/heapsort','es0 guard','u32 partition-byte truncation','real24B IO comparator'],old_target_scopes_reexecuted=0))
 return w,d

def cases(a):
 file=HERE.parent/'sptm_startup_memory/sort_check.py'
 fn=next(n for n in ast.parse(file.read_text()).body if isinstance(n,ast.FunctionDef)and n.name=='dt_ranges')
 ns=dict(struct=struct);exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),str(file)+':input-parser-only','exec'),ns)
 blob,dt=ns['dt_ranges'](a.device_tree.read_bytes())
 pack=lambda rows:b''.join(struct.pack('<QQQ',*r)for r in rows)
 rows=[('actual-DT88-fresh-inactive-PA-ABI',blob,dict(device_tree=dt,origin=str(a.device_tree))),
  ('seven-reversed-disjoint',pack([(0x100000+i*0x8000,0x4000,0x700+i)for i in reversed(range(7))]),{}),
  ('eight-reversed-disjoint',pack([(0x200000+i*0x8000,0x4000,0x800+i)for i in reversed(range(8))]),{}),
  ('eight-identical-keys-distinct-tags',pack([(0x300000,0x8000,0x900+i)for i in range(8)]),dict(stability_probe=True)),
  ('twelve-overlapping-distinct-tags',pack([(0x400000+i*0x4000,0xc000,0xa00+i)for i in[7,2,9,0,5,10,3,8,1,11,6,4]]),dict(nontransitive_overlap_comparator=True))]
 return[dict(name=name,rows=blob.hex(),count=len(blob)//24,source=origin,entry=ENTRY,array=ARRAY,sp=SP,return_pc=RETURN,
  software_CPU=dict(unicorn_model=3,pauth_active=False,current_el=1),software_canary=0x13579bdf2468ace0,
  provenance='new independent finite array/caller ABI; no old CPU/RAM/checkpoint; caller PACIA and all BLRAA/RETAB execute as original words on explicitly inactive software PA CPU',native_boot_admission=False)for name,blob,origin in rows]

def original(c,w,d):
 u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
 rows=bytes.fromhex(c['rows']);cells=dict(enumerate(rows,ARRAY));cells.update(enumerate(b'\xcc'*0x20000,STACK));cells.update(enumerate(struct.pack('<Q',c['software_canary']),GUARD))
 pages={a&~0xfff for a in cells}|{pc&~0xfff for pc in w}|{RETURN&~0xfff}
 for p in pages:u.mem_map(p,0x1000)
 for pc,word in w.items():u.mem_write(pc,word)
 for a,data in [(ARRAY,rows),(STACK,b'\xcc'*0x20000),(GUARD,struct.pack('<Q',c['software_canary']))]:u.mem_write(a,data)
 u.reg_write(ar.UC_ARM64_REG_X0,ARRAY);u.reg_write(ar.UC_ARM64_REG_X1,c['count']);u.reg_write(ar.UC_ARM64_REG_X30,0x110000)
 u.reg_write(ar.UC_ARM64_REG_SP,SP);u.reg_write(ar.UC_ARM64_REG_PC,ENTRY);u.reg_write(ar.UC_ARM64_REG_NZCV,0x20000000)
 sctlr=u.cpr_read(3,0,1,0,0);pstate=u.reg_read(ar.UC_ARM64_REG_PSTATE)
 assert not(sctlr&((1<<31)|(1<<30)|(1<<27)|(1<<13)))and(pstate>>2&3)==1
 trace=[];accesses=[];strict=[];comparisons=[];events=[];pending=None;current_compare=None
 def frame():return dict(x=[u.reg_read(getattr(ar,'UC_ARM64_REG_X'+str(j)))for j in range(29)]+[u.reg_read(ar.UC_ARM64_REG_X29),u.reg_read(ar.UC_ARM64_REG_X30)],sp=u.reg_read(ar.UC_ARM64_REG_SP),pc=u.reg_read(ar.UC_ARM64_REG_PC),nzcv=u.reg_read(ar.UC_ARM64_REG_NZCV)>>28)
 def hook(_,pc,n,user):
  nonlocal pending,current_compare
  if pending:
   e=pending;pending=None
   if e['kind']=='blraa':e.update(actual_target=pc,actual_lr=u.reg_read(ar.UC_ARM64_REG_X30));assert pc==e['pointer']and e['actual_lr']==e['pc']+4
   elif e['kind']=='retab':e['actual_target']=pc;assert pc==e['pointer']
   else:
    e['after']=u.reg_read(ar.UC_ARM64_REG_X16 if e['kind']=='pacia'else ar.UC_ARM64_REG_X30);assert e['after']==e['before']
  if pc==RETURN:u.emu_stop();return
  if pc not in w:strict.append(dict(kind='unknown_code',pc=pc));u.emu_stop();return
  assert bytes(u.mem_read(pc,4))==w[pc];trace.append(pc);op,args=d[pc]
  if len(trace)>200000:raise RuntimeError('new finite semantic scope exhausted')
  if pc==B+0x86660:current_compare=[u.reg_read(ar.UC_ARM64_REG_X0),u.reg_read(ar.UC_ARM64_REG_X1)]
  if pc in(B+0x86688,B+0x86690):
   v=u.reg_read(ar.UC_ARM64_REG_X0)&0xffffffff;comparisons.append(current_compare+[v if v<0x80000000 else v-(1<<32)])
  if op=='pacia':e=dict(kind=op,pc=pc,before=u.reg_read(ar.UC_ARM64_REG_X16),modifier=u.reg_read(ar.UC_ARM64_REG_X17))
  elif op=='pacibsp':e=dict(kind=op,pc=pc,before=u.reg_read(ar.UC_ARM64_REG_X30),modifier=u.reg_read(ar.UC_ARM64_REG_SP))
  elif op=='blraa':e=dict(kind=op,pc=pc,pointer=u.reg_read(getattr(ar,'UC_ARM64_REG_'+args.split(',')[0].upper())),modifier=u.reg_read(ar.UC_ARM64_REG_X17))
  elif op=='retab':e=dict(kind=op,pc=pc,pointer=u.reg_read(ar.UC_ARM64_REG_X30),modifier=u.reg_read(ar.UC_ARM64_REG_SP))
  else:return
  events.append(e);pending=e
 def mem(_,kind,a,n,v,user):
  pc=u.reg_read(ar.UC_ARM64_REG_PC)
  if any(a+j not in cells for j in range(n)):
   strict.append(dict(kind='missing_read'if kind==uc.UC_MEM_READ else'missing_write',pc=pc,address=a,width=n));u.emu_stop();return
  if kind==uc.UC_MEM_READ:data=bytes(cells[a+j]for j in range(n))
  else:data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a))
  accesses.append(['r'if kind==uc.UC_MEM_READ else'w',pc,a,n,data.hex()])
 u.hook_add(uc.UC_HOOK_CODE,hook);u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,mem)
 try:u.emu_start(ENTRY,0,count=200001)
 except uc.UcError as e:strict.append(dict(kind='unicorn',pc=u.reg_read(ar.UC_ARM64_REG_PC),error=str(e)))
 final=frame();visited=set(trace)
 return dict(status='RETURNED'if final['pc']==RETURN and not strict else'STRICT',frame=final,strict=strict,rows=bytes(cells[ARRAY+j]for j in range(len(rows))).hex(),instructions=len(trace),trace=trace,
  accesses=accesses,comparisons=comparisons,architecture_events=events,cpu=dict(sctlr_el1=sctlr,pstate=pstate,pauth_active=False,actual_instruction_execution=True,host_authenticated_jumps=0),
  coverage=dict(insertion=B+0x6d77c in visited,med3=B+0x6d934 in visited,ninther=B+0x6d138 in visited,budget_path=B+0x6d68c in visited,budget_exhausted=any(pc==B+0x6d690 and trace[i+1]==B+0x6d694 for i,pc in enumerate(trace[:-1])),
   long_swap=B+0x6db40 in visited,int_swap=B+0x6db8c in visited,byte_swap=B+0x6dbcc in visited),target_saved_before_C=True)

def coverage(t):
 # 6D694 is also reached without a budgeted insertion attempt. Derive the
 # actual failed-return edge from the immutable saved trace, without replay.
 trace=t['trace'];v=dict(t['coverage'])
 v['budget_exhausted']=any(pc==B+0x6d690 and trace[i+1]==B+0x6d694 for i,pc in enumerate(trace[:-1]))
 return v

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload'));p.add_argument('--device-tree',type=Path,default=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload'))
 p.add_argument('--output',type=Path,default=Path('../../sptm-io-sort'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='explicit Apple Libc qsort target variant reproduces complete SPTM24B row output and comparator count, including equal/overlapping row order',expected='five fresh raw cases return from actual caller and match every sorted byte; all PACIA/BLRAA execute on explicit inactive PA CPU',reject='source-binding/CPU/strict failure or any output/count mismatch',semantic_boundary=True,old_scopes_reexecuted=0,successful_service_returns=0))
 w,d=source(a,out);ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],status=t['status'],words=t['instructions'],comparisons=len(t['comparisons']),strict=t['strict'],coverage=coverage(t))for c,t in zip(inputs,targets)]);return
 assert all(t['status']=='RETURNED'for t in targets),'preserved original target failure'
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_io_sort.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_io_sort_rows.argtypes=[C.c_void_p,C.c_size_t,C.c_size_t,C.POINTER(C.c_uint64)];results=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-result.json')
  if cp.exists():g=load(cp)
  else:
   raw=bytes.fromhex(c['rows']);buf=C.create_string_buffer(raw,len(raw));cnt=C.c_uint64();rc=lib.vm_sptm_io_sort_rows(buf,len(raw),c['count'],C.byref(cnt));g=dict(return_value=rc,rows=buf.raw.hex(),comparisons=cnt.value);save(cp,g)
  save(co/(c['name']+'-difference.json'),dict(same_rows=g['rows']==t['rows'],original_comparisons=len(t['comparisons']),C_comparisons=g['comparisons']))
  assert not g['return_value']and g['rows']==t['rows']and g['comparisons']==len(t['comparisons']),(c['name'],g['comparisons'],len(t['comparisons']))
  tags=lambda blob:[struct.unpack_from('<Q',bytes.fromhex(blob),j+16)[0]for j in range(0,len(bytes.fromhex(blob)),24)]
  results.append(dict(name=c['name'],status='PASS_SEMANTIC',count=c['count'],new_original_words=t['instructions'],comparisons=g['comparisons'],output_tags=tags(g['rows']),same_input_order=tags(g['rows'])==tags(c['rows']),coverage=coverage(t)))
 result=dict(status='PASS_SPTM_IO_SORT_SEMANTICS',rows=results,new_original_words=sum(t['instructions']for t in targets),actual_PACIA_BLRAA=True,host_authentication_jumps=0,native_Bus_output_installations=0,whole_generic_qsort_or_PC_access_claim=False,upstream_commit=PIN)
 save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
