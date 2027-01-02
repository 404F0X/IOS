"""Real MMU/main/DT/header -> chosen entropy copy and source erasure."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_main_seed_header_check as header
from vnode_reference_check import U,Call,Bus,Read,Write,Action,Invoke,load,save,compressed
dtmain=header.dtmain;boot=header.boot;fixups=header.fixups;Q=header.Q;HERE=header.HERE
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(k,U)for k in 'value stop missing width reads writes actions chosen seed seed_size destination capacity copied cleared'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def fixture(name):
 c=load(Q/'sptm-main-dt-initialize/software-tree/input.json.gz');c['entropy_case']=name;c['entropy_return']=fixups.base(c)+0x736cc;c['entropy_capacity']=32 if name=='seed64-over-capacity32'else 64
 if name!='missing-random-seed':c['publication']['edits']=[dict(path='/chosen',key='random-seed',data=bytes(range(1,65)).hex())]
 return c

def bind(c):
 w,d,parent=dtmain.bind(c);reader=dtmain.LoaderBacking(c['plan']);ranges=[]
 try:
  for lo,hi in[(0x751f0,0x75300),(0x6b9e0,0x6bb28),(0x6dcb4,0x6dcd8)]:
   raw=reader.read(fixups.pa(c,lo),hi-lo);ranges.append([lo,hi,fixups.pa(c,lo)])
   for i in fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM).disasm(raw,fixups.base(c)+lo):w[i.address]=bytes(i.bytes);d[i.address]=(i.mnemonic,i.op_str)
 finally:reader.close()
 for off in(0x94a84,0x79418):w.pop(fixups.base(c)+off,None);d.pop(fixups.base(c)+off,None)
 return w,d,dict(parent=parent,ranges=ranges,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])

def replay(c,parent,t):
 reader=dtmain.LoaderBacking(c['plan'])
 for span in parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
 reads=0
 for mode,pc,a,n,data in t['accesses']:
  physical,path=fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);assert physical is not None;raw=bytes.fromhex(data)
  if mode=='r':assert reader.read(physical,n)==raw,('prefix changed read',hex(pc),hex(a));reads+=1
  else:reader.write(physical,raw)
 own=copy.deepcopy(parent);own['overlays']=reader.state()['overlays'];reader.close();return own,reads

def frame_after(parent,t,*,known=None):
 own=copy.deepcopy(parent);f=t['frame'];previous=own['frame'];q=previous.get('q',bytes(512).hex())
 if known is None:previous.update(f)
 else:
  for j in known:previous['x'][j]=f['x'][j]
  for k in('pc','sp','nzcv'):previous[k]=f[k]
  previous['q']=q # header register proof has no SIMD read/write
 previous['PSTATE']=(parent['frame']['PSTATE']&~(15<<28))|(f['nzcv']<<28);previous['nzcv']=f['nzcv']<<28;previous['standard_pauth_keys']=t['standard_pauth_keys'];return own

def prepare(c,out):
 out.mkdir(exist_ok=True);full,stages,copy_parent=dtmain.original_parent(c,out)
 tp=out/'DT-target.json.gz'
 if not tp.exists():
  if c['entropy_case']=='missing-random-seed':
   t=load(Q/'sptm-main-dt-initialize/software-tree/target.json.gz');post,reads=replay(c,copy_parent,t)
   compressed(tp,t);save(out/'DT-read-proof.json',dict(status='PASS',words=t['instructions'],reads=reads,guest_words_reexecuted=0))
  else:
   if not(out/'DT-experiment.json').exists():save(out/'DT-experiment.json',dict(hypothesis='adding one raw chosen seed property changes the actual DT initializer input; run this new tree once to produce its own memory-map node, then reuse for the capacity control',expected='same source raw template producer plus seed edit; real72924 returns73698',reject='old939 target reused despite changed property count, completed node copied from another tree, target results into C'))
   compressed(tp,dtmain.original(full,copy_parent,out))
 t=load(tp);assert not t['status']
 for key in('x','sp','pc','q'):assert copy_parent['frame'][key]==t['initial_frame'][key],('DT initial CPU',key)
 assert copy_parent['frame']['nzcv']>>28==t['initial_frame']['nzcv']
 post,reads=replay(c,copy_parent,t);post=frame_after(post,t)
 ht=load(Q/'sptm-main-seed-header/target.json.gz');initial=ht['initial_frame'];frame=post['frame']
 for j in [0,*range(19,31)]:assert initial['x'][j]==frame['x'][j],('header known input',j)
 assert initial['sp']==frame['sp'] and ht['standard_pauth_keys']==frame['standard_pauth_keys']
 known=header.register_proof(c,ht,out);post,reads=replay(c,post,ht);post=frame_after(post,ht,known=known)
 assert post['frame']['pc']==fixups.base(c)+0x751f0 and post['frame']['x'][0]==fixups.base(c)+0x6920
 post['frame']['x'][1]=c['entropy_capacity']
 save(out/'header35-read-proof.json',dict(status='PASS',words=ht['instructions'],ordered_reads=reads,known_inputs_same=list([0,*range(19,31)]),known_outputs_reused=sorted(known),SIMD_inherited_from_own_DT=True,guest_words_reexecuted=0))
 return full,stages,post

def original(c,parent,out):
 text=inspect.getsource(dtmain.original)
 text=text.replace("'boundary=base(c)+0x73698'",'''\'boundary=c["entropy_return"]\'''' )
 ns=dict(vars(dtmain));ns['bind']=bind;exec(compile(text,__file__+':entropy-original','exec'),ns)
 return ns['original'](c,parent,out)

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=[HERE/n for n in ['sptm_boot_entropy.c','sptm_io_ranges.c','sptm_debug_header.c','sptm_main_bootargs.c','sptm_bzero.c']]
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'changed source requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so));lib.vm_sptm_boot_entropy_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];return lib

def reference(c,stages,out,*,continuation=None):
 lib=build(out/'entropy')
 def run(ctx):
  p=ctx['header_result'];assert p.status==4 and p.pending.target==fixups.base(c)+0x751f0;domain=ctx['domain'];reader=ctx['reader'];w,d,_=bind(c);domain.main_words.update(w);domain.main_decoded.update(d)
  parent_read,parent_write,parent_action,invoke=ctx['header_callbacks'];rows=[];events=[];errors=[];strict=[];translated=[]
  def translate(a,n):
   physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise dtmain.Unbacked(a,n,'actual C-produced page-table entry missing')
   return physical,path
  @Read
  def read(_,pc,a,n,outp):
   physical=a
   try:physical,path=translate(a,n);data=reader.read(physical,n)
   except dtmain.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
   outp[0]=int.from_bytes(data,'little');rows.append(['r',pc,a,n,data.hex()]);translated.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Write
  def write(_,pc,a,n,v):
   physical=a
   try:
    physical,path=translate(a,n);reader.read(physical,n) # finite declared raw backing, before mutation
    data=(v&((1<<(n*8))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
   except dtmain.Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
   except Exception as e:errors.append(str(e));strict.append([2,pc,physical,n,str(e)]);return 0
   rows.append(['w',pc,a,n,data.hex()]);translated.append(dict(mode='w',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Action
  def action(_,kind,pc,operand,outp):
   modifier=outp[0]
   try:
    if kind==17:outp[0]=domain.pac(kind,pc,operand,modifier);events.append(copy.deepcopy(domain.pac_events[-1]))
    elif kind in(18,19):
     assert d[pc][0]=='retab';u=domain.cpu;u.reg_write(fixups.rid(30),operand);u.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);u.emu_start(pc,0,count=1);outp[0]=u.reg_read(fixups.A.UC_ARM64_REG_PC);events.append(dict(kind=18,pc=pc,word=int.from_bytes(w[pc],'little'),operand=operand,modifier=modifier,value=outp[0],execution='actual original Unicorn PAuth instruction'))
    else:outp[0]=0;strict.append([3,pc,int.from_bytes(w[pc],'little'),0]);return 0
    return 1
   except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(w[pc],'little'),0]);return 0
  bus=Bus(None,read,read,write,action);r=Result();x=list(p.x);x[1]=c['entropy_capacity']
  lib.vm_sptm_boot_entropy_reference(C.byref(bus),p.pending.target,(U*31)(*x),p.sp,p.x[30],8,invoke,None,C.byref(r))
  if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
  data=dict(result=fixups.main.image.vr.pl.serial(r),errors=errors,strict=strict,accesses=rows,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],entry_registers=x,entry_sp=p.sp,retab_signed_lr=domain.cpu.reg_read(fixups.rid(30)),full_volatile_CPU_compared=False,C_imports_target_RAM_or_Frame=False)
  snapshot=copy.deepcopy(data)
  if continuation is not None:snapshot['continuation']=continuation(dict(ctx,entropy_bus=bus,entropy_result=r,entropy_accesses=rows,entropy_callbacks=(read,write,action,invoke),entropy_entry_registers=x,entropy_entry_sp=p.sp))
  return snapshot
 return header.reference(c,stages,out/'lineage',continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation']['continuation']['continuation']['continuation'];r=own['result'];errors=list(own['errors']);difference={}
 for key in ['accesses','translated_accesses','architecture_events','overlays']:
  if t[key]!=own[key]:
   errors.append(key)
   if key!='overlays':
    a,b=t[key],own[key];j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));difference[key]=dict(index=j,original=a[max(0,j-2):j+6],C=b[max(0,j-2):j+6],counts=[len(a),len(b)])
   else:difference[key]='all physical mutable bytes including signed LR stack differ'
 if t['strict']!=own['strict']or(t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('strict/return boundary')
 if t['pending']:
  a=t['pending'][0];b=r['pending']
  if any(a[k]!=b[k]for k in ['pc','target','return_pc'])or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('diagnostic pending args')
 else:
  if not r['returned']or r['value']!=64 or r['copied']!=64 or r['cleared']!=64:errors.append('actual copy/clear/return')
  if t['frame']['sp']!=own['entry_sp']or any(t['frame']['x'][j]!=own['entry_registers'][j]for j in range(19,30)):errors.append('callee-saved/SP preservation')
  if t['frame']['x'][0]!=r['value']or t['frame']['x'][30]!=own['retab_signed_lr']:errors.append('return X0/signed LR')
 save(out/'difference.json',dict(errors=errors,difference=difference,C_result=r))
 result=dict(status='FAIL'if errors else'PASS_SPTM_BOOT_ENTROPY',name=c['entropy_case'],errors=errors,new_original_words=t['instructions'],all_ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),actual_PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],pending=t['pending'],result=r,all_stack_compared=True,full_volatile_CPU_compared=False,old_guest_scopes_reexecuted=0)
 save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-entropy');p.add_argument('--case',choices=['missing-random-seed','seed64-copy-clear','seed64-over-capacity32'],default='missing-random-seed');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir();case=out/a.case;case.mkdir(exist_ok=True)
 if not(case/'experiment.json').exists():save(case/'experiment.json',dict(hypothesis='real751F0 uses chosen lookup and property, rejects missing/oversize seed or copies64 bytes then erases original source before RETAB',expected='same actual MMU/full438/copy/DT/header lineage, complete ordered reads/writes/actions/signed-LR stack and RAM equal independent C; source tree built from raw input and optional64-byte edit',reject='old guest input rerun, completed query installed, successful copy/zero/PA service, changed stack byte or pending diagnostic arg, volatile fullCPU claim'))
 c=fixture(a.case);ip=case/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;prefix=out/('absent-prefix'if a.case=='missing-random-seed'else'seed64-prefix');full,stages,parent=prepare(c,prefix);w,d,source=bind(c)
 if not(case/'source.json').exists():save(case/'source.json',source)
 tp=case/'target.json.gz'
 if not tp.exists():compressed(tp,original(dict(full,entropy_return=c['entropy_return']),parent,case))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=case/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co)
 if not result['errors']:save(case/'checks.json',result)
 print(result);assert not result['errors'],result['errors']
if __name__=='__main__':main()
