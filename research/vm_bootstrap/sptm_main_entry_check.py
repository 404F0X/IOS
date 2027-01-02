"""Fresh main73638 raw fixup input, original ISA, independent structured C."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_debug_header_check as image
import sptm_optional_blobs_check as raw
import object_lock_check as oracle
from research.sptm_startup_memory.boot_caller_words import WORDS as CALLER
from research.sptm_startup_memory.boot_layout_words import WORDS as LAYOUT
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=image.B;ENTRY=B+0x73638;END=B+0x73670
META=B+0xfb24;PAC=B+0x73850;PAC_WORD=0xd503211f
STACK=0xdf00000;SP=STACK+0x3e00;RETURN=0x170000;BOOTARGS=0x1f00000
class Result(C.Structure):
 _fields_=[('pending',Call),('x',U*31)]+[(n,U)for n in 'sp nzcv pc value stop missing width reads writes actions format chain_count chain_index nodes fixed authenticated slot raw target modifier'.split()]+[('status',C.c_uint),('returned',C.c_uint)]


def inventory(k=None):
 """Read file topology only; never turn its pointers into runtime outputs."""
 im=image.files(k)['sptm'];p=32;section=None
 for _ in range(struct.unpack_from('<I',im.raw,16)[0]):
  cmd,n=struct.unpack_from('<II',im.raw,p)
  if cmd==0x19:
   for j in range(struct.unpack_from('<I',im.raw,p+64)[0]):
    q=p+72+j*80;name,segment,a,size,off=struct.unpack_from('<16s16sQQI',im.raw,q)
    if name.rstrip(b'\0')==b'__chain_starts':
     section=dict(name=name.rstrip(b'\0').decode(),segment=segment.rstrip(b'\0').decode(),address=a,bytes=size,file_offset=off)
  p+=n
 assert section and section['address']==META
 meta,proof=im.read(META,section['bytes']);fmt,count=struct.unpack_from('<II',meta)
 assert(fmt,count)==(7,1)
 heads=list(struct.unpack_from('<'+'I'*count,meta,8));nodes=[];seen=set()
 for head in heads:
  a=(B+0x4000+head)&((1<<64)-1)
  while a:
   assert a not in seen;seen.add(a);data,source=im.read(a,8);value=int.from_bytes(data,'little')
   nodes.append(dict(address=a,raw=data.hex(),source=source,authenticated=bool(value>>63)))
   step=((value>>51)&0x7ff)*4
   if not step:break
   a=(a+step)&((1<<64)-1)
 header,hp=im.read(B+0x4000,32+struct.unpack_from('<I',im.raw,20)[0])
 return dict(format=fmt,count=count,heads=heads,metadata=meta.hex(),metadata_source=proof,
  section=section,header_binding=dict(source=hp,data=header.hex()),nodes=nodes,
  node_count=len(nodes),authenticated_nodes=sum(n['authenticated']for n in nodes),
  topology_only=True,all_nodes_executed=False)


def bind(k=None):
 im=image.files(k)['sptm'];cs=image.vr.Cs(image.vr.CS_ARCH_ARM64,image.vr.CS_MODE_ARM)
 w={};d={};receipts=[];expected=dict(LAYOUT);expected.update(CALLER)
 for lo,hi in[(ENTRY,END),(B+0x7378c,B+0x73870),(B+0x73af8,B+0x73b4c),(B+0x74b90,B+0x74ba0)]:
  data,proof=im.read(lo,hi-lo);receipts.append(dict(entry=lo,end=hi,source=proof))
  for i in cs.disasm(data,lo):
   word=bytes(i.bytes)
   if i.address-B in expected:assert int.from_bytes(word,'little')==expected[i.address-B][0]
   w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
  assert all(pc in w for pc in range(lo,hi,4))
 assert int.from_bytes(w[PAC],'little')==PAC_WORD and d[PAC][0]=='pacia1716'
 return w,d,dict(ranges=receipts,words=[[pc,v.hex(),*d[pc]]for pc,v in sorted(w.items())],
  image=str(im.path),entry=ENTRY,after_fixups_boundary=END,inventory=inventory(k),
  architecture='explicit software component ABI; opaque caller return, unknown APIA signing remains strict',
  reused_guest_scopes=0,source_algorithm='research/sptm_startup_memory/boot_layout.py:sign_code_pointer only as prior algorithm evidence; no LAB keys/state imported')


def declare_inputs(k,c):
 """Declare original raw metadata/nodes/literals; reject changed file bytes."""
 table=inventory(k);im=image.files(k)['sptm']
 raw.add(c,META,bytes.fromhex(table['metadata']),'original __TEXT,__chain_starts declaration; actual main parses it',table['metadata_source'])
 for node in table['nodes']:
  raw.add(c,node['address'],bytes.fromhex(node['raw']),'original encoded chain slot; no decoded/signed pointer installed',node['source'])
 for a,n in[(B+0x6ba0,0x70)]:
  data,proof=im.read(a,n);raw.add(c,a,data,'original relocation diagnostic literal bytes',proof)
 c['chain_input_geometry']=dict(metadata=META,link_base=B+0x4000,node_count=table['node_count'],
  authenticated_nodes=table['authenticated_nodes'],first_node=table['nodes'][0]['address'])
 return c


def abi(c,*,frame=None,bootargs=BOOTARGS,sp=SP,return_pc=RETURN):
 if frame is not None:
  return dict(entry=ENTRY,registers=list(frame['x']),sp=frame['sp'],initial_q=frame.get('q',bytes(512).hex()),
   initial_nzcv=frame['nzcv']<<28 if frame['nzcv']<16 else frame['nzcv'],stop_pc=END)
 x=[0x1234000000000000+j for j in range(31)];x[0]=bootargs;x[30]=return_pc
 return dict(entry=ENTRY,registers=x,sp=sp,initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=END)


def fixture(k=None):
 c=dict(name='raw-main-first-authenticated-chain-node',blocks=[],source_blocks=[],private_ranges=[[STACK,STACK+0x4000]],
  architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,native_boot_admission=False,
  successful_callee_services=0,old_LAB_state_imported=False,
  software_ABI='fresh X0/SP/GPR function ABI; X0 pointee not supplied; opaque PACIBSP caller return; node PACIA requires an independent APIA domain',
  file_input='original SPTM encoded metadata and all438 raw chain slots; no runtime fixup output')
 c.update(abi(c));raw.add(c,STACK,b'\xcc'*0x4000,'raw private caller stack; every byte compared including any escaped diagnostics')
 declare_inputs(k,c);return c


def cases(k=None):
 a=fixture(k);b=copy.deepcopy(a);b['name']='raw-main-missing-first-chain-slot'
 first=b['chain_input_geometry']['first_node'];b['blocks']=[r for r in b['blocks']if r['address']!=first]
 b['removed_raw_backing']=[first,8]
 return[a,b]


def original(c,w,d):
 """Run unchanged target words until the unknown data-PAC instruction."""
 text=inspect.getsource(oracle.original)
 text=text.replace('range(500)','range(200000)')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 # The function-return ABI uses the real disabled-EnIB instruction. This is
 # separate from the first data pointer's explicitly unknown APIA contract.
 text=text.replace('initial=frame()',"initial=frame();assert c['software_profile']==7;assert not(machine.cpr_read(3,0,1,0,0)&(1<<30))")
 text=text.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)","elif op=='pacibsp':machine.emu_start(pc,0,count=1)")
 marker="        elif op=='paciza':status=4;missing=word;break"
 assert marker in text
 replacement="""        elif op=='pacia1716':
            events.append(dict(kind=16,pc=pc,word=word,operand=machine.reg_read(GPR[17]),modifier=machine.reg_read(GPR[16]),known=False))
            status=3;missing=word;break
"""+marker
 text=text.replace(marker,replacement);ns=dict(vars(oracle));exec(compile(text,__file__+':strict-main-original','exec'),ns)
 t=ns['original'](c,w,d)
 t.update(actual_PACIBSP_instruction=True,authenticated_chain_node_service=False,
  data_PAC_policy='unknown APIA signing domain stops before actual PACIA1716; no inactive-PAC identity node write',
  original_words_bound_to_source=True,all_chain_nodes_executed=False)
 assert all(pc in w for pc in t['trace'])
 return t


def bindlib(lib):
 lib.vm_sptm_main_entry_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 return lib


def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in('sptm_main_entry.c','sptm_main_entry.h'):
  snap=out/name
  if not snap.exists():snap.write_bytes((HERE/name).read_bytes())
  assert snap.read_bytes()==(HERE/name).read_bytes(),'changed C/header requires new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_main_entry.c'),'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))


def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  assert(kind,pc)==(16,PAC)
  events.append(dict(kind=kind,pc=pc,word=PAC_WORD,operand=operand,modifier=out[0],known=False))
  strict.append([3,pc,PAC_WORD,0]);return 0
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(image.vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target;return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_sptm_main_entry_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['initial_nzcv']>>28,7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=image.vr.pl.serial(r),strict=strict,calls=calls,architecture_events=events,accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])


def stopped_frame(c,t,w,d):
 """Recover this cached fault's pre-LDR X15 without reexecuting its prefix.

 Unicorn writes a zero destination while unwinding a Python memory-hook
 exception. The failed instruction has not retired. Every preceding bound
 instruction is checked for register writes, so its old X15 is still exactly
 the input ABI value. All other registers come from the saved stopped Frame.
 """
 f=copy.deepcopy(t['frame']);proof={}
 if t['status']==1 and t['stop']==B+0x737dc:
  assert t['trace'][-1]==B+0x737dc and t['instructions']==len(t['trace'])-1
  assert d[t['trace'][-1]]==('ldr','x15, [x14]')
  cs=image.vr.Cs(image.vr.CS_ARCH_ARM64,image.vr.CS_MODE_ARM);cs.detail=True;retired=[]
  for pc in t['trace'][:-1]:
   inst=next(cs.disasm(w[pc],pc));writes=[inst.reg_name(reg)for reg in inst.regs_access()[1]]
   assert not({'x15','w15'}&set(writes));retired.append(dict(pc=pc,word=w[pc].hex(),writes=writes))
  f['x'][15]=c['registers'][15]
  proof=dict(zero_guest_words=True,failed_instruction_retired=False,destination='x15',
   original_fault_unwind_value=t['frame']['x'][15],architectural_preinstruction_value=f['x'][15],
   source='initial Frame plus complete cached retired-word register-write proof',retired=retired)
 return f,proof


def compare(c,t,g,out,w,d):
 r=g['result'];errors=[];diff={}
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)]);errors.append('all ordered accesses')
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if tm[a]!=gm[a]]
 if ram:errors.append('all RAM including entire private/escaped stack')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture events')
 f,frame_proof=stopped_frame(c,t,w,d)
 if(f['x'],f['sp'],f['pc'],f['nzcv'])!=(r['x'],r['sp'],r['pc'],r['nzcv']):errors.append('full architectural GPR/SP/PC/NZCV Frame')
 if t['frame']['q']!=c['initial_q']:errors.append('SIMD untouched')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']>>j&1):errors.append('pending parameters')
 if r['returned']or r['fixed']or r['authenticated']:errors.append('unearned fixup/return')
 expected=[3,PAC,PAC_WORD,0]if 'missing'not in c['name']else[1,B+0x737dc,B+0x58000,8]
 if t['strict']!=[expected]:errors.append('expected actual dependency')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,RAM=ram[:24],strict=[t['strict'],g['strict']],target_frame=t['frame'],architectural_stop_frame=f,zero_guest_strict_frame_proof=frame_proof,C_result=r))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],
  ordered_accesses=len(ta),public_accesses=sum(not any(lo<=a<hi for lo,hi in c['private_ranges'])for _,_,a,_,_ in ta),
  all_RAM_bytes=len(tm),stop=hex(t['stop']),strict=t['strict'],result=r,
  every_stack_access_and_byte_compared=True,complete_chain_executed=False,strict_frame_proof=bool(frame_proof))


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'))
 p.add_argument('--output',type=Path,default=Path('../../sptm-main-entry'));p.add_argument('--reference-name',default='C2');p.add_argument('--reuse-reference',default='C');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 ep=out/'experiment.json'
 if not ep.exists():save(ep,dict(hypothesis='actual main73638 prologue parses original __chain_starts then reaches the first authenticated original node; unknown APIA signing must stop73850 before any node is replaced',
  expected='raw file input reaches PACIA1716 at73850 with X17=S+710D8/X16=0; missing first-slot backing stops actual LDR737DC; full Frame, every ordered access and entire raw stack/RAM equal independent C',
  reject='any signed/decoded pointer input, unknown PAC accepted as identity, old keys/bank/RAM import, target RAM supplied to C, or comparison mismatch',
  native_boot_admission=False,full438_node_loop_not_claimed=True,original_target_saved_before_C=True))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 fresh=cases(a.firmware);ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,fresh)
 inputs=load(ip);assert inputs==fresh
 targets=[]
 for c in inputs:
  pp=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not pp.exists():compressed(pp,c)
  if not tp.exists():compressed(tp,original(load(pp),w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;lib=build(co);own=cases(a.firmware);assert own==inputs;rows=[]
 for c,t in zip(own,targets):
  cp=co/(c['name']+'-C.json.gz')
  prior=out/a.reuse_reference/(c['name']+'-C.json.gz')
  if not cp.exists()and prior.exists():
   for name in('sptm_main_entry.c','sptm_main_entry.h'):assert(out/a.reuse_reference/name).read_bytes()==(HERE/name).read_bytes()
   cp.write_bytes(prior.read_bytes())
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co,w,d))
 failed=[r['name']for r in rows if r['errors']]
 result=dict(status='FAIL'if failed else'PASS_SPTM_MAIN_ENTRY_STRICT_AUTH',cases=rows,failures=failed,
  new_original_words=sum(t['instructions']for t in targets),original_node_inventory=len(source['inventory']['nodes']),
  authenticated_inventory=source['inventory']['authenticated_nodes'],original_nodes_fixed=0,full_chain_executed=False,
  successful_callee_services=0,old_scopes_reexecuted=0,C_starts_from_own_raw_file_bytes=True,
  next_dependency='73850 APIA signing architecture domain; X17=S+710D8,X16=0; first original encoded node unchanged')
 save(co/'checks.json',result)
 if not failed:save(out/'checks.json',result)
 print(dict(status=result['status'],cases=len(rows),new_original_words=result['new_original_words'],failures=failed));assert not failed,failed
if __name__=='__main__':main()
