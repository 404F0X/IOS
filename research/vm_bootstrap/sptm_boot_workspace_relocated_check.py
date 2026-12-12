"""Relocated73878 workspace ABI on independently produced MMU/full438 state.

The original target is retained before C execution. Ancestor targets are used
only for CPU/word/ordered-read proof; C recomputes its own tables and PAuth keys.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_boot_workspace_check as old
from vnode_reference_check import U,Bus,Invoke,load,save,compressed

HERE=Path(__file__).resolve().parent;BASE=0xfffffe0018684000
CPU=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
Result=old.Result


def bind(c):
 import sptm_memmove_relocated_check as live
 return live.bind(c)

def build(out):
 out.mkdir(exist_ok=True);units=[HERE/n for n in('sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c')]
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'changed source: choose a new reference name'
 so=out/'reference.so'
 if not so.exists():
  r=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(r.stdout+r.stderr);assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_workspace_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];return lib

def declare_inputs(k,c,*,cpu=True,name=None):
 """Declare only this helper's raw PA inputs after the recipient's ancestor.

 c must already describe the original raw loader/entry/MMU/full438 inputs.
 These blocks are installed separately into each side's own live backing;
 no ancestor, workspace, PAuth or table output is supplied here.
 """
 import sptm_memmove_relocated_check as live
 del k
 base=live.fixups.base(c);assert base==BASE
 alloc=c['plan']['allocation_abi'];physical=alloc['physical_base'];virt=0xfffffe0010000000+(physical&0x1ffffff)
 pa,span=c['plan']['memory_map']['BootKC-rs'];node_pa=c['bootargs_address']+0x1000;wrapper_pa=c['bootargs_address']+0x2000
 high=lambda a:virt+a-physical
 node=old.debug.adt.encode_node({'name':b'memory-map\0','BootKC-rs':struct.pack('<QQ',pa,span)})
 x={str(n):0x61bb000000000000+n*0x01010101 for n in range(31)};x['30']=base+0x73694
 blocks=[dict(address=node_pa,data=node.hex()),dict(address=wrapper_pa,data=struct.pack('<QQ',high(node_pa),len(node)).hex()),
  dict(address=live.fixups.pa(c,0x586f8),data=struct.pack('<Q',high(node_pa)).hex()),dict(address=live.fixups.pa(c,0x589a0),data=struct.pack('<Q',high(wrapper_pa)).hex()),
  dict(address=live.fixups.pa(c,0x58260),data=struct.pack('<QQ',virt,physical).hex()),dict(address=pa,data=(b'\xa5'*span).hex())]
 blocks +=[dict(address=live.fixups.pa(c,off),data=(b'\xa5'*8).hex())for off in(0x59250,0x59218,0x5b820,0x594e8,0x59af0)]
 c.update(name=name or ('MMU-source21-BootKC-rs-active-workspace'if cpu else'MMU-source21-DCZVA-policy-unknown'),
  helper_abi=dict(entry=base+0x73878,ret=base+0x73914,x=x,q=bytes(512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x73878,0x73914],[0x72858,0x72924],[0x726a0,0x727c4],[0x6dc94,0x6dc9c],[0x6be10,0x6bef8],[0x6b9e0,0x6bb28],[0x6dcb4,0x6dcd8]],
  helper_action_kinds={'retab':18},workspace_cpu_policy=copy.deepcopy(CPU)if cpu else None,
  workspace_geometry=dict(base=base,physical=physical,virt=virt,start=high(pa),physical_start=pa,span=span,node=high(node_pa),wrapper=high(wrapper_pa)),
  helper_input_scope='explicit73878 internal-block software ABI after original/C independently produced actual MMU/full438 ancestors; no main caller continuation claim',native_boot_admission=False)
 return c['workspace_geometry']


def fixture(*,cpu=True):
 import sptm_memmove_relocated_check as live
 c=live.boot.fixture();declare_inputs(None,c,cpu=cpu);return c


def abi(c):
 return copy.deepcopy(c['helper_abi'])


def mmu_cases():
 return [fixture(cpu=True),fixture(cpu=False)]

def mmu_original(c,parent,out):
 import sptm_memmove_relocated_check as live
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch='''    text=text.replace("before['x'][int(name[1:])]", "before['x'][29 if name=='fp'else 30 if name=='lr'else int(name[1:])]")
    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index', 'assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     assert inst.mnemonic=='ldrb'and inst.reg_name(mem.index)=='x3'and not inst.operands[-1].ext and not inst.operands[-1].shift.type
     index=before['x'][3]
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('strict=[];pending=[];invalid=[];before=None;beat=0', 'strict=[];pending=[];invalid=[];before=None;beat=0;zva_seen=set()')
    text=text.replace('   if operands:', """   if inst.mnemonic=='dc':
    line=before['x'][3]&~63;line_pa,_=translate(line);assert line_pa<=a and a+n<=line_pa+64
    virtual=line+(a-line_pa)
   elif operands:""")
    write="   else:data=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,data);mode='w'"
    assert write in text
    text=text.replace(write,"""   else:
    data=(value&((1<<(8*n))-1)).to_bytes(n,'little')
    if inst.mnemonic=='dc':
     assert not any(data)
     reader.write(a,data)
     for j in range(n):
      if virtual+j not in zva_seen:
       zva_seen.add(virtual+j)
       accesses.append(['w',pc,virtual+j,1,'00']);translated.append(dict(mode='w',pc=pc,VA=virtual+j,PA=a+j,bytes=1,path=path))
     return
    reader.write(a,data);mode='w'""")
    text=text.replace('  trace.append(pc)', """  except Exception as error:
   compressed(out/'workspace-harness-failure.json.gz',dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)""")
    execute='  try:u.emu_start(pc,0,count=1)'
    assert execute in text
    text=text.replace(execute,"""  if op=='dc':
   assert int.from_bytes(w[pc],'little')==0xd50b7423
   if c.get('workspace_cpu_policy')is None:strict.append([3,pc,0xd50b7423,0]);break
   assert c['workspace_cpu_policy']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
   assert u.cpr_read(3,3,0,0,7)==4 and u.reg_read(A.UC_ARM64_REG_PSTATE)>>2&3==1
   operand=u.reg_read(rid(3));aligned=operand&~63;zva_seen.clear()
   physical,_=translate(aligned);reader.read(physical,64)
   events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
"""+execute)
'''
 assert marker in text;text=text.replace(marker,patch+marker)
 ns=dict(vars(live));exec(compile(text,__file__+':actual-MMU-workspace','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=live.bind)

def mmu_extra_action(kind,pc,operand,out,h):
 import sptm_memmove_relocated_check as live
 assert kind==10;out[0]=0
 if h['reader']is None:raise AssertionError('missing own live backing')
 c=h['domain'].c
 if c.get('workspace_cpu_policy')is None:h['helper_strict'].append([3,pc,0xd50b7423,0]);return False
 assert c['workspace_cpu_policy']==CPU and h['domain'].cpu.cpr_read(3,3,0,0,7)==4
 aligned=operand&~63;physical,path=live.fixups.mmu.tables.walk(h['reader'],h['domain'].regs['ttbr1_el1'if aligned>>63 else'ttbr0_el1'],aligned)
 if physical is None:raise live.Unbacked(aligned,64,'actual C-produced page-table entry missing')
 h['reader'].read(physical,64);h['reader'].write(physical,bytes(64));live.sync_cpu_write(h['domain'],h['reader'],physical,bytes(64))
 h['helper_events'].append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
 for j in range(64):
  h['helper_accesses'].append(['w',pc,aligned+j,1,'00']);h['helper_translated'].append(dict(mode='w',pc=pc,VA=aligned+j,PA=physical+j,bytes=1,path=path))
 return True

def mmu_reference(lib,c,stages,out):
 import sptm_memmove_relocated_check as live
 def call(h):
  f=h['helper_frame'];r=Result();lib.vm_sptm_boot_workspace_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r));return r
 return live.reference(lib,c,stages,out,call=call,extra_action=mmu_extra_action)

def mmu_compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={}
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:errors.append(key);diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if own['calls']or t['pending']:errors.append('unexpected service/callee')
 gg=c['workspace_geometry'];expected=(gg['start'],gg['start']+gg['span'],gg['span'])
 if(r['start'],r['end'],r['span'])!=expected:errors.append('computed workspace geometry')
 physical_bytes=sum(len(s['data'])//2 for s in t['overlays']);events=t['architecture_events']
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),mutable_physical_bytes=physical_bytes,
  stop=hex(t['stop']),strict=t['strict'],PAuth_actions=sum(isinstance(e['kind'],int)for e in events),DC_ZVA=sum(e['kind']=='dc_zva'for e in events),
  result=r,MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],C_independent_ancestor=True,actual_main_caller_continuity_claimed=False)
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,C_strict=own['strict']));return row

def mmu_main(a):
 import sptm_memmove_relocated_check as live
 out=a.output/'mmu';out.mkdir(exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='new73878 function ABI consumes only raw source21 BootKC-rs/caller virt-phys/storage after its own actual MMU/full438 ancestor; true active helper PAuth and rebased bzero clear exact source range',expected='old guest ancestors only CPU/word/read-proof reused; C ancestors recompute their own roots/key bank, then workspace C matches every access/translation/action/all physical overlays and precise unknown DC boundary',reject='standalone highVA CPU bank guess, highVA alias, old workspace/root/page stock/target outputs to C, guessed native input, helper service success or any difference',native_boot_admission=False,actual_main_caller_continuity=False,old_guest_scopes_reexecuted=0))
 if not(out/'harness-alias-correction.json').exists():save(out/'harness-alias-correction.json',dict(hypothesis='Capstone names frame/link registers fp/lr in effective-address annotations; resolve them to before-frame X29/X30',expected='actual CPU PA remains checked against own page-table translation, target can serialize past the same bound helper load',reject='changed guest word/input or invented effective address',first_attempt='ValueError parsing fp as numeric register before target serialization; C not executed',old_passed_scopes_reexecuted=0))
 items=mmu_cases();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  caseout=out/c['name'];caseout.mkdir(exist_ok=True);tp=caseout/'target.json.gz'
  if not(caseout/'input.json.gz').exists():compressed(caseout/'input.json.gz',c)
  if not tp.exists():
   _,_,source=live.bind(c);save(caseout/'source.json',source);compressed(tp,mmu_original(c,parent,caseout))
  target=load(tp);targets.append(target);print(dict(name=c['name'],new_words=target['newly_executed_words'],stop=hex(target['stop']),strict=target['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,mmu_reference(lib,c,stages,co))
  rows.append(mmu_compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_WORKSPACE_RELOCATED_MMU',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),
  reused_original_ancestor_words=24945+7289,old_guest_scopes_reexecuted=0,C_independently_recomputes_MMUPAuthFull438=True,target_state_imported_into_C=False,actual_main_caller_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result);assert result['status']!='FAIL'

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-workspace-relocated'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');p.add_argument('--standalone-diagnostic',action='store_true');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True)
 if not a.standalone_diagnostic:mmu_main(a);return
 targets=sorted(out.glob('*-target.json.gz'))
 print([dict(path=str(p),instructions=load(p)['instructions'],strict=load(p)['strict'])for p in targets])
if __name__=='__main__':main()
