"""Actual88770 layout entry to before workspace88A78 on a fresh MMU Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
from research.sptm_startup_memory.boot_layout_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions'.split()]+[('parameters',U*4)]+[(n,U)for n in 'descriptor_count processed assigned group_updates shifted cursor isolated phase_before phase_after'.split()]+[(n,C.c_uint)for n in ('status','returned')]
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]
LayoutState=State


def declare_inputs(k,c,*,invalid_group=False):
 """Raw descriptor ABI, accumulator inputs and storage; no workspace/pages."""
 del k
 B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 params=[virt,phys,phys+0x180000,c['fields']['mem_size']]
 specs=[(0x200000,2,0x20),(0x208000,1,0x21),(0x20c000,1,0x61 if invalid_group else 0x41),(0x300000,3,4),(0x400000,1,8),(0x404000,2,8)]
 descriptors=[];raw=bytearray(b'\xa5'*(40*40))
 for i,(off,pages,flags)in enumerate(specs):
  name=B+[0x69e4,0x69ef,0x69f5,0x6a00,0x6a07,0x6705][i];pa=phys+off
  struct.pack_into('<Q',raw,i*40,name);raw[i*40+8]=11;struct.pack_into('<Q',raw,i*40+16,pa);struct.pack_into('<I',raw,i*40+32,pages);raw[i*40+36]=flags
  descriptors.append(dict(name=name,physical=pa,pages=pages,flags=flags,assigned_VA='rawA5'))
 stack_pa=dt+0x4000;sp=high(stack_pa+0x3000)
 blocks=[dict(address=stack_pa,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0xa53f8),data=struct.pack('<Q',3).hex()),dict(address=live.fixups.pa(c,0xa5410),data=struct.pack('<I',len(specs)).hex()),dict(address=live.fixups.pa(c,0xa5418),data=raw.hex()),
  dict(address=live.fixups.pa(c,0x59230),data=struct.pack('<QQQQ',live.M,live.M,0,0).hex()),dict(address=live.fixups.pa(c,0xa5e28),data=bytes(8).hex())]
 for off,n in[(0x59220,16),(0x5bb40,16),(0x593e0,4),(0xa5e20,8),(0xa5408,8),(0x594d8,8),(0xa7e38,4),(0x594c8,4),(0x59200,24)]:blocks.append(dict(address=live.fixups.pa(c,off),data=(b'\xa5'*n).hex()))
 x={str(n):0x61dc000000000000+n*0x01010101 for n in range(31)};x.update({str(n):v for n,v in enumerate(params)});x.update({'28':B+0xa53f8,'29':sp+0xc0,'30':B+0x74f90})
 c.update(name='invalid-group60-partial'if invalid_group else'groups-link-isolation',helper_abi=dict(entry=B+0x88770,ret=B+0x88a78,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x88770,0x88a78],[0x87a74,0x87b68]],helper_action_kinds={'retab':18},layout_geometry=dict(base=B,parameters=params,phase=3,descriptor_count=len(specs),descriptors=descriptors,initial_group_low=live.M,initial_group_high=0,initial_isolated=0,sp=sp,stack_pa=stack_pa),
  helper_input_scope='explicit ordinary88770 raw x0..3/SP/GPR/descriptors/phase/accumulator ABI after independently produced actualMMU/full438 ancestor; no same-main claim',native_boot_admission=False,workspace_outputs_imported=False,page_inventory_imported=False)
 return c['layout_geometry']


def fixture(*,invalid_group=False):
 c=live.boot.fixture();declare_inputs(None,c,invalid_group=invalid_group);return c


def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):
 w,d,source=live.bind(c);B=live.fixups.base(c)
 for pc,raw in w.items():
  if B+0x88770<=pc<B+0x88a78:assert int.from_bytes(raw,'little')==WORDS[pc-B][0],hex(pc)
 return w,d,source


def original(c,parent,out):
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index', 'assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     assert inst.mnemonic=='ldr'and inst.reg_name(mem.index).startswith('x')and not inst.operands[-1].ext and not inst.operands[-1].shift.type
     index=before['x'][int(inst.reg_name(mem.index)[1:])]
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('strict.append([4,pc,pc,0]);break', """strict.append([4,pc,pc,0])
   if trace and d[trace[-1]][0]=='bl':pending.append(dict(pc=trace[-1],target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]))
   break""")
    text=text.replace('  trace.append(pc)', """  except Exception as error:
   compressed(out/('harness-failure-'+hex(pc)+'.json.gz'),dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind)


def bindlib(lib):
 args=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_boot_layout_entry_at_reference.argtypes=args;lib.vm_sptm_boot_layout_entry_at_reference.restype=C.c_int
 lib.vm_sptm_boot_layout_entry_state_at_reference.argtypes=args+[C.POINTER(State)];lib.vm_sptm_boot_layout_entry_state_at_reference.restype=C.c_int;return lib


def build(out):
 out.mkdir(parents=True,exist_ok=True)
 for name in ('sptm_boot_layout_entry.c','sptm_boot_layout_entry.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_boot_layout_entry.c'),'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))


def rawcall(lib,h,*,frame=None,base=None):
 f=frame or h['helper_frame'];B=live.fixups.base(h['domain'].c)if base is None else base;r=Result();s=State()
 lib.vm_sptm_boot_layout_entry_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],B+0x88a78,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s


def output_known_mask(state,result,input_mask):
 produced=[0,19,20,21,22,23,25,26,27,29]+([24]if result.descriptor_count else[])
 inherited=0x3ff80003&~sum(1<<n for n in produced)
 return state.known_mask&(~inherited|input_mask)


def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,layout_entry_result=r,layout_entry_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)


def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:errors.append(key);diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('unexpected callee/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if r['parameters']!=c['layout_geometry']['parameters']or r['parameters']!=t['initial_frame']['x'][:4]:errors.append('raw layout parameters')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 B=live.fixups.base(c)
 if any(row[2]in(B+0x59250,B+0x59218)for row in t['accesses']):errors.append('workspace boundary crossed')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),
  descriptor_count=r['descriptor_count'],assigned=r['assigned'],group_updates=r['group_updates'],shifted=r['shifted'],cursor=hex(r['cursor']),phase_after=hex(r['phase_after']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],returned=r['returned'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-layout-entry-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual88770 prologue and layout groups/cursors/pool indices reach before workspace88A78, using real87A74 linear VA->PA with active PAC; raw group60 retains earlier assignments and stops89AA0',expected='legal phase3 becomes33; six raw rows exercise group20/40 minmax, linked back-shift, excluded row and two isolated placements; all ordered VA/PA/privateRAM/PAuth/parameters/known state match independently recomputed C',reject='guest ancestor rerun, old LAB/root/page stock/targetRAM or Frame to C, word-executor C, skipped prologue or fabricated outer return, workspace imported/read, guessed action or mismatch',native_boot_admission=False,actual_main_continuity=False,serial_domain=dict(processing_elements=1,memory='Normal RAM',atomic_phase_updates='serialized actual LSE read/write order')))
 items=[fixture(),fixture(invalid_group=True)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);ip=co/'input.json.gz';tp=co/'target.json.gz'
  if not ip.exists():compressed(ip,c)
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_LAYOUT_ENTRY_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
