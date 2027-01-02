"""Source-owned layout inventory -> real SPTMArgs shared metadata suffix."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_source_layout_check as source
from vnode_reference_check import U,Call,load,save,compressed
live=source.live;State=source.State;HERE=source.HERE;Q=source.Q
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions physical_begin physical_end root dense'.split()]+[(n,C.c_uint)for n in ('status','returned')]

def fixture():
 c=source.fixture();c['helper_ranges'].append([0x76024,0x760f0]);c['export_scope']='explicit76024 suffix ABI after own source/layout88F14; no full75E14 or native world transition'
 return c

def join(c,f):
 f=copy.deepcopy(f);B=live.fixups.base(c);f['pc']=B+0x76024
 f['x'][8]=B+0xa5070;f['x'][19]=B+0x59000;f['x'][20]=B+0x5b000
 return f

def original(c,parent,out):
 # Same raw source/layout inputs as the already passed original. Extend only
 # the bind range; the saved original's own Frame/RAM stay on its own side.
 old=load(Q/'sptm-source-layout/input.json.gz');base=source.fixture();assert old==base
 t=load(Q/'sptm-source-layout/target.json.gz');assert not t['status']and t['stop']==live.fixups.base(c)+0x88f14
 t=copy.deepcopy(t);t['frame']=join(c,t['frame']);t['strict_before_frame']=copy.deepcopy(t['frame'])
 own=copy.deepcopy(c);own['helper_abi']['ret']=live.fixups.base(c)+0x760f0
 save(out/'ancestor-reuse.json',dict(status='PASS_IDENTICAL_RAW_INPUTS',source='Q/sptm-source-layout/target.json.gz',original_words=t['instructions'],old_guest_words_executed=0,original_checkpoint_only_for_original=True,new_join=c['export_scope'],new_memory_declarations=0))
 return source.layout.original(own,parent,out,resume=t)

def build(out):
 out.mkdir(parents=True,exist_ok=True)
 for name in ('sptm_shared_export_relocated.c','sptm_shared_export_relocated.h',Path(__file__).name):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed source needs fresh reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_shared_export_relocated.c'),'-o',str(so)]
  r=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_shared_export_state_at_reference.argtypes=[C.POINTER(live.Bus),U,U,C.POINTER(State),C.c_uint,C.POINTER(Result),C.POINTER(State)]
 return lib

def reference(c,stages,out):
 lib=build(out/'export')
 def run(ctx):
  assert not ctx['inventory_result'].status;B=live.fixups.base(c);s=State.from_buffer_copy(ctx['inventory_state'])
  s.x[8]=B+0xa5070;s.x[19]=B+0x59000;s.x[20]=B+0x5b000;s.known_mask|=(1<<8)|(1<<19)|(1<<20)
  r=Result();end=State();lib.vm_sptm_shared_export_state_at_reference(C.byref(ctx['helper_bus']),B,B+0x76024,C.byref(s),8,C.byref(r),C.byref(end))
  d=source.prior.snapshot(ctx,r,end,'shared-metadata-export760F0');d['source_producer']=ctx['source_producer'];return d
 prefix=out/'source-layout';prefix.mkdir(parents=True,exist_ok=True)
 return source.reference(c,stages,prefix,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=j,target=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/stop')
 if t['pending']or own['calls']or r['returned']:errors.append('service/premature return')
 f=t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp']!=f['sp']or(s['nzcv_known']and s['nzcv']!=f['nzcv']):errors.append('SP/NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 B=live.fixups.base(c);source_top=own['source_producer']['top']
 def value(off,n=8):
  reader=live.LoaderBacking(c['plan'])
  try:
   for b in own['overlays']:reader.write(b['address'],bytes.fromhex(b['data']))
   return int.from_bytes(reader.read(live.fixups.pa(c,off),n),'little')
  finally:reader.close()
 exported={hex(off):value(0xa5018+off,n)for off,n in [(0xd0,4),(0xe8,8),(0xf0,8),(0x108,8),(0x110,8)]}
 if exported['0xd0']!=3 or exported['0xe8']!=value(0x5bb40)or exported['0xf0']!=value(0x5bb48):errors.append('actual physical bounds export')
 if exported['0x108']!=value(0x5bb30)or exported['0x110']!=value(0x594e0):errors.append('actual root/dense export')
 metadata=(exported['0x110']-c['fields']['virt_base']+c['fields']['phys_base'])&live.M
 if metadata!=source_top:errors.append('source-owned dense table')
 before=load(Q/'sptm-source-layout/target.json.gz')['instructions'];words=t['instructions']-before
 row=dict(status='FAIL'if errors else'PASS_SOURCE_LAYOUT_SHARED_EXPORT',errors=errors,new_original_words=words,reused_source_layout_words=before,total_original_words=t['instructions'],new_export_accesses=r['reads']+r['writes'],ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),stop=hex(t['stop']),strict=t['strict'],source_top=hex(source_top),metadata_PA=hex(metadata),exported=exported,known_mask=hex(s['known_mask']),old_guest_scopes_reexecuted=0,target_state_imported_into_C=False,actual_same_main=False,native_boot_admission=False,next_boundary='760F0 CNTVCTSS_EL0; full75E14 and AP world/MMU transition remain explicit')
 save(out/'difference.json',dict(errors=errors,differences=diff,wrong_GPRs=wrong));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-shared-export-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required'
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual suffix exports bounds/root/dense from this recipient own source top/layout inventory; independent C recomputes all producers and exports matching pointers',expected='new76024..760EC original words; orderedVA-PA/fullRAM/knownCPU match; Args110 points at actual own cleared/kind-marked rows',reject='raw dense pointer/metadata injection, imported target producer/Frame into C, old guest rerun, fullconstructor or nativeworld claim',actual_same_main=False,native_boot_admission=False))
 stages,parent=live.boot.replay_prefix(c,out);_,_,receipt=source.bind(c);save(out/'source.json',receipt)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
