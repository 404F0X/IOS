"""Actual direct64 qsort arms with an explicit caller-owned raw comparator."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct
from pathlib import Path
import sptm_qsort_large_relocated_check as large
from vnode_reference_check import U,load,save,compressed
small=large.small;live=large.live;State=large.State;Result=large.Result
WORDS=[0xd503245f,0xb9400028,0xb9400009,0x6b08013f,0x1a9f27ea,0x6b09011f,0x5a9f2140,0xd65f03c0]
class Comparator(C.Structure):
 _fields_=[('entry',U),('words',C.c_uint32*8)]

def fixture():
 c=small.fixture(count=16);B=live.fixups.base(c);g=c['qsort_geometry'];pages=[5,14,2,11,9,16,1,12,4,15,7,10,3,13,6,8]
 g.update(row_bytes=8,raw_pages=pages,comparator=g['array']+0x1000)
 raw=b''.join(struct.pack('<II',p,0xb000+i)for i,p in enumerate(pages));c['helper_blocks'][0]['data']=raw.hex()
 c['helper_blocks'].append(dict(address=g['array_PA']+0x1000,data=b''.join(struct.pack('<I',w)for w in WORDS).hex()))
 c['helper_abi'].update(entry=B+0x88690);c['helper_abi']['x'].update({'2':8,'16':g['comparator'],'17':0xe4fe})
 c.update(name='sixteen-raw8B-direct64',recursive_scope=True,helper_ranges=copy.deepcopy(large.RANGES),raw_callback=dict(entry=g['comparator'],words=WORDS,source='explicit caller-owned fixture code; not SPTM instructions'),helper_input_scope='raw8B records with u32 key/u32 tag and caller-owned raw comparator; own one-word PACIA producer before generic qsort ABI')
 return c

def bind(c):
 w,d,receipt=large.bind(c);a=c['raw_callback']['entry'];raw=bytes.fromhex(c['helper_blocks'][-1]['data']);cs=live.fixups.main.image.vr.Cs(live.fixups.main.image.vr.CS_ARCH_ARM64,live.fixups.main.image.vr.CS_MODE_ARM)
 decoded=list(cs.disasm(raw,a));assert len(decoded)==8
 for ins in decoded:w[ins.address]=bytes(ins.bytes);d[ins.address]=(ins.mnemonic,ins.op_str)
 receipt['caller_owned_fixture_code']=[dict(pc=ins.address,word=bytes(ins.bytes).hex(),assembly=ins.mnemonic+' '+ins.op_str)for ins in decoded]
 return w,d,receipt

def original(c,parent,out):
 text=inspect.getsource(small.run_original)
 text=text.replace("else:assert d[pc]==('blraa','x8, x17')and word==0xd73f0911","else:assert (d[pc],word)in((('blraa','x8, x17'),0xd73f0911),(('blraa','x22, x17'),0xd73f0ad1))")
 text=text.replace('register=16 if kind==21 else 8',"register=16 if kind==21 else int(d[pc][1].split(',')[0][1:])")
 # Map the caller-owned physical code page on its first real fetch, using
 # its declared raw bytes and this recipient's actual MMU translation.
 old='if kind in(uc.UC_MEM_READ_UNMAPPED,uc.UC_MEM_WRITE_UNMAPPED):';new='if kind in(uc.UC_MEM_READ_UNMAPPED,uc.UC_MEM_WRITE_UNMAPPED,uc.UC_MEM_FETCH_UNMAPPED):'
 marker='ns=dict(vars(live));exec(compile(text,';assert marker in text
 text=text.replace(marker,'text=text.replace('+repr(old)+','+repr(new)+');'+marker)
 ns=dict(vars(small),bind=bind);exec(compile(text,__file__+':new-raw8B-original','exec'),ns);run=ns['run_original'];pp=Path(out)/'pointer-producer-target.json.gz'
 if not pp.exists():compressed(pp,run(c,parent,out))
 resume=load(pp);assert not resume['status']and resume['stop']==live.fixups.base(c)+0x88694
 resume=copy.deepcopy(resume);resume['frame']=small.join_frame(c,resume['frame']);resume['strict_before_frame']=copy.deepcopy(resume['frame'])
 own=copy.deepcopy(c);own['helper_abi']['ret']=c['qsort_return_pc']
 try:return run(own,parent,out,resume=resume)
 except Exception as error:
  save(Path(out)/'original-harness-failure.json',dict(error=repr(error),pointer_producer_reused=True));raise

def build(out):
 lib=large.build(out);p=Path(out)/Path(__file__).name
 if not p.exists():p.write_bytes(Path(__file__).read_bytes())
 assert p.read_bytes()==Path(__file__).read_bytes(),'changed checker requires new reference-name'
 lib.vm_sptm_qsort_large_with_comparator_state_at_reference.argtypes=[C.POINTER(small.Bus),U,U,C.POINTER(State),U,C.c_uint,small.Invoke,C.c_void_p,C.POINTER(Comparator),C.POINTER(Result),C.POINTER(State)]
 lib.vm_sptm_qsort_large_with_comparator_state_at_reference.restype=C.c_int
 return lib

def reference(lib,c,stages,out):
 main=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=large.extra_action);f=copy.deepcopy(h['helper_frame']);B=live.fixups.base(c);signed=U(0xe4fe);entry=c['raw_callback']['entry']
  block=c['helper_blocks'][-1];live.sync_cpu_write(h['domain'],h['reader'],block['address'],bytes.fromhex(block['data']))
  assert h['helper_bus'].action(None,21,B+0x88690,entry,C.byref(signed));f['x'][16]=signed.value;f=small.join_frame(c,f)
  s=State();s.x[:]=f['x'];s.known_mask=h['helper_defined_mask'];s.sp=f['sp'];s.nzcv=f['nzcv'];s.sp_known=s.nzcv_known=1
  desc=Comparator(entry,(C.c_uint32*8)(*WORDS));r=Result();outstate=State()
  lib.vm_sptm_qsort_large_with_comparator_state_at_reference(C.byref(h['helper_bus']),B,B+0x6d014,C.byref(s),c['qsort_return_pc'],8,h['helper_invoke'],None,C.byref(desc),C.byref(r),C.byref(outstate))
  data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(outstate);return data
 return live.fixups.reference(main,c,stages[0],stages[2],ancestor,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);difference={};B=live.fixups.base(c);callback=c['raw_callback']['entry']
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    i=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));difference[key]=dict(index=i,original=a[max(0,i-2):i+4],C=b[max(0,i-2):i+4],counts=[len(a),len(b)])
   else:difference[key]='different'
 if not(t['status']==r['status']==0 and t['stop']==r['stop']==c['qsort_return_pc']and r['returned']and not r['pending']['target']and not t['strict']and not own['strict']):errors.append('actual scalar qsort return')
 f=t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 if own['calls']:errors.append('unexpected successful callee service')
 signatures=[e for e in own['architecture_events']if e['kind']==21]
 if len(signatures)!=1 or signatures[0]['operand']!=callback or signatures[0]['value']==callback:errors.append('own actual PACIA producer')
 if any(e['value']!=callback for e in own['architecture_events']if e['kind']==23):errors.append('authenticated raw callback target')
 start=c['qsort_geometry']['array_PA'];initial=bytes.fromhex(c['helper_blocks'][0]['data']);raw=bytearray(initial)
 for block in t['overlays']:
  data=bytes.fromhex(block['data']);lo=max(start,block['address']);hi=min(start+len(raw),block['address']+len(data))
  if hi>lo:raw[lo-start:hi-start]=data[lo-block['address']:hi-block['address']]
 rows=[struct.unpack_from('<II',raw,i)for i in range(0,len(raw),8)]
 expected=sorted([struct.unpack_from('<II',initial,i)for i in range(0,len(initial),8)],reverse=True)
 if rows!=expected:errors.append('descending complete raw8B records')
 retired={hex(off):t['trace'].count(B+off)for off in(0x6d27c,0x6d538,0x6d888,0x6d390,0x6d498,0x6d2a8,0x6d560)}
 if not all(retired[hex(off)]for off in(0x6d27c,0x6d538)):errors.append('new direct64 pivot/crossing arms not executed')
 callback_words=sum(callback<=pc<callback+32 for pc in t['trace']);sptm_words=t['instructions']-callback_words
 row=dict(status='FAIL'if errors else'PASS_SPTM_QSORT_SCALAR64',errors=errors,total_original_words=t['instructions'],new_original_SPTM_words=sptm_words,caller_owned_fixture_words=callback_words,caller_owned_fixture_static_words=8,pointer_producer_SPTM_words=1,ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),comparisons=r['comparisons'],swaps=r['swaps'],sort_calls=r['sort_calls'],retired_scalar_arms=retired,known_mask=hex(s['known_mask']),stop=hex(t['stop']),returned=r['returned'],strict=t['strict'],pending=r['pending'],final_rows=rows,successful_callee_services=0,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_into_C=False,native_boot_admission=False)
 save(out/'difference.json',dict(difference=difference,wrong_GPR=wrong,original_frame=f,final_state=s));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=live.Q/'sptm-qsort-scalar-relocated');p.add_argument('--reference-name',default='C-v3');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual raw8B ABI executes direct64 pivot and crossing arms, then sorts through own main RETAB',expected='exact ordered VA-PA accesses, all physical RAM, PAuth, keys and known CPU; original CPU executes caller-owned comparator separately counted from SPTM',reject='generic memswap replacing direct arms; fixture code counted as recovered SPTM; target state/keys into C; callee services; rerun old guest scopes',native_boot_admission=False))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;stages,parent=live.boot.replay_prefix(c,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=bind(c);save(out/'source.json',source);compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],status=t['status'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
