"""Consume the live layout's own roots in actual88F14 reserve loops."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_boot_layout_inventory_relocated_check as inventory
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
live=inventory.live;Q=live.Q;HERE=Path(__file__).resolve().parent
SOURCE=Q/'sptm-layout-inventory';State=inventory.State

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value stop missing width reads writes actions reserve_calls descriptor_pages protected_pages'.split()]+[(n,C.c_uint)for n in ('status','returned')]

def context(out,source_dir=SOURCE):
    c=copy.deepcopy(load(source_dir/'input.json.gz'));t=load(source_dir/'target.json.gz');B=live.fixups.base(c)
    assert t['status']==0 and t['stop']==B+0x88f14
    c['helper_abi']['ret']=B+0x89028
    c['helper_ranges'] += [[0x88f14,0x89028],[0x87de4,0x8810c]]
    c['reserve_scope']='same live88770 recipient; actual descriptor and2048 protected-window reserve loops'
    _,_,receipt=inventory.bind(c);save(out/'source.json',receipt)
    stages,parent=live.boot.replay_prefix(c,out)
    save(out/'parent-checkpoint.json',dict(source=str(source_dir/'target.json.gz'),
        stop=t['stop'],instructions=t['instructions'],old_guest_words_reexecuted=0,
        changed_inputs=['bound mapping/reserve words','later stop boundary'],
        raw_caller_and_storage_unchanged=True,target_RAM_or_CPU_imported_into_C=False))
    return c,stages,parent,t

def original(c,parent,t,out):
    # This one scope has2048 real reserve calls. Extend only the harness's
    # finite instruction budget; instruction semantics and raw inputs stay put.
    modules=(inventory.first.workspace,inventory.first.workspace.entry,live)
    old=[(m,m.inspect)for m in modules]
    class ScopedInspect:
        @staticmethod
        def getsource(fn):
            text=inspect.getsource(fn)
            if fn is live.fixups.original:
                assert 'for _ in range(200000):'in text
                text=text.replace('for _ in range(200000):','for _ in range(2000000):')
            if fn is live.original:
                marker='    ns=dict(vars(fixups));'
                patch="    text=text.replace(\"inst.mnemonic=='ldsetl'\",\"inst.mnemonic in('ldsetl','ldaddh')\")\n"
                # The saved actual CPU abort identifies this unmapped store.
                # Expose the failed first8B Bus beat before executing it,
                # keeping the original before Frame and all committed writes.
                check="""  if pc==base(c)+0x6bac0:
   address=u.reg_read(rid(0));physical,path=mmu.tables.walk(reader,regs['ttbr1_el1'if address>>63 else'ttbr0_el1'],address)
   if physical is None:
    strict.append([2,pc,address,8,'actual saved CPU data-abort; own TTBR walk has no translation']);break
  try:u.emu_start(pc,0,count=1)"""
                patch+="    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"
                assert marker in text;text=text.replace(marker,patch+marker)
            return text
    try:
        for m,_ in old:m.inspect=ScopedInspect
        return inventory.first.workspace.original(c,parent,out,resume=t)
    finally:
        for m,value in old:m.inspect=value

def build(out):
    out.mkdir(parents=True,exist_ok=True)
    names=['sptm_boot_layout_reserve.c','sptm_boot_layout_reserve.h',
        'sptm_boot_tables.c','sptm_boot_tables.h','sptm_page_permissions.c',
        'sptm_page_permissions.h','sptm_boot_allocate.c','sptm_boot_allocate.h']
    for name in names:
        p=out/name
        if not p.exists():p.write_bytes((HERE/name).read_bytes())
        assert p.read_bytes()==(HERE/name).read_bytes(),'changed source requires a fresh reference-name'
    so=out/'reference.so'
    if not so.exists():
        cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(HERE/n)for n in names if n.endswith('.c')]+['-o',str(so)]
        p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
    lib=C.CDLL(str(so.resolve()))
    lib.vm_sptm_boot_layout_reserve_state_at_reference.argtypes=[C.POINTER(Bus),U,U,
        C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)]
    lib.vm_sptm_boot_layout_reserve_state_at_reference.restype=C.c_int
    return lib

def reference(c,stages,out):
    lib=build(out/'reserve');inventorylib=inventory.build(out/'inventory')
    serial=live.fixups.main.image.vr.pl.serial
    def run(h):
        previous=h['inventory_result'];state=h['inventory_state'];B=live.fixups.base(c)
        assert not previous.status and previous.stop==B+0x88f14
        groups=[h[k]for k in('helper_accesses','helper_translated','helper_events','helper_errors','helper_strict','helper_calls')];start=[len(v)for v in groups]
        r=Result();s=State()
        lib.vm_sptm_boot_layout_reserve_state_at_reference(C.byref(h['helper_bus']),B,
            B+0x88f14,C.byref(state),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
        if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
        data=dict(scope='layout-reserve',result=serial(r),final_state=serial(s),
            entry_state=serial(state),overlays=h['reader'].state()['overlays'],
            standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
        for key,group,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),groups,start):data[key]=group[j:]
        return copy.deepcopy(data)
    return inventory.reference(inventorylib,c,stages,out,continuation=run)

def composed(data):
    parent=inventory.integrated.composed(data);last=parent['continuation'];assert last['scope']=='layout-reserve'
    own=copy.deepcopy(last)
    for key in('accesses','translated_accesses','architecture_events','errors','strict','calls'):
        own[key]=parent[key]+last[key]
    return own

def compare(c,t,g,out):
    own=composed(g);r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
    for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
        if t[key]!=own[key]:
            errors.append(key);a,b=t[key],own[key]
            if isinstance(a,list)and key!='overlays':
                j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)))
                diff[key]=dict(index=j,original=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
            else:diff[key]='different'
    if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):errors.append('strict/stop')
    if t['pending']or own['calls']:errors.append('unexpected callee dependency')
    f=t['strict_before_frame']if t['status']in(1,2)else t['frame']
    wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
    if wrong:errors.append('known GPR '+str(wrong))
    if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
    if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
    B=live.fixups.base(c)
    if r['returned']:errors.append('outer frame returned')
    if not t['status']:
        if r['stop']!=B+0x89028 or r['protected_pages']!=2048:errors.append('reserve boundary')
    elif t['strict'][0][:4]!=[2,B+0x6bac0,0xfffffe0010100000,8]:errors.append('unmapped pool1 boundary')
    pool1_counter=[a for a in t['accesses']if a[:4]==['w',B+0x874dc,B+0x59214,4]]
    pool1_committed=bool(pool1_counter and pool1_counter[-1][4]=='01000000')
    if t['status']and not pool1_committed:errors.append('pool1 counter commit')
    row=dict(status='FAIL'if errors else'PASS_LAYOUT_RESERVE',errors=errors,
        new_original_words=t['newly_executed_words'],total_original_scope_words=t['instructions'],
        reused_original_current_scope_words=t['reused_current_scope_words'],ordered_accesses=len(t['accesses']),
        PAuth_events=sum(e['kind']in(16,17,18,19)for e in t['architecture_events']),
        DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),
        all_mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),
        stop=hex(r['stop']),known_mask=hex(s['known_mask']),
        reserve_calls=r['reserve_calls'],descriptor_pages=r['descriptor_pages'],protected_pages=r['protected_pages'],
        same_live_layout_recipient=True,outer_layout_frame_active=True,
        target_RAM_or_CPU_imported_into_C=False,old_passed_guest_words_reexecuted=0,
        native_boot_admission=False,actual_main_caller_continuity=False,
        failed_new_scope_words_reexecuted=t.get('failed_new_scope_words_reexecuted',0),
        strict=t['strict'],pool1_counter_committed=pool1_committed)
    save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f))
    save(out/'checks.json',row);return row

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-reserve')
    p.add_argument('--source',type=Path,default=SOURCE);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed result junction required'
    c,stages,parent,t=context(out,a.source);ip=out/'input.json.gz'
    if not ip.exists():compressed(ip,c)
    assert load(ip)==c,'changed raw input requires fresh output'
    tp=out/'target.json.gz'
    if not tp.exists():
        baseline=t['instructions']
        failed=sorted(out.glob('harness-failure-*.json.gz'))
        if failed:
            t=load(failed[-1]);t['status']=1
            # The old hook advanced the effective address between LDADDH's
            # read and write callbacks. Resume the instruction's own before
            # frame/Reader: the failed callback committed no Reader write.
            pc=t['pc'];assert t['strict_before_frame']['pc']==pc
            assert inventory.bind(c)[1][pc][0]=='ldaddh'
            removed=0
            while t['accesses']and t['accesses'][-1][1]==pc:
                assert t['accesses'][-1][0]=='r'
                t['accesses'].pop();t['translated_accesses'].pop();removed+=1
            save(out/'resume-adapter-v2.json',dict(source=failed[-1].name,
                retired_words_retained=len(t['trace']),guest_words_reexecuted=0,
                unretired_atomic_read_annotations_removed=removed,
                fix='LDADDH read/write callbacks share the same effective address; saved before Frame and own Reader retained'))
        result=original(c,parent,t,out)
        result['new_guest_words_this_process']=result['newly_executed_words']
        result['newly_executed_words']=result['instructions']-baseline
        result['reused_current_scope_words']=baseline
        abort=out/'MMU-main-Unicorn-failure.json.gz'
        if abort.exists():
            prior=load(abort)
            assert prior['pc']==live.fixups.base(c)+0x6bac0
            result['actual_CPU_abort_source']=str(abort)
            result['failed_new_scope_words_reexecuted']=len(prior['trace'])-len(t['trace'])
        compressed(tp,result)
    t=load(tp);print(dict(new_words=t['newly_executed_words'],scope_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
    if not cp.exists():compressed(cp,reference(c,stages,co))
    row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row

if __name__=='__main__':main()
