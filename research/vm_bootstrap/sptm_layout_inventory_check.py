"""Continue one live88770 recipient from first allocation to inventory88F14."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_layout_first_allocation_check as first
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed

live=first.live
HERE=Path(__file__).resolve().parent
Q=live.Q
SOURCE=Q/'sptm-layout-first-allocation'
State=first.allocate.State


class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value stop missing width reads writes actions sparse root second_root pool2_begin pool2_end allocation_calls freelist_nodes cleared_records'.split()]+[(n,C.c_uint)for n in ('status','returned')]


def context(out,source_dir=SOURCE):
    c=copy.deepcopy(load(source_dir/'input.json.gz'))
    checkpoint=load(source_dir/'target.json.gz');B=live.fixups.base(c)
    assert checkpoint['status']==0 and checkpoint['stop']==B+0x88d20
    assert checkpoint['instructions']==19386
    c['helper_abi']['ret']=B+0x88f14
    c['helper_ranges'] += [[0x88d20,0x88f14],[0x89bc8,0x89c08]]
    c['inventory_scope']='same live88770 recipient from88D20 to88F14; outer frame stays active'
    _,_,source=first.workspace.bind(c);save(out/'source.json',source)
    stages,parent=live.boot.replay_prefix(c,out)
    save(out/'parent-checkpoint.json',dict(source=str(source_dir/'target.json.gz'),
        stop=checkpoint['stop'],instructions=checkpoint['instructions'],
        changed_inputs=['additional bound inventory words','later stop boundary'],
        raw_caller_and_storage_unchanged=True,old_guest_words_reexecuted=0,
        target_RAM_or_CPU_imported_into_C=False))
    return c,stages,parent,checkpoint


def bindlib(lib):
    lib.vm_sptm_boot_layout_inventory_state_at_reference.argtypes=[C.POINTER(Bus),U,U,
        C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)]
    lib.vm_sptm_boot_layout_inventory_state_at_reference.restype=C.c_int
    return lib


def build(out):
    out.mkdir(parents=True,exist_ok=True)
    names=['sptm_boot_layout_inventory.c','sptm_boot_layout_inventory.h',
        'sptm_boot_allocate.c','sptm_boot_allocate.h','sptm_bzero.c','sptm_bzero.h']
    for name in names:
        p=out/name
        if not p.exists():p.write_bytes((HERE/name).read_bytes())
        assert p.read_bytes()==(HERE/name).read_bytes(),'changed source requires a fresh reference-name'
    so=out/'reference.so'
    if not so.exists():
        cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(HERE/n)for n in names if n.endswith('.c')]+['-o',str(so)]
        p=subprocess.run(cmd,capture_output=True,text=True)
        save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr))
        assert not p.returncode,p.stderr
    return bindlib(C.CDLL(str(so.resolve())))


def reference(c,stages,out):
    lib=build(out/'inventory');serial=live.fixups.main.image.vr.pl.serial
    def run(ctx):
        previous=ctx['allocation_result'];state=ctx['allocation_state'];B=live.fixups.base(c)
        assert previous.returned and not previous.status and previous.stop==B+0x88d20
        r=Result();s=State()
        groups=[ctx[k]for k in ('helper_accesses','helper_translated','helper_events',
            'helper_errors','helper_strict','helper_calls')]
        start=[len(group)for group in groups]
        lib.vm_sptm_boot_layout_inventory_state_at_reference(C.byref(ctx['helper_bus']),B,
            B+0x88d20,C.byref(state),8,ctx['helper_invoke'],None,C.byref(r),C.byref(s))
        if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
        data=dict(scope='layout-inventory',result=serial(r),final_state=serial(s),
            entry_state=serial(state),overlays=ctx['reader'].state()['overlays'],
            standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
        for key,group,j in zip(('accesses','translated_accesses','architecture_events',
            'errors','strict','calls'),groups,start):data[key]=group[j:]
        return copy.deepcopy(data)
    return first.reference(c,stages,out,continuation=run)


def composed(data):
    parent=first.composed(data);last=parent['continuation'];assert last['scope']=='layout-inventory'
    own=copy.deepcopy(last)
    for key in ('accesses','translated_accesses','architecture_events','errors','strict','calls'):
        own[key]=parent[key]+last[key]
    return own


def compare(c,t,g,out):
    own=composed(g);r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
    for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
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
    if t['status']or r['returned']or r['stop']!=live.fixups.base(c)+0x88f14:errors.append('inventory boundary')
    if (r['allocation_calls'],r['freelist_nodes'],r['cleared_records'])!=(3,254,10):errors.append('inventory products')
    row=dict(status='FAIL'if errors else'PASS_LAYOUT_INVENTORY',errors=errors,
        new_original_words=t['newly_executed_words'],total_original_scope_words=t['instructions'],
        reused_original_current_scope_words=t['reused_current_scope_words'],ordered_accesses=len(t['accesses']),
        PAuth_events=sum(e['kind']in(16,17,18,19)for e in t['architecture_events']),
        DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),
        all_mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),
        stop=hex(r['stop']),known_mask=hex(s['known_mask']),
        products={k:hex(r[k])for k in ('sparse','root','second_root','pool2_begin','pool2_end')},
        allocation_calls=r['allocation_calls'],freelist_nodes=r['freelist_nodes'],cleared_records=r['cleared_records'],
        same_live_layout_recipient=True,outer_layout_frame_active=True,
        target_RAM_or_CPU_imported_into_C=False,old_passed_guest_words_reexecuted=0,
        native_boot_admission=False,actual_main_caller_continuity=False)
    save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f))
    save(out/'checks.json',row);return row


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Q/'sptm-layout-inventory')
    p.add_argument('--source',type=Path,default=SOURCE)
    p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed result junction required'
    c,stages,parent,checkpoint=context(out,a.source);ip=out/'input.json.gz'
    if not ip.exists():compressed(ip,c)
    assert load(ip)==c,'changed raw inputs require a fresh result directory'
    tp=out/'target.json.gz'
    if not tp.exists():
        failed=sorted(out.glob('harness-failure-*.json.gz'))
        if failed:
            checkpoint=load(failed[-1]);checkpoint['status']=1
        compressed(tp,first.workspace.original(c,parent,out,resume=checkpoint))
    t=load(tp);print(dict(new_words=t['newly_executed_words'],scope_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
    if not cp.exists():compressed(cp,reference(c,stages,co))
    result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True)
    assert not result['errors'],result


if __name__=='__main__':main()
