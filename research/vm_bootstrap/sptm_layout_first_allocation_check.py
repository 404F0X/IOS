"""Continue the live layout frame through its first genuine boot allocation.

The original resumes its own saved workspace boundary.  Independent C runs
the raw layout producer and consumes its own metadata on the same live bus.
"""
from __future__ import annotations
import argparse,copy,ctypes as C
from pathlib import Path
import sptm_boot_layout_workspace_relocated_check as workspace
import sptm_boot_allocate_relocated_check as allocate
from vnode_reference_check import U,load,save,compressed

live=workspace.live
Q=live.Q
SOURCE=Q/'sptm-boot-layout-workspace-relocated/full-ram'


def context(out,source_dir=SOURCE):
    items=load(source_dir/'inputs.json.gz')
    for raw in items:
        base=live.fixups.base(raw)
        pool0_index=((base+0x20000-raw['fields']['virt_base'])&live.M)>>14
        if pool0_index>=(raw['helper_abi']['x']['3']>>14):continue
        path=source_dir/raw['name']/'target.json.gz'
        if not path.is_file():continue
        checkpoint=load(path)
        if checkpoint['status']==0 and checkpoint['stop']==live.fixups.base(raw)+0x88d1c:
            break
    else:raise AssertionError('successful workspace with metadata covering the resident SPTM image required')
    c=copy.deepcopy(raw);base=live.fixups.base(c)
    c['helper_abi']['ret']=base+0x88d20
    c['helper_ranges']+=[[0x87334,0x877a8],[0x6b9e0,0x6bb28],[0x6dcbc,0x6dcd8],[0x88d1c,0x88d20]]
    c['first_allocation_scope']='same live88770 function-ABI recipient; actual BL88D1C, no native-main admission'
    c['first_allocation_page_index']=pool0_index
    words,decoded,source=workspace.bind(c)
    callsite=base+0x88d1c;op,args=decoded[callsite]
    assert op=='bl'and int(args.removeprefix('#'),0)==base+0x87334
    save(out/'source.json',source)
    stages,parent=live.boot.replay_prefix(c,out)
    save(out/'parent-checkpoint.json',dict(source=str(path),instructions=checkpoint['instructions'],
        stop=checkpoint['stop'],old_guest_words_reexecuted=0,
        changed_inputs=['bound allocator/callsite words','later stop boundary'],
        raw_caller_and_storage_unchanged=True,target_state_imported_into_C=False,
        callsite=callsite,call_word=words[callsite].hex(),callee=base+0x87334))
    return c,stages,parent,checkpoint


def original(c,parent,checkpoint,out):
    resume=copy.deepcopy(checkpoint)
    # Successful boundary: resume before the BL, with precisely its own CPU.
    resume['strict_before_frame']=copy.deepcopy(resume['frame'])
    return workspace.original(c,parent,out,resume=resume)


def reference(c,stages,out,*,continuation=None):
    lib=workspace.build(out/'workspace');alloclib=allocate.build(out/'allocator')
    serial=live.fixups.main.image.vr.pl.serial
    def run(ctx):
        result=ctx['workspace_result'];state=ctx['workspace_state'];base=live.fixups.base(c)
        assert not result.status and result.stop==base+0x88d1c and state.sp_known
        consumed=7|sum(1<<n for n in range(19,30))
        assert state.known_mask&consumed==consumed,hex(state.known_mask)
        assert list(state.x[:3])==[2,1,0]
        # This is exactly the bound BL's architectural LR write.  No state
        # from the original, or from another C recipient, enters this call.
        x=(U*31)(*state.x);x[30]=base+0x88d20
        r=allocate.Result();s=allocate.State()
        rows=ctx['helper_accesses'];paths=ctx['helper_translated'];events=ctx['helper_events']
        errors=ctx['helper_errors'];strict=ctx['helper_strict'];calls=ctx['helper_calls']
        start=[len(v)for v in(rows,paths,events,errors,strict,calls)]
        alloclib.vm_sptm_boot_allocate_state_at_reference(C.byref(ctx['helper_bus']),base,
            base+0x87334,x,state.sp,base+0x88d20,8,ctx['helper_invoke'],None,C.byref(r),C.byref(s))
        if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
        data=copy.deepcopy(dict(scope='layout-first-allocation',result=serial(r),final_state=serial(s),
            entry_state=serial(state),accesses=rows[start[0]:],translated_accesses=paths[start[1]:],
            architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],
            overlays=ctx['reader'].state()['overlays'],
            standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()}))
        if continuation is not None:
            data['continuation']=continuation(dict(ctx,allocation_result=r,allocation_state=s))
        return data
    return workspace.reference(lib,c,stages,out,continuation=run)


def composed(data):
    if isinstance(data,dict)and 'workspace_state'in data:
        raise AssertionError('live ctypes state must be serialized before saving')
    def find(node):
        if isinstance(node,dict):
            child=node.get('continuation')
            if isinstance(child,dict)and child.get('scope')=='layout-first-allocation':return node,child
            for value in node.values():
                result=find(value)
                if result:return result
        return None
    pair=find(data);assert pair is not None,'missing live allocator continuation'
    parent,last=pair;own=copy.deepcopy(last)
    for key in('accesses','translated_accesses','architecture_events','errors','strict','calls'):
        own[key]=parent[key]+last[key]
    return own


def compare(c,t,g,out):
    own=composed(g);r=own['result'];s=own['final_state'];errors=list(own['errors']);difference={}
    for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
        if t[key]!=own[key]:
            errors.append(key)
            a,b=t[key],own[key]
            if isinstance(a,list)and key!='overlays':
                j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)))
                difference[key]=dict(index=j,original=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
            else:difference[key]='different'
    if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):errors.append('strict/stop')
    if t['pending']or own['calls']:errors.append('unexpected callee dependency')
    f=t['strict_before_frame']if t['status']in(1,2)else t['frame']
    wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
    if wrong:errors.append('known GPR '+str(wrong))
    if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
    if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
    if t['status']or not r['returned']or r['stop']!=live.fixups.base(c)+0x88d20:errors.append('first allocation did not return')
    result=dict(status='FAIL'if errors else'PASS_LAYOUT_FIRST_ALLOCATION',errors=errors,
        total_original_scope_words=t['instructions'],new_original_words=t['newly_executed_words'],
        reused_original_current_scope_words=t['reused_current_scope_words'],ordered_accesses=len(t['accesses']),
        architecture_events=len(t['architecture_events']),
        PAuth_events=sum(e['kind']in(16,17,18,19)for e in t['architecture_events']),
        DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),
        all_mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),
        physical=hex(r['physical']),stop=hex(r['stop']),known_mask=hex(s['known_mask']),
        page_index=c['first_allocation_page_index'],
        same_live_layout_recipient=True,target_RAM_or_CPU_imported_into_C=False,
        guest_words_reexecuted=0,native_boot_admission=False,actual_main_caller_continuity=False)
    save(out/'difference.json',dict(errors=errors,difference=difference,wrong_GPRs=wrong,final_state=s,original_frame=f))
    save(out/'checks.json',result);return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Q/'sptm-layout-first-allocation')
    p.add_argument('--source',type=Path,default=SOURCE)
    p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
    c,stages,parent,checkpoint=context(out,a.source)
    ip=out/'input.json.gz'
    if not ip.exists():compressed(ip,c)
    assert load(ip)==c,'new raw input requires a fresh output directory'
    tp=out/'target.json.gz'
    if not tp.exists():compressed(tp,original(c,parent,checkpoint,out))
    t=load(tp);print(dict(new_words=t['newly_executed_words'],scope_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
    if not cp.exists():compressed(cp,reference(c,stages,co))
    result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True)
    assert not result['errors'],result


if __name__=='__main__':main()
