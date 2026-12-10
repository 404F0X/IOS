"""New real bit14 publisher and matched-page permission path."""
import argparse
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import traceback
if __package__:
    from . import adapter, startup, event5, caller_after_owner as caller
    from .caller_checks import prepare_owner_return
    from .owner_pac_checks import lab_config
else:
    import adapter, startup, event5, caller_after_owner as caller
    from caller_checks import prepare_owner_return
    from owner_pac_checks import lab_config
B=event5.B


def run(api, out):
    p=prepare_owner_return(api);s=p.state;r=p.route
    s.update(pstate_sp=0,active_sp_bank='SP_EL0',sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,world_bank=p.context['bank'],
        pstate_sp=0,sp_banks={'SP_EL0':s['sp'],'SP_EL1':B+0xc9000})
    key_b=lab_config();key_a=dict(key_b,key_name='APIA',enia=True);del key_a['enib']
    key_a['key_lo']^=0x1111111111111111;key_a['key_hi']^=0x2222222222222222
    arch=startup.StartupArch(r.a,p.bank_arch,p.memory,s,key_b=key_b,key_a=key_a,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=r.a,first_avail_range=(0x200000,0x218000),scope_inventory=dict(complete=True,
            ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete',other_async_operations=[]))
    r.a=arch;arch.begin(s['pc'],p.token)
    checkpoint=caller.resume_60324(r,p.token,stop_before_event_arguments=True)
    assert checkpoint['pc']==B+0x602b0
    publisher_sp=s['sp']
    inputs=[]
    def seed(address,value,width=8):
        p.memory.write(0,address,value.to_bytes(width,'little'))
        inputs.append(dict(address=hex(address),width=width,value=hex(value)))
    # Complete explicit experimental region inventory, not recovered boot DT.
    # Every table target/name is a real selected target string; its dynamic
    # range values are input. A page with matching old kind33 is mandatory.
    seed(B+0xa5410,2,4)
    for index,name,start in ((0,0x6971,0x200000),(1,0x6a60,0x204000)):
        row=B+0xa5418+index*40
        p.memory.write(0,row,bytes(40))
        for off,v,n in ((0,B+name,8),(0x10,start,8),
                        (0x18,start,8),(0x20,1,4)):
            seed(row+off,v,n)
    frame=p.backing.integer(B+0x594e0)
    seed(frame+2,33,1)
    seed(B+0xa5a58,1,4);seed(B+0xa5a60,0x200000);seed(B+0xa5a68,B+0xa8000);seed(B+0xa5a70,6,4)
    # Actual 87100 page walk: root physical214000, three 16K table levels.
    root=p.backing.integer(B+0x5bb30);assert root==0x214000
    tables=[(root,0x208000),(0x208000,0x20c000),(0x20c000,0x200000)]
    pte=None
    for level,(physical,next_physical) in enumerate(tables,1):
        shift=p.backing.integer(B+0xfc80+level*0x38+0x10)
        mask=p.backing.integer(B+0xfc80+level*0x38+0x18)
        slot=B+0xa8000+physical-0x200000+(((B+0xa8000)&mask)>>shift)*8
        seed(slot,next_physical|3|(0xfc if level==3 else 0))
        if level==3:pte=slot
    finite_entry=copy.deepcopy(p.finite.entries[0]);finite_entry.update(id='startup-new-leaf',valid=True)
    p.finite.entries.append(finite_entry)
    # Explicit scheduler completion input, before entering the new function.
    for access in p.finite.accesses:access['complete']=True
    old_xs1=next(a for a in p.finite.accesses if a['id']=='old-xs1')
    old_xs1['complete']=False
    p.domain._record('experiment-input','startup-prestate-installed',None,None,0,
        memory_inputs=inputs,finite_entry=finite_entry,prior_access_inventory=copy.deepcopy(p.finite.accesses))
    before_word=p.backing.integer(B+0xa53f8);before_pte=p.backing.integer(pte)
    assert before_word==0x100 and p.backing.integer(frame+2,1)==33
    # Explicit complete function-call boundary on this same live Frame. The
    # real startup callback table contains76300; its scheduler caller is not
    # synthesized. The continuation is the preserved caller checkpoint602b0,
    # before actual MOV/ADR event arguments overwrite caller-clobbered regs.
    s['x'][30]=B+0x602b0;s['pc']=B+0x76300
    try:
        pending=p.stop(lambda:startup.execute(r,p.token,0x76300,return_pc=B+0x602b0))
        assert pending==dict(pc=hex(B+0x87840),reason='NEED_STARTUP_OLD_ACCESS_COMPLETION'),pending
        assert p.backing.integer(frame+2,1)==5 and p.backing.integer(pte)!=before_pte
        assert p.backing.integer(B+0xa53f8)==0x100 and not any(e['kind']=='startup-ldsetl-release' for e in arch.events)
        assert p.finite.requests[-1]['status']=='issued-pending-old-accesses'
        old_xs1['complete']=True
        p.domain._record('explicit-scheduler-input','old-access-completed',None,None,0,access=old_xs1['id'])
        result=startup.execute(r,p.token,0x87840,return_pc=B+0x602b0)
    except BaseException:
        (out/'state-on-failure.json').write_text(json.dumps(dict(pc=hex(s['pc']),sp=hex(s['sp']),x=s['x'],
            shared=hex(p.backing.integer(B+0xa53f8)),pte=hex(p.backing.integer(pte)),
            events=p.domain.events,arch=arch.events),indent=2));raise
    assert result['status']=='RETURNED'
    assert p.backing.integer(frame+2,1)==5
    assert p.backing.integer(pte)!=before_pte
    assert p.backing.integer(B+0xa53f8)==before_word|0x4000
    assert s['sp']==publisher_sp
    publisher_events=[e for e in arch.events if e['kind']=='startup-ldsetl-release']
    assert len(publisher_events)==1 and publisher_events[0]['pc']==B+0x7633c
    assert publisher_events[0]['observed']==0x100
    # Resume actual caller stores/return/SPSel/event5; use its real x0=5 setup.
    caller.resume_602b0(r,p.token)
    signed=event5.qarma.sign_canonical48(event5.ACTION,0xd7e1,key_a['key_lo'],key_a['key_hi'],
        algorithm=key_a['algorithm'],version=key_a['version'])
    p.memory.write(0,event5.SLOT,signed.to_bytes(8,'little'))
    final=p.stop(lambda:event5.run_8e918(r,p.token))
    assert final==dict(pc=hex(B+0x75cc8),reason='NEED_EXPLICIT_PHYSICAL_FIRST_AVAIL_PARAMETER'),final
    va_result=s['x'][0];assert va_result==B+0xa8000
    # Independent complete callee-entry experiment: an explicit physical
    # first_avail parameter, never an implicit conversion of the preceding VA.
    s['x'][0]=0x204000
    physical_final=p.stop(lambda:event5.entry_75cc8(r,p.token))
    assert physical_final==dict(pc=hex(B+0x947d4),reason='NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4'),physical_final
    assert s['x'][0]==B+0xcbaa
    assert p.backing.integer(B+0xa51a8)==0x204000
    writes=[e for e in p.domain.events if e['kind']=='write' and e['pc']==B+0x87820]
    assert writes and int.from_bytes(bytes.fromhex(writes[-1]['value']),'little')==p.backing.integer(pte), (writes,hex(pte),hex(p.backing.integer(pte)),final)
    assert any(e['kind']=='startup-ldsetl-release' and e['pc']==B+0x75cf0 for e in arch.events)
    assert p.backing.integer(B+0xa53f8)==0xc100
    output=dict(result='PASS',new_cases=3,uid=os.getuid(),gid=os.getgid(),publisher=result,pending_stop=pending,
        owner_path_stop=final,owner_returned_va=hex(va_result),physical_first_avail_input='0x204000',
        final_stop=physical_final,matched_metadata=dict(address=hex(frame+2),before=33,after=5),
        pte=dict(address=hex(pte),before=hex(before_pte),after=hex(p.backing.integer(pte))),
        shared_before=hex(before_word),shared_after=hex(p.backing.integer(B+0xa53f8)),
        experimental_memory_inputs=inputs,architecture_events=arch.events,ordered_events=p.domain.events,
        frame=dict(pc=hex(s['pc']),sp=hex(s['sp']),x=s['x'],nzcv=s['nzcv']),
        entry_boundary='explicit startup callback function entry; scheduler caller remains unknown; same Frame/backing/domain',
        inputs='EL1 guarded/QARMA5 lab keys; complete experimental regions, matching kind33 metadata, finite PTE/TLB/access inventory')
    (out/'checks.json').write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=3,pending_stop=pending,owner_path_stop=final,final_stop=physical_final,pte=output['pte'],output=str(out))))


def main():
    p=argparse.ArgumentParser();p.add_argument('--artifact-root');a=p.parse_args()
    api=adapter.load_artifacts(a.artifact_root)
    out=Path(__file__).resolve().parents[2]/'runs/sptm-startup'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try:run(api,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
if __name__=='__main__':main()
