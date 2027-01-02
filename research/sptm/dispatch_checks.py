"""New real request-dispatch/PAC path to the established bit14 publisher."""
import argparse
import copy
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import struct
import traceback
if __package__:
    from . import adapter, caller_after_owner as caller, dispatch, startup, event5
    from .caller_checks import prepare_owner_return
    from .owner_pac_checks import lab_config
else:
    import adapter, caller_after_owner as caller, dispatch, startup, event5
    from caller_checks import prepare_owner_return
    from owner_pac_checks import lab_config
B=dispatch.B


def source_binding(api):
    payload=api.artifact_root/'firmware/sptm.t8132.release.im4p.payload'
    with payload.open('rb') as f:
        header=struct.unpack('<8I',f.read(32));commands=f.read(header[5]);cursor=0;segments=[]
        for _ in range(header[4]):
            cmd,size=struct.unpack_from('<II',commands,cursor)
            if cmd==25:
                row=struct.unpack_from('<II16sQQQQIIII',commands,cursor)
                segments.append((row[3],row[5],row[6]))
            cursor+=size
        def read(va,n):
            start,offset,_=next(s for s in segments if s[0]<=va and va+n<=s[0]+s[2])
            f.seek(offset+va-start);data=f.read(n);assert len(data)==n;return data
        raw=int.from_bytes(read(dispatch.SLOT,8),'little')
        assert raw==dispatch.RAW_FIXUP and raw>>63==1 and (raw>>62)&1==0
        assert min(s[0] for s in segments)+(raw&0xffffffff)==dispatch.ENTRY
        assert ((raw>>49)&3,(raw>>48)&1,(raw>>32)&0xffff)==(0,0,0)
        offset=struct.unpack('<i',read(B+0x8f1b8+4,4))[0]
        assert B+0x8f008+offset==B+0x8f064
        for pc,(word,_) in dispatch.dispatch_words.WORDS.items():
            assert read(B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    return dict(slot=hex(dispatch.SLOT),raw=hex(raw),target=hex(dispatch.ENTRY),key='APIA',diversity=0,
        addrDiv=0,request=hex(dispatch.REQUEST),category=1,index=1,jump_target=hex(B+0x8f064),
        target_word_count=len(dispatch.dispatch_words.WORDS))


def run(api,out):
    binding=source_binding(api)
    p=prepare_owner_return(api);s=p.state;r=p.route
    s.update(pstate_sp=0,active_sp_bank='SP_EL0',sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,world_bank=p.context['bank'],
        pstate_sp=0,sp_banks={'SP_EL0':s['sp'],'SP_EL1':B+0xc9000})
    caller.resume_60324(r,p.token,stop_before_event_arguments=True)
    assert s['pc']==B+0x602b0
    checkpoint=copy.deepcopy(s)
    # Reuse the already recorded explicit region/metadata/PTE inputs; no old
    # startup case runs. The target publisher is invoked by the new real decoder.
    prior=Path(__file__).resolve().parents[2]/'runs/sptm-startup/20261209T224652.422515Z/checks.json'
    inputs=json.loads(prior.read_text())['experimental_memory_inputs']
    for row in inputs:p.memory.write(0,int(row['address'],16),int(row['value'],16).to_bytes(row['width'],'little'))
    entry=copy.deepcopy(p.finite.entries[0]);entry.update(id='dispatch-xs0-leaf',valid=True)
    p.finite.entries.append(entry)
    for access in p.finite.accesses:access['complete']=True
    key_b=lab_config();key_a=dict(key_b,key_name='APIA',enia=True);del key_a['enib']
    key_a['key_lo']^=0x1111111111111111;key_a['key_hi']^=0x2222222222222222
    signed=event5.qarma.sign_canonical48(dispatch.ENTRY,0,key_a['key_lo'],key_a['key_hi'],
        algorithm=key_a['algorithm'],version=key_a['version'])
    assert p.backing.integer(dispatch.SLOT)==dispatch.ENTRY
    p.memory.write(0,dispatch.SLOT,signed.to_bytes(8,'little'))
    publication=p.domain._record('experimental-loader-input','explicit-auth-fixup-publication',None,
        dispatch.SLOT,8,raw_fixup=binding['raw'],signed_pointer=signed,target=dispatch.ENTRY,
        diversity=0,addrDiv=0,key_name='APIA',target_loader_executed=False)
    arch=dispatch.DispatchArch(r.a,p.bank_arch,p.memory,s,key_b=key_b,key_a=None,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=r.a,first_avail_range=(0x200000,0x218000),scope_inventory=dict(
            complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete',other_async_operations=[]))
    r.a=arch;arch.begin(s['pc'],p.token)
    # Explicit request entry and its actual caller continuation. X11/target/
    # callback arguments/DAIF are subsequently produced by target instructions.
    s['x'][0]=dispatch.REQUEST;s['x'][30]=checkpoint['pc'];s['pc']=B+0x8efc8
    stopped=p.stop(lambda:dispatch.run(r,p.token,return_pc=checkpoint['pc']))
    assert stopped==dict(pc=hex(B+0x60320),reason='NEED_EXPLICIT_EVENT5_APIA_CONTEXT'),stopped
    assert s['x'][11]==signed and s['x'][:8]==[p.backing.integer(B+0xb8448+i*8) for i in range(8)]
    assert s['sp']==checkpoint['sp']-16 and s['x'][29]==s['sp']
    assert p.backing.integer(B+0xa53f8)==0x100 and s['daif']==0x3c0
    pre_auth=copy.deepcopy(s)
    # Wrong effective APIA refuses the already selected real table target.
    arch.key_a=dict(key_a,key_lo=key_a['key_lo']^1)
    bad=p.stop(lambda:startup.execute(r,p.token,0x60320,return_pc=checkpoint['pc']))
    assert bad==dict(pc=hex(B+0x60320),reason='UNSUPPORTED_DISPATCH_BLRAAZ_AUTH_FAILURE'),bad
    assert s==pre_auth and p.backing.integer(B+0xa53f8)==0x100
    arch.key_a=key_a
    result=startup.execute(r,p.token,0x60320,return_pc=checkpoint['pc'])
    assert result==dict(status='RETURNED',pc=checkpoint['pc'])
    assert s['sp']==checkpoint['sp'] and s['x'][29]==checkpoint['x'][29]
    assert s['sp']==p.bank_arch.stack_context['sp_banks'][s['active_sp_bank']]
    assert p.backing.integer(B+0xa53f8)==0x4100
    frame=p.backing.integer(B+0x594e0);assert p.backing.integer(frame+2,1)==5
    ptes=[e for e in p.domain.events if e['kind']=='write' and e['pc']==B+0x87820]
    assert len(ptes)==1 and int.from_bytes(bytes.fromhex(ptes[0]['value']),'little')==0x2000a3
    auth=[e for e in arch.events if e['kind']=='dispatch-callback-authenticated']
    assert len(auth)==1 and auth[0]['target']==dispatch.ENTRY and auth[0]['modifier']==0
    assert any(e['kind']=='read' and e['pc']==B+0x8f0bc and e['address']==dispatch.SLOT for e in p.domain.events)
    for function in (0x8efc8,0x602cc,0x76300):
        assert any(e['kind']=='startup-pac-authenticated' and e['entry']==B+function for e in arch.events)
    returned_frame=copy.deepcopy(s)
    # Continue the actual next argument producer; first_avail remains a
    # separate typed entry requirement, rather than converting callback output.
    next_boundary=caller.resume_602b0(r,p.token)
    assert next_boundary['pc']==B+0x8e918
    signed_action=event5.qarma.sign_canonical48(event5.ACTION,0xd7e1,key_a['key_lo'],key_a['key_hi'],
        algorithm=key_a['algorithm'],version=key_a['version'])
    p.memory.write(0,event5.SLOT,signed_action.to_bytes(8,'little'))
    p.domain._record('experimental-loader-input','explicit-auth-fixup-publication',None,event5.SLOT,8,
        raw_fixup=hex(event5.RAW_FIXUP),signed_pointer=signed_action,target=event5.ACTION,
        diversity=0xd7e1,addrDiv=0,key_name='APIA',target_loader_executed=False)
    final=p.stop(lambda:event5.run_8e918(r,p.token))
    assert final==dict(pc=hex(B+0x75cc8),reason='NEED_EXPLICIT_PHYSICAL_FIRST_AVAIL_PARAMETER'),final
    assert s['x'][0]==returned_frame['x'][0]
    result=dict(result='PASS',new_cases=3,uid=os.getuid(),gid=os.getgid(),binding=binding,
        missing_apia_stop=stopped,bad_key_stop=bad,returned_to=hex(checkpoint['pc']),
        next_boundary=final,returned_x0=hex(returned_frame['x'][0]),
        loader_input=publication,reused_memory_inputs=str(prior),
        reduced_inputs=['no host selection of76300 target','actual602cc saved-CPU argument loads',
            'actualDAIF selection','real BLRAAZ APIA authentication','real callback/caller return restoration'],
        explicit_inputs='request selector, current-world banks/keys, authenticated loader fixup, region/PTE/TLB prestate',
        architecture_events=arch.events,ordered_events=p.domain.events,
        frame=dict(pc=hex(s['pc']),sp=hex(s['sp']),x=s['x'],daif=s['daif'],nzcv=s['nzcv']))
    (out/'checks.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=3,callback=hex(dispatch.ENTRY),
        returned_to=result['returned_to'],next_boundary=final,output=str(out))))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root');args=parser.parse_args()
    api=adapter.load_artifacts(args.artifact_root)
    out=Path(__file__).resolve().parents[2]/'runs/sptm-dispatch'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try:run(api,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
if __name__=='__main__':main()
