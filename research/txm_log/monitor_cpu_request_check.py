"""Compare the actual first registration call from the integrated AP frame."""
import ctypes as C
import tempfile
from cold_check import write
from monitor_session import (Account,BootRecipient,CurrentFields,Firmware,Return,VM,arm_timer,
                             arm_matrix,cpu_request,compile_session,execute,summary,cold_seed)
import monitor_cpu_request_target as target


def compare(result,processor,ref):
    strict=processor.mode=='strict'
    pending=cpu_request.THREAD if strict else cpu_request.STATUS
    assert not processor.errors and result.status==1 and result.entry.status==3
    assert result.entry.stop==pending and not result.entry.request_ready
    assert result.entry.request==ref['request'] and result.entry.physical==ref['physical']
    assert (result.row,result.logical)==(ref['row'],ref['logical'])
    before=ref['thread'] if strict else ref
    assert result.sp==before['sp'] and result.fp==before['fp']
    assert result.count==result.entry.writes==6
    for i,slot in enumerate(result.spills):
        assert (slot.pc,slot.address,slot.value)==ref['stack'][i],('spill mismatch',i)
    expected=ref['operations'][:2]+[(pending,False)] if strict else ref['operations']
    assert processor.events==expected and result.entry.actions==len(expected)-1
    return dict(**result.summary(),ordered_spills_equal=6,frame_equal=True,
                instructions=ref['strict_added'] if strict else ref['added'])


def run():
    inputs=arm_matrix.Input.profile('15')
    kernel,ref=target.original(inputs)
    print('ORIGINAL_CPU_REQUEST',ref['prefix'],ref['added'],flush=True)
    processor=cpu_request.Processor('software',kernel)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        ap,fw,tail=BootRecipient(),Firmware(),Return()
        fields,vm,account=CurrentFields(),VM.software_abi(),Account()
        state,*_=execute(fn,'handoff',tail=tail,ap=ap,firmware=fw,current_fields=fields,
                         vm=vm,account=account,capture_state=True,cpu_seed=cold_seed(),project_rows=True,
                         timer=arm_timer.Input.profile('software'),matrix=inputs,processor=processor)
        assert not state.failed and state.attempted&536870912,hex(state.failed)
        assert state.registration.first.registration_pending
        assert state.request.entry.physical==state.registration.first.physical
        assert state.request.sp+48==state.registration.sp
        observed=compare(state.request,processor,ref)
        assert summary('handoff',state,tail,fw,ap,fields,vm,account)['xnu_cpu_request']==state.request.summary()
        other=cpu_request.Processor('strict',kernel)
        strict=cpu_request.Result()
        assert fn.request(C.byref(state.registration),other.action,None,C.byref(strict))==1
        boundary=compare(strict,other,ref)
    return dict(status='PASS_AP_CPU_REQUEST_PREFIX',native_boot=False,registration_completed=False,
                source='J717AP projection, software timer and AMXIDR 0xf, Unicorn MAX',
                continuous_original_words=ref['words'],pre_call_words=ref['prefix'],
                caller_registers_equal=True,strict=boundary,software=observed)


if __name__=='__main__':
    report=run()
    target.DEST.mkdir(parents=True,exist_ok=True)
    write(target.DEST/'compact.json',report)
    print(report['status'],report['continuous_original_words'],report['software'],flush=True)
