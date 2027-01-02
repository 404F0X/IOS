"""Compare WFE setup with the live KC, the saved handoff and public XNU."""
import ctypes as C
import json
import tempfile

from cold_check import write
from monitor_session import (Account,BootRecipient,CurrentFields,Firmware,Return,VM,
                             compile_session,execute,summary,arm_timer,cold_seed)
import monitor_wfe_public_check as public
import monitor_wfe_target as target


def match(own,reference):
    assert own.stop==reference['stop'] and own.sp==reference['sp']
    actions=[(a.pc,a.value,a.word,bool(a.accepted)) for a in own.actions[:own.action_count]]
    assert actions==reference['actions'],('timer actions',actions,reference['actions'])
    assert own.eventi==reference['eventi']
    expected=[]
    if own.published:
        expected=[(target.BASE+0x815d9e0,'r',target.BOOT_POINTER,8,own.boot),
                  (target.BASE+0x815da30,'r',target.CLOCK,8,own.choice.timebase),
                  (target.BASE+0x815da78,'w',target.EVENTI,4,own.eventi),
                  (target.BASE+0x814f844,'r',target.EVENTI,4,own.eventi)]
    assert expected==reference['fields']
    assert bool(own.completed)==(own.stop==target.STOP)
    if own.status==1: assert own.missing==actions[-1][2] and not actions[-1][3]
    return dict(words=reference['added'],field_accesses_equal=len(expected),
                actions_equal=len(actions),**own.summary())


def sources(fn,lib):
    count=0
    for line,hz in public.cases():
        choice=arm_timer.Choice()
        assert not fn.select(line,len(line)+1,hz,C.byref(choice))
        assert choice.index==public.compare(lib,line,hz),(count,choice.index)
        assert choice.rate==lib.public_wfe_events(line) and choice.ticks==hz//choice.rate
        count+=1
    return count


def run():
    primary,kernel,code=target.continuous()
    print('ORIGINAL_WFE',primary['prefix'],primary['added'],primary['eventi'],flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        lib=public.build(tmp)
        matched=sources(fn.timer,lib)
        ap,fw,tail=BootRecipient(),Firmware(),Return()
        fields,vm,account=CurrentFields(),VM.software_abi(),Account()
        state,*_=execute(fn,'handoff',tail=tail,ap=ap,firmware=fw,current_fields=fields,
                         vm=vm,account=account,capture_state=True,cpu_seed=cold_seed(),
                         project_rows=True,timer=arm_timer.Input.profile('software'))
        assert not state.failed and state.attempted&67108864,hex(state.failed)
        identity=state.template_identity
        assert primary['boot']==bytes(ap.boot) and primary['clock']==bytes(identity.clock)
        assert state.platform.boot==primary['boot_pointer'] and state.runtime_identity.timing.required_property==1
        own=state.timer
        report=match(own,primary)
        assert own.status==0 and own.eventi==4 and own.choice.ticks==24 and not own.choice.present
        assert public.compare(lib,bytes(ap.boot[0x6c:0x46c]).split(b'\0')[0],own.choice.timebase)==own.eventi
        assert summary('handoff',state,tail,fw,ap,fields,vm,account)['xnu_firmware_timer']==own.summary()
        cases={}
        # Only these isolated controls change a command, rate or register.
        for name,mode,line,hz,initial in (
            ('missing-vendor','strict',None,None,None),
            ('missing-counter','record',None,None,None),
            ('prior-bits','software',None,None,0x320),
            ('exact-power','software',b'wfe_events_sec=750000',None,0),
            ('non-power','software',b'wfe_events_sec=720000',None,0),
            ('clamp-low','software',b'wfe_events_sec=0',None,0),
            ('clamp-high','software',b'wfe_events_sec=4294967296',None,0),
            ('zero-ticks','software',None,0,0)):
            ref=target.control(kernel,code,primary,mode,line=line,hz=hz,initial=initial,invalid=hz==0)
            boot=BootRecipient.from_buffer_copy(ap)
            image=type(identity).from_buffer_copy(identity)
            if line is not None: boot.boot[0x6c:0x46c]=line.ljust(1024,b'\0')
            if hz is not None: image.clock[0x48:0x50]=hz.to_bytes(8,'little')
            assert ref['boot']==bytes(boot.boot) and ref['clock']==bytes(image.clock)
            inp=arm_timer.Input.profile(mode)
            if initial is not None: inp.cntkctl=initial
            result=arm_timer.Result()
            rc=fn.timer(C.byref(state.platform),C.byref(boot),C.byref(image),C.byref(inp),C.byref(result))
            assert rc==result.status==(2 if hz==0 else 0 if mode=='software' else 1)
            cases[name]=match(result,ref)
            if line is not None: assert result.eventi==public.compare(lib,line,result.choice.timebase)
        assert cases['prior-bits']['software_cntkctl_after']=='0x36f'
        assert cases['zero-ticks']['arm64_eventi']==0xfffffffe
        assert cases['missing-counter']['required_or_mask']=='0x4f'
        assert not cases['missing-vendor']['index_published']
    return dict(status='PASS_AP_ARM_INIT_WFE',native_boot=False,native_counter_known=False,
                source='J717AP template projection, software Apple register recorder, Unicorn CNTKCTL_EL1',
                continuous_original_words=primary['words'],pre_timer_words=primary['prefix'],
                public_c_and_model_cases=matched,continuous=report,controls=cases)


if __name__=='__main__':
    report=run()
    target.OUT.mkdir(parents=True,exist_ok=True)
    write(target.OUT/'compact.json',report)
    print(report['status'],report['continuous_original_words'],report['public_c_and_model_cases'],
          json.dumps(report['continuous']),len(report['controls']),flush=True)
