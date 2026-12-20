"""Compare the boot CPU's AMX and SME path against original KC instructions."""
import ctypes as C
import tempfile

from cold_check import write
from monitor_session import (Account,BootRecipient,CurrentFields,Firmware,Return,VM,arm_timer,
                             arm_matrix as matrix,compile_session,execute,summary,cold_seed)
import monitor_matrix_target as target


def compare(own,ref):
    assert (own.stop,own.sp,bool(own.returned))==(ref['stop'],ref['sp'],ref['returned']),(
        hex(own.stop),hex(ref['stop']),own.sp,ref['sp'])
    assert bool(own.completed)==(ref['stop']==target.STOP)
    actions=[(a.pc,a.value,a.word,bool(a.accepted)) for a in own.actions[:own.action_count]]
    assert actions==ref['actions'],('matrix operations',actions,ref['actions'])
    if own.status==1: assert not actions[-1][3] and actions[-1][2]==own.missing
    assert [own.amx_level,own.amx_second]==ref['pair']
    assert own.sme_field==ref['sme'] and own.enable_sme==ref['enable']
    fields=[]
    if own.amx_published:
        fields.extend([(target.BASE+0x815e390,'w',target.LEVEL,4,own.amx_level),
                       (target.BASE+0x815e398,'w',target.SECOND,4,own.amx_second)])
    if own.returned:
        fields.append((target.BASE+0x814f870,'r',target.timer.BOOT_POINTER,8,own.boot))
        if own.option_present:
            writes=[f for f in ref['fields'] if f[1]=='w' and f[2]==target.ENABLE]
            assert len(writes)==1 and writes[0][3:]==(1,own.enable_sme)
            fields+=writes
        fields.append((target.BASE+0x814f898,'r',target.ENABLE,1,own.enable_sme))
    if own.sme_published:
        fields.append((target.BASE+0x814f8ac,'w',target.SME,4,own.sme_field))
    assert fields==ref['fields'],('matrix globals',fields,ref['fields'])
    return dict(words=ref['added'],actions_equal=len(actions),fields_equal=len(fields),**own.summary())


def cases():
    # These are deliberate software feature inputs. None is a measured
    # AMXIDR or an inference from the iPad product identifier.
    yield 'missing-id',matrix.Input(),None,target.STOP,1
    for bits in (1,2,4,8,16,31,0x10001):
        x=matrix.Input.profile(hex(bits))
        x.mpidr=0x80000107
        x.actlr=0x5a5affff
        yield 'mask-'+hex(bits),x,None,target.STOP,0
    for name,bits,goal in (('no-version',0,target.ABSENT),('unknown',0x21,target.UNKNOWN)):
        yield name,matrix.Input.profile(hex(bits)),None,goal,2
    for name,bit in (('mpidr',matrix.MPIDR),('vendor',matrix.APPLE_WRITES),
                     ('actlr',matrix.ACTLR),('pfr1',matrix.PFR1),
                     ('cpacr',matrix.CPACR),('sme-write',matrix.SME_WRITES)):
        x=matrix.Input.profile('3')
        x.supplied&=~bit
        x.pfr1=2<<24
        yield 'missing-'+name,x,None,target.STOP,1
    x=matrix.Input.profile('16')
    x.supplied&=~(matrix.PFR1|matrix.MPIDR)
    yield 'disabled',x,b'enable_sme=0',target.STOP,0
    yield 'byte-narrowing',x,b'enable_sme=256',target.STOP,0
    x=matrix.Input.profile('7')
    x.supplied|=matrix.SME_WRITES
    x.pfr1=(1<<40)|(2<<24)|1
    x.cpacr=0xaaffffff
    yield 'sme-writes',x,b'enable_sme=1',target.STOP,0


def run():
    inputs=matrix.Input.profile('15')
    primary,kernel,code=target.original(inputs)
    print('ORIGINAL_MATRIX',primary['prefix'],primary['added'],primary['pair'],flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        ap,fw,tail=BootRecipient(),Firmware(),Return()
        fields,vm,account=CurrentFields(),VM.software_abi(),Account()
        state,*_=execute(fn,'handoff',tail=tail,ap=ap,firmware=fw,current_fields=fields,
                         vm=vm,account=account,capture_state=True,cpu_seed=cold_seed(),project_rows=True,
                         timer=arm_timer.Input.profile('software'),matrix=inputs)
        assert not state.failed and state.attempted&134217728 and state.timer.completed
        assert state.runtime_identity.timing.required_property==1
        assert primary['boot']==bytes(ap.boot) and state.matrix.completed
        assert summary('handoff',state,tail,fw,ap,fields,vm,account)['xnu_firmware_matrix']==state.matrix.summary()
        report=compare(state.matrix,primary)
        results={}
        for name,x,line,goal,status in cases():
            ref=target.control(kernel,code,primary['boot'],x,line=line,goal=goal)
            boot=BootRecipient.from_buffer_copy(ap)
            if line is not None: boot.boot[0x6c:0x46c]=line.ljust(1024,b'\0')
            assert ref['boot']==bytes(boot.boot)
            out=matrix.Result()
            rc=fn.matrix(C.byref(state.timer),C.byref(state.platform),C.byref(boot),C.byref(x),C.byref(out))
            assert rc==out.status==status,(name,rc)
            results[name]=compare(out,ref)
        assert results['mask-0x1f']['second_word']==4 and results['mask-0x1f']['software_amx_level']==5
        assert results['sme-writes']['actions_equal']==16 and results['sme-writes']['software_sme_field']==2
        assert not results['disabled']['sme_published'] and not results['missing-id']['amx_published']
    return dict(status='PASS_AP_ARM_INIT_MATRIX',native_boot=False,native_amxidr_known=False,
                source='J717AP projection, software AMXIDR 0xf, Unicorn MAX architectural reads',
                continuous_original_words=primary['words'],pre_matrix_words=primary['prefix'],
                continuous=report,controls=results)


if __name__=='__main__':
    report=run()
    target.OUT.mkdir(parents=True,exist_ok=True)
    write(target.OUT/'compact.json',report)
    print(report['status'],report['continuous_original_words'],report['continuous'],len(report['controls']))
