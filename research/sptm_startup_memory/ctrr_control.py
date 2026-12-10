"""Explicit pinned-m1n1 ACC protection-bank projection for real75300 reads.

Native M4 input remains absent by default.  The LAB component initializes the
six relevant shadow controls using sprr_init_cpu and resolves cluster address
reads through m1n1's documented aliases to the prior target76524 writes.
This projects protection slots only; it does not reset other emulator banks.
"""
import copy
from .loader_layout import LoaderLayoutArch,PIN
from .counter_setup_words import WORDS
from .mapped_view import B

ENTRY=B+0x75634
BOUNDARY=B+0x75760
GROUPS=('CTRR-C','CTRR-D','CTXR-A','CTXR-B','CTXR-C','CTXR-D')
PCS=(0x75634,0x7566c,0x7569c,0x756c8,0x756f4,0x75724)
SOURCE_REGISTERS=(('s3_0_c11_c0_0','s3_0_c11_c0_1'),('s3_0_c11_c0_2','s3_0_c11_c0_3'),
    ('s3_0_c11_c2_2','s3_0_c11_c2_3'),('s3_0_c11_c2_4','s3_0_c11_c2_5'),
    ('s3_0_c11_c2_6','s3_0_c11_c2_7'),('s3_0_c11_c3_0','s3_0_c11_c3_1'))
READ_SITES={B+pc+j*4:(i,j)for i,pc in enumerate(PCS)for j in range(3)}
READ_ORDER=tuple(READ_SITES)


def init_acc_controls():
    """Relevant shadow assignments, pinned hv_sprr.c sprr_init_cpu:195..205."""
    return [0x8000000000000001,0x8000000000000001,0xc000000000aa019a,
            0xc0000000009a02aa,0xc000000000aa026a,0xc000000000aa02a9]


class CTRRControlArch(LoaderLayoutArch):
    def __init__(self,*args,ctrr_control_context=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.ctrr_control_context=ctrr_control_context
        self.ctrr_control_state=None

    def _acc(self,pc):
        c=self._bound(pc);k=self.ctrr_control_context
        if k is None:self._stop(pc,'NEED_EXPLICIT_PINNED_M1N1_ACC_CONTROL_CONTEXT')
        expected=dict(complete=True,provenance='LAB',source_pin=PIN,
            semantics='pinned-m1n1-protection-register-projection',
            hardware_protection=False,world_bank=c['bank'],cpu_pointer=c['cpu_data_pointer'],
            source_control_producer='hv_sprr_init -> sprr_init_cpu',
            range_sources='same-instance actual76524 CTRR/CTXR writes',
            cluster_aliases='pinned-m1n1 VREG_MASKED_ALIAS; hardware aliasing unknown')
        if (k!=expected or not self.genter_done or self.genter_state['current']!='SPTM'or
            self.memory.backing.abi['ttbr_transition_executed']is not False):
            self._stop(pc,'NEED_BOUND_PINNED_M1N1_ACC_BANK_PROJECTION')
        if self.ctrr_control_state is None:
            if set(self.ctrr_registers)!={r for pair in SOURCE_REGISTERS for r in pair}:
                self._stop(pc,'NEED_PRIOR_TARGET_CTRR_RANGE_REGISTER_PRODUCERS')
            self.ctrr_control_state=dict(controls=init_acc_controls(),read_index=0,reads=[])
            self.memory.domain._record(self.memory.actor,'ctrr-control-source-init',pc,None,0,
                producer=k['source_control_producer'],source_pin=PIN,projection_only=True,
                other_register_banks_reset=False,device_register_observation=False)
        return self.ctrr_control_state

    def target_mrs(self,pc,word,register):
        if pc not in READ_SITES:return super().target_mrs(pc,word,register)
        self._bound(pc)
        if self.code_words.get(pc-B)!=(word,WORDS[pc-B][1])or not WORDS[pc-B][1].endswith(', '+register):
            self._stop(pc,'NEED_ORIGINAL_ACC_CONTROL_READ_WORD')
        q=self._acc(pc);index=q['read_index']
        if index>=len(READ_ORDER)or READ_ORDER[index]!=pc:
            self._stop(pc,'NEED_ORDERED_ACC_CONTROL_FUNCTION_READ')
        group,field=READ_SITES[pc]
        if field==0:
            value=q['controls'][group];source='sprr_init_cpu shadow initializer'
        else:
            source=SOURCE_REGISTERS[group][field-1]
            value=self.ctrr_registers[source]&~0xfff
        row=dict(pc=pc,word=word,register=register,group=GROUPS[group],field=field,value=value,source=source)
        self.memory.domain._record(self.memory.actor,'ctrr-control-source-read',pc,None,8,**{k:v for k,v in row.items()if k!='pc'})
        q['reads'].append(row);q['read_index']+=1
        return value


def install(p,old,context=None):
    arch=CTRRControlArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=old.counter_context,
        ctrr_context=old.ctrr_context,ctrr_control_context=copy.deepcopy(context))
    for name in ('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
        'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state',
        'counter_state','local_signers','ctrr_registers','loader_maintenance'):
        setattr(arch,name,getattr(old,name))
    p.route.a=arch;arch.token=p.token
    return arch


def lab_context(p):
    return dict(complete=True,provenance='LAB',source_pin=PIN,
        semantics='pinned-m1n1-protection-register-projection',hardware_protection=False,
        world_bank=p.context['bank'],cpu_pointer=p.context['cpu_data_pointer'],
        source_control_producer='hv_sprr_init -> sprr_init_cpu',
        range_sources='same-instance actual76524 CTRR/CTXR writes',
        cluster_aliases='pinned-m1n1 VREG_MASKED_ALIAS; hardware aliasing unknown')
