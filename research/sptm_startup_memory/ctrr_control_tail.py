"""Real75760 suffix under a finite pinned-m1n1 storage-only LAB contract.

The unnamed S3_6_C15_C8_5 VREG and PMCR1_GL1 have distinct shadow
slots in the pinned emulator.  No counter, permission or native M4 effect is
inferred.  Only the five original MSRs and one ISB below are admitted.
"""
import copy
from .ctrr_control import CTRRControlArch,B,PIN

ENTRY=B+0x75760
RETURN=B+0x74fac
SITES={
    ENTRY:(0xd51ef8a8,'s3_6_c15_c8_5','raw_s3_6_c15_c8_5'),
    B+0x75764:(0xd519f848,'s3_1_c15_c8_2','pmcr1_gl1'),
    B+0x6b8b8:(0xd51ef822,'s3_6_c15_c8_1','gxf_enter_el1'),
    B+0x6b8c4:(0xd51efa42,'s3_6_c15_c10_2','sptm_vbar_gl1'),
    B+0x6b8dc:(0xd51ef140,'s3_6_c15_c1_2','active_mmu_gxf_config'),
}
ORDER=tuple(SITES)
ISB=B+0x6b8c8


def lab_context(p):
    return dict(complete=True,provenance='LAB',source_pin=PIN,
        semantics='pinned-m1n1-enumerated-shadow-and-GXF-storage-only',
        hardware_counter_permission_world_effects=False,world='SPTM',
        world_bank=p.context['bank'],cpu_pointer=p.context['cpu_data_pointer'],
        unknown_old_shadow_slots='overwritten-without-read',
        maintenance='same-completed-domain-immutable-code-ISB-epoch')


class CTRRControlTailArch(CTRRControlArch):
    def __init__(self,*args,ctrr_control_tail_context=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.ctrr_control_tail_context=ctrr_control_tail_context
        self.ctrr_control_tail_state=None

    def _tail(self,pc):
        c=self._bound(pc);k=self.ctrr_control_tail_context
        if k is None:self._stop(pc,'NEED_EXPLICIT_PINNED_M1N1_ENUMERATED_CONTROL_WRITE_CONTEXT')
        expected=dict(complete=True,provenance='LAB',source_pin=PIN,
            semantics='pinned-m1n1-enumerated-shadow-and-GXF-storage-only',
            hardware_counter_permission_world_effects=False,world='SPTM',
            world_bank=c['bank'],cpu_pointer=c['cpu_data_pointer'],
            unknown_old_shadow_slots='overwritten-without-read',
            maintenance='same-completed-domain-immutable-code-ISB-epoch')
        if(k!=expected or not self.genter_done or self.genter_state['current']!='SPTM' or
            not self.state['guarded'] or self.memory.backing.abi['ttbr_transition_executed']is not False or
            self.ctrr_control_state is None or self.ctrr_control_state['read_index']!=18):
            self._stop(pc,'NEED_BOUND_ENUMERATED_CONTROL_WRITE_ABI')
        if self.ctrr_control_tail_state is None:
            self.ctrr_control_tail_state=dict(raw_s3_6_c15_c8_5=None,pmcr1_gl1=None,
                gxf_enter_el1=self.control_bank['gxf_enter_el1'],
                sptm_vbar_gl1=self.genter_state['worlds']['SPTM']['exception']['vbar'],
                active_mmu_gxf_config=self.control_bank['gxf_config_el1'],
                write_index=0,writes=[],isb=False)
        return self.ctrr_control_tail_state

    def target_msr(self,pc,word,register,value):
        if pc not in SITES:return super().target_msr(pc,word,register,value)
        q=self._tail(pc);index=q['write_index'];original,name,slot=SITES[pc]
        if(index>=len(ORDER)or ORDER[index]!=pc or word!=original or register!=name or
            self.code_words[pc-B]!=(word,'msr '+register+', x'+str(word&31))or
            type(value)is not int or not 0<=value<1<<64 or value!=self.state['x'][word&31] or
            (index==4 and not q['isb'])):
            self._stop(pc,'NEED_ORDERED_ORIGINAL_ENUMERATED_CONTROL_MSR')
        with self.memory.domain.serial_section():
            before=q[slot];q[slot]=value;q['write_index']+=1
            if slot=='gxf_enter_el1':self.control_bank[slot]=value
            elif slot=='sptm_vbar_gl1':self.genter_state['worlds']['SPTM']['exception']['vbar']=value
            elif slot=='active_mmu_gxf_config':self.control_bank['gxf_config_el1']=value
            row=dict(pc=pc,word=word,register=register,slot=slot,before=before,value=value)
            q['writes'].append(row)
            self.memory.domain._record(self.memory.actor,'ctrr-control-enumerated-storage-write',pc,None,8,
                **{k:v for k,v in row.items()if k!='pc'},source_pin=PIN,
                software_effect='named finite storage slot',hardware_counter_permission_world_effects=False)

    def barrier_at(self,pc,name):
        if pc!=ISB:return super().barrier_at(pc,name)
        q=self._tail(pc);f=self.finite
        if(name!='isb'or self.code_words[pc-B]!=(0xd5033fdf,'isb')or q['write_index']!=4 or q['isb'] or
            self.memory.completion_contract!='synchronous-return'or self.memory.pending or self.memory.unresolved or
            self.pending_rmw or self.window or self.control_window is not None or
            any(r['status']!='completed'for r in f.requests)or
            self.token['epoch']!=self.local_epoch or self.pipeline_arch.pipeline['epoch']!=self.local_epoch or
            self.scope_inventory!=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
                tlbi_requests='same-finite-provider-complete',other_async_operations=[])):
            self._stop(pc,'NEED_COMPLETE_ENUMERATED_CONTROL_ISB_SCOPE')
        with self.memory.domain.serial_section():
            f._validate();self.local_epoch+=1;self.token['epoch']=self.local_epoch
            self.pipeline_arch.pipeline['epoch']=self.local_epoch
            self.pipeline_arch.pipeline['prefetched'].clear();q['isb']=True
            self.memory.domain._record(self.memory.actor,'ctrr-control-tail-isb',pc,None,0,
                operation=name,epoch=self.local_epoch,world_unchanged=True,ttbr_transition_executed=False)


def install(p,old,context=None):
    arch=CTRRControlTailArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=old.counter_context,
        ctrr_context=old.ctrr_context,ctrr_control_context=old.ctrr_control_context,
        ctrr_control_tail_context=copy.deepcopy(context))
    for name in ('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
        'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state',
        'counter_state','local_signers','ctrr_registers','loader_maintenance','ctrr_control_state'):
        setattr(arch,name,getattr(old,name))
    p.route.a=arch;arch.token=p.token
    return arch
