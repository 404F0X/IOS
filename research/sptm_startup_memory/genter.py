"""Bounded pinned-m1n1 GENTER, including the already-guarded source case.

The saved component is already guarded. hv_gxf_genter therefore does NOT call
hv_sprr_switch_world. XNU/SPTM share mmu_el20 in that source, not separate
invented key banks. Unknown inactive state remains opaque and cannot be used.
"""
import copy
from .gxf_control import GXFControlArch,B,GENTER
from .mapped_return import MappedReturnArch
from .genter_words import WORDS

ENTRY=GENTER
TARGET=B+0x6b838
BOUNDARY=B+0x6b84c
PAC_MASK=(1<<31)|(1<<30)|(1<<27)|(1<<13)
EXCEPTION_FIELDS=('spsr','elr','esr','far','afsr1','sp','vbar','aspsr')


class GenterArch(GXFControlArch):
    def __init__(self,*args,genter_context=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.genter_context=genter_context;self.genter_state=None;self.genter_done=False

    def _input(self,pc):
        c=self._bound(pc);a=self.genter_context
        if a is None:self._stop(pc,'NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT')
        required={'complete','provenance','semantics','current','worlds','mmu_el20','physical_pstate','tpidr_gl2'}
        if(not isinstance(a,dict)or set(a)!=required or a['complete']is not True or
            a['provenance'].get('kind')!='LAB'or not a['provenance'].get('description')or
            a['semantics']!='pinned-m1n1-already-guarded-component' or a['current']!='SPTM' or
            c['guarded']is not True or c['current_el']!=1 or self.state['pstate_sp']!=1 or
            self.state['active_sp_bank']!='SP_EL1' or set(a['worlds'])!={'XNU','SPTM'}):
            self._stop(pc,'NEED_BOUND_ALREADY_GUARDED_GENTER_COMPONENT')
        self.caller._stack(pc)
        for name,w in a['worlds'].items():
            if(set(w)!={'mmu','sp_el0','exception'}or w['mmu']!='mmu_el20' or
                set(w['exception'])!=set(EXCEPTION_FIELDS) or
                any(v is not None and(type(v)is not int or not 0<=v<1<<64)for v in w['exception'].values())):
                self._stop(pc,'NEED_RETAINED_GENTER_WORLD_BANKS')
        w=a['worlds']['SPTM'];m=a['mmu_el20']
        pstate=(self.state['nzcv']<<28)|self.state['daif']|5
        keys={'APIA':self.key_a,'APIB':self.key_b,'APDA':None,'APDB':None,'APGA':None}
        if(a['physical_pstate']!=pstate or w['exception']['sp']!=self.state['sp']or
            w['exception']['aspsr']is None or w['sp_el0']!=self.caller.stack_context['sp_banks']['SP_EL0']or
            not isinstance(m,dict)or set(m)!={'mapping','ttbr_transition_executed','sctlr','apctl','pac_keys'}or
            m['mapping']!=self.memory.backing.abi or m['ttbr_transition_executed']is not False or
            type(m['sctlr'])is not int or not 0<=m['sctlr']<1<<64 or
            type(m['apctl'])is not int or not 0<=m['apctl']<1<<64 or m['pac_keys']!=keys or
            a['tpidr_gl2']!=c['cpu_data_pointer']or self.control_bank['gxf_enter_el1']!=TARGET or
            not self.control_bank['gxf_config_el1']&1):
            self._stop(pc,'NEED_BOUND_GENTER_SP_MMU_PAC_AND_VECTOR_INPUT')
        return c,a

    def enter(self,pc,word):
        """Consume GENTER through its explicit architecture service, no ISA rewrite."""
        if(pc,word)!=(ENTRY,0x00201420)or self.state['pc']!=pc or self.genter_done:
            self._stop(pc,'NEED_ORIGINAL_SINGLE_GENTER')
        # Bypass only the frozen parent's unconditional GENTER boundary.
        MappedReturnArch.admit_compiled_fetch(self,pc,self.token,self.state)
        c,a=self._input(pc)
        if self.memory.read(pc,pc,4)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_ORIGINAL_GENTER_INSTRUCTION_BYTES')
        if(self.window or self.memory.pending or self.memory.unresolved or self.pending_rmw or
            any(e['valid']for e in self.finite.entries)or any(not x['complete']for x in self.finite.accesses)):
            self._stop(pc,'NEED_COMPLETED_COLD_GENTER_COMPONENT')
        with self.memory.domain.serial_section():
            result=copy.deepcopy(a);spsr=a['physical_pstate'];link=(spsr&~15)|9
            exc=result['worlds']['SPTM']['exception']
            # The emulated HVC's ELR is the instruction following its 4-byte
            # replacement. hv_gxf_genter stores that ctx->elr unchanged.
            exc.update(spsr=link,elr=pc+4,esr=0xfe010000,aspsr=exc['aspsr']|1)
            result['physical_pstate']=(link|0x3c0)&~15|5
            m=result['mmu_el20'];pac=m['sctlr']&PAC_MASK
            if m['apctl']&1 and m['apctl']&8:pac|=PAC_MASK
            result['effective_pac_mask']=pac
            result['genter_link']=dict(from_guarded=True,world_switched=False,mmu_switched=False,
                saved_return_pc=pc+4,target=self.control_bank['gxf_enter_el1'])
            # Already GL: source branch skips switch_world, hence SP/MMU/keys
            # and X0..X30 are retained; only ELR/PSTATE and saved exception change.
            self.state.update(pc=self.control_bank['gxf_enter_el1'],daif=0x3c0,pstate_sp=1,active_sp_bank='SP_EL1')
            c['banks'][c['bank']]['daif']=0x3c0
            self.caller.stack_context['pstate_sp']=1
            self.genter_state=result;self.genter_done=True
            self.local_epoch+=1;self.token['epoch']=self.local_epoch
            self.pipeline_arch.pipeline['epoch']=self.local_epoch;self.pipeline_arch.pipeline['prefetched'].clear()
            self.memory.domain._record(self.memory.actor,'genter-component-transfer',pc,None,0,
                word=word,from_guarded=True,world_switched=False,mmu_switched=False,
                saved_return_pc=pc+4,saved_pstate=link,saved_esr=0xfe010000,
                target=self.state['pc'],sp=self.state['sp'],physical_pstate=result['physical_pstate'],
                epoch=self.local_epoch,effective_pac_mask=pac,ttbr_transition_executed=False)

    def target_msr(self,pc,word,register,value):
        if pc!=TARGET:return super().target_msr(pc,word,register,value)
        self._bound(pc)
        if(not self.genter_done or(word,register)!=(WORDS[pc-B][0],'s3_6_c15_c11_1')or
            value!=self.state['x'][0]):self._stop(pc,'NEED_ACTUAL_GUARDED_TPIDR_GL2_WRITE')
        self.genter_state['tpidr_gl2']=value
        # Replace the earlier selected-CPU binding with the target MSR result.
        self.caller.context['cpu_data_pointer']=value
        self.memory.domain._record(self.memory.actor,'genter-tpidr-gl2-published',pc,None,8,
            word=word,value=value,register=register,source='actual-X0-operand')

    def admit_compiled_fetch(self,pc,token,state):
        if pc==ENTRY:return self._stop(pc,'NEED_GENTER_EXPLICIT_ARCHITECTURE_DISPATCH')
        super().admit_compiled_fetch(pc,token,state)
        if pc==BOUNDARY:
            self._stop(pc,'NEED_GUARDED_LOCKED_SPRR_PERMISSION_WRITE_CONTEXT')
