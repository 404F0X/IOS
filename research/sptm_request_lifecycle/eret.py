"""Pinned-m1n1 ERET routing on the real guarded return-register bank.

The retained EL1h sample selects cL4 and stops before changing any state.
Virtual EL2 returns stay in SPTM/mmu_el20; no cL4 map or keys are fabricated.
"""
from .return_registers import ReturnRegisterArch, B, ERET

SEMANTICS = 'm1n1-1c6e5d8914628250709350418546f6bdc426f8cd'


def return_plan(spsr, elr, context):
    """Pure routing, before committing SP, PSTATE, world or fetch state."""
    if (not isinstance(context, dict) or set(context) != {
        'semantics', 'provenance', 'world', 'sprr_enabled', 'user', 'iss', 'host_locked'
    } or context['semantics'] != SEMANTICS or context['provenance'] != 'LAB'
        or context['world'] != 'SPTM' or context['sprr_enabled'] is not True
        or type(context['user']) is not bool or type(context['host_locked']) is not bool
        or context['iss'] != 0):
        raise ValueError('NEED_EXPLICIT_PINNED_GXF_ERET_CONTEXT')
    if any(type(v) is not int or not 0 <= v < 1 << 64 for v in (spsr, elr)):
        raise ValueError('NEED_COMPLETE_GUARDED_ERET_REGISTERS')
    mode = spsr & 31
    if mode not in (0, 4, 5, 8, 9):
        raise ValueError('UNSUPPORTED_SPTM_ERET_SAVED_MODE')
    user = mode == 0
    if user != context['user'] and not context['host_locked']:
        raise ValueError('NEED_HOST_SERIALIZATION_FOR_ERET_USER_CHANGE')
    if mode in (4, 5):
        if not context['host_locked']:
            raise ValueError('NEED_HOST_SERIALIZATION_FOR_CL4_ERET')
        raise ValueError('NEED_CL4_MMU_KEYS_SP_AND_FETCH_CONTEXT')
    if user or context['user']:
        raise ValueError('NEED_ERET_USER_TRANSLATION_CONTEXT')
    if elr & 3:
        raise ValueError('NEED_ALIGNED_ERET_TARGET_PC')
    # hv_sprr_handle_eret -> sprr_physical_pstate maps virtual EL2 to EL1.
    physical = (spsr & ~31) | (4 if mode == 8 else 5)
    return dict(target=elr, virtual_mode=mode, physical_pstate=physical,
                active_sp_bank='SP_EL0' if mode == 8 else 'SP_EL1',
                world='SPTM', mmu='mmu_el20')


class EretArch(ReturnRegisterArch):
    def __init__(self, *args, eret_context=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.eret_context = eret_context
        self.last_return = None

    def exception_return(self, pc, word, state):
        if (pc, word) != (ERET, 0xd69f03e0) or state is not self.state:
            return super().exception_return(pc, word, state)
        c = self._bound(pc)
        g = self.guarded_registers
        if (not isinstance(g, dict) or g.get('complete') is not True
            or g.get('world_bank') != self.caller.context['bank']
            or set(g.get('registers', {})) != {'spsr_gl1', 'elr_gl1'}):
            self._stop(pc, 'NEED_COMPLETE_GUARDED_ERET_REGISTERS')
        try:
            plan = return_plan(g['registers']['spsr_gl1'], g['registers']['elr_gl1'], self.eret_context)
        except ValueError as exc:
            self._stop(pc, str(exc))
        # MSR SP_EL0 may store an unaligned inactive value. ERET to EL1h
        # never selects it; CallerArch._stack's both-bank alignment contract
        # is therefore too strong for exception return.
        k = self.caller.stack_context
        if (not isinstance(k, dict) or set(k) != {
            'complete', 'current_el', 'guarded', 'world_bank', 'pstate_sp', 'sp_banks'
        } or k['complete'] is not True or c['current_el'] != 1 or c['guarded'] is not True
            or (k['current_el'], k['guarded'], k['world_bank']) != (1, True, c['bank'])
            or type(k['pstate_sp']) is not int or k['pstate_sp'] != 1):
            self._stop(pc, 'NEED_GUARDED_EL1H_ERET_SOURCE')
        values = k['sp_banks']
        if (not isinstance(values, dict) or set(values) != {'SP_EL0', 'SP_EL1'}
            or any(type(v) is not int or not 0 <= v < 1 << 64 for v in values.values())):
            self._stop(pc, 'NEED_COMPLETE_ERET_SP_BANKS')
        if (type(state.get('pstate_sp')) is not int or state['pstate_sp'] != 1
            or state.get('active_sp_bank') != 'SP_EL1' or state.get('sp_world_bank') != c['bank']
            or type(state['sp']) is not int or state['sp'] != values['SP_EL1']):
            self._stop(pc, 'NEED_LIVE_SP_BOUND_TO_ERET_SOURCE_BANK')
        target_sp = k['sp_banks'][plan['active_sp_bank']]
        if type(target_sp) is not int or not 0 <= target_sp < 1 << 64 or target_sp & 15:
            self._stop(pc, 'NEED_ALIGNED_RETAINED_ERET_SP_BANK')
        if (self.window or self.memory.pending or self.memory.unresolved or self.pending_rmw
            or any(r['status'] != 'completed' for r in self.finite.requests)):
            self._stop(pc, 'NEED_COMPLETED_ERET_COMPONENT_MAINTENANCE')
        self.finite._validate()
        with self.memory.domain.serial_section():
            physical = plan['physical_pstate']
            self.state.update(pc=plan['target'], sp=target_sp, nzcv=(physical >> 28) & 15,
                              daif=physical & 0x3c0, pstate_sp=physical & 1,
                              active_sp_bank=plan['active_sp_bank'], physical_pstate=physical)
            k['pstate_sp'] = physical & 1
            c = self.caller.context
            c['banks'][c['bank']]['daif'] = physical & 0x3c0
            self.local_epoch += 1
            self.token['epoch'] = self.local_epoch
            self.pipeline_arch.pipeline['epoch'] = self.local_epoch
            self.pipeline_arch.pipeline['prefetched'].clear()
            self.last_return = dict(plan)
            self.events.append(self.memory.domain._record(self.memory.actor,
                'gxf-eret-same-world', pc, None, 0, **plan, sp=target_sp,
                world_switched=False, mmu_switched=False, keys_switched=False,
                epoch=self.local_epoch))
        return plan['target']
