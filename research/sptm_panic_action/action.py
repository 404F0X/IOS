"""Complete state-2/event-9 action: load saved CPU diagnostic, park at WFE.

This nonreturning six-word routine has no callees. Its only successor is a
back-edge to WFE. Missing event/trap/exception state stays at the actual WFE PC.
"""
from research.sptm import startup
from research.sptm_cpu_entry.staged_panic import StagedEventArch

B, M = startup.B, startup.M
ENTRY, WAIT = B+0x612c8, B+0x612d8
WORDS = {
    0x612c8: (0xd53efb28, 'mrs x8, s3_6_c15_c11_1'),
    0x612cc: (0x91104108, 'add x8, x8, #0x410'),
    0x612d0: (0x91148109, 'add x9, x8, #0x520'),
    0x612d4: (0xf9401120, 'ldr x0, [x9, #0x20]'),
    0x612d8: (0xd503205f, 'wfe'),
    0x612dc: (0x17ffffff, 'b #0xfffffff0270612d8'),
}


class PanicActionArch(StagedEventArch):
    function_entries = (0x612c8,)

    def __init__(self, *args, register_projection, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(WORDS)
        self.register_projection = register_projection

    def target_mrs(self, pc, word, name):
        c = self._bound(pc)
        p = self.register_projection
        if ((pc, word, name) != (ENTRY, WORDS[0x612c8][0], 's3_6_c15_c11_1') or
            p.code.get(pc) != word.to_bytes(4, 'little')):
            self._stop(pc, 'NEED_BOUND_PANIC_ACTION_CPU_MRS')
        k = self.cpu_context
        if (not isinstance(k, dict) or k.get('complete') is not True or
            k.get('world_bank') != c['bank'] or
            p.registers.get(name) != c['cpu_data_pointer']):
            self._stop(pc, 'NEED_BOUND_PANIC_ACTION_CPU_REGISTER')
        value = p.operation(pc, word, 0, 0)
        self.events.append(self.memory.domain._record(self.memory.actor,
            'panic-action-cpu-register-read', pc, None, 8, register=name,
            value=value, world_bank=c['bank'], source='same-staged-register-projection'))
        return value

    def wait_for_event(self, pc, word, state):
        self._bound(pc)
        if (pc, word) != (WAIT, WORDS[0x612d8][0]) or state is not self.state:
            self._stop(pc, 'NEED_BOUND_PANIC_ACTION_WFE')
        self.events.append(self.memory.domain._record(self.memory.actor,
            'panic-action-wfe-required', pc, None, 0, retired=False,
            diagnostic=int(state['x'][0]), next_if_retired=pc+4,
            loop_target=WAIT, context='event register, WFE traps and wakeup sources unknown'))
        self._stop(pc, 'NEED_EXPLICIT_WFE_ARCHITECTURE_CONTEXT')


def resume(route, token):
    """Continue the supplied native Frame and existing RAM/domain/projection."""
    pc = route.s['pc']
    if pc-B not in WORDS:
        raise startup.OwnerPACError(pc, 'NEED_PANIC_ACTION_PC')
    return startup.execute(route, token, pc-B)


def attach(route, register_projection):
    """Extend an already live staged event route without replacing its state.

    The target-word checks in execute still precede each operation. Admission
    reuses the explicit staged token and the selected world's existing caller.
    """
    previous = route.a
    if not isinstance(previous, StagedEventArch):
        raise TypeError('panic action needs the existing staged event route')
    for pc, (word, _) in WORDS.items():
        encoded = word.to_bytes(4, 'little')
        if B+pc in register_projection.code and register_projection.code[B+pc] != encoded:
            raise ValueError(('conflicting panic action word', hex(B+pc)))
    arch = PanicActionArch(previous.provider, previous.caller, previous.memory, previous.state,
        key_b=previous.key_b, key_a=previous.key_a, cpu_context=previous.cpu_context,
        token=previous.token, stage_inventory=previous.stage_inventory,
        register_projection=register_projection)
    register_projection.code.update({B+pc:w.to_bytes(4,'little') for pc,(w,_) in WORDS.items()})
    route.a = arch
    return arch
