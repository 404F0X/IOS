"""Target CPU object initialization and state-0/event-0 TXM entry.

Architecture register accesses use the existing explicit storage projection.
The actual ERET is a required GXF/world transition, not a projected branch.
"""
from research.sptm import startup
from .words import WORDS

B, M = startup.B, startup.M
CPU_ARRAY = B + 0x9c030
CPU_STRIDE = 0xe40
TABLE = B + 0x59af8
ACTION = B + 0x8ed10
RAW_FIXUP = 0x8040d7e10008ad10


class CPUEntryArch(startup.StartupArch):
    function_entries = (0x8e918, 0x8ed10, 0x89d5c)

    def __init__(self, *args, register_projection, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(WORDS)
        self.register_projection = register_projection
        self.pending_half = []

    def target_mrs(self, pc, word, name):
        self._bound(pc)
        row = self.code_words.get(pc-B)
        if (row is None or row[0] != word or not row[1].startswith('mrs ') or
            row[1].split(', ', 1)[1] != name):
            self._stop(pc, 'NEED_BOUND_CPU_ENTRY_MRS')
        k = self.cpu_context
        c = self.caller.context
        if (not isinstance(k, dict) or set(k) != {'complete', 'world_bank', 'mode', 'tpidr_el2'} or
            k['complete'] is not True or k['world_bank'] != c['bank']):
            self._stop(pc, 'NEED_EXPLICIT_CPU_ENTRY_REGISTER_CONTEXT')
        if name in ('s3_6_c15_c8_0', 's3_6_c15_c11_1', 'tpidr_el2'):
            value = {'s3_6_c15_c8_0': k['mode'], 's3_6_c15_c11_1': c['cpu_data_pointer'],
                     'tpidr_el2': k['tpidr_el2']}[name]
            if type(value) is not int or not 0 <= value <= M:
                self._stop(pc, 'NEED_CPU_ENTRY_REGISTER_VALUE_' + name)
            self.events.append(self.memory.domain._record(self.memory.actor, 'cpu-entry-register-read',
                pc, None, 8, register=name, value=value, source='explicit-selected-world-bank'))
            return value
        return self._project(pc, word, name, None)

    def _project(self, pc, word, name, value):
        projection = self.register_projection
        if projection is None or projection.code.get(pc) != word.to_bytes(4, 'little'):
            self._stop(pc, 'NEED_BOUND_CPU_ENTRY_REGISTER_PROJECTION')
        if name not in projection.registers:
            self._stop(pc, 'NEED_EXPLICIT_CPU_ENTRY_REGISTER_' + name)
        stored = projection.registers[name]
        if type(stored) is not int or not 0 <= stored <= M:
            self._stop(pc, 'NEED_CPU_ENTRY_REGISTER_VALUE_' + name)
        try:
            result = projection.operation(pc, word, value or 0, 0)
        except KeyError as exc:
            self._stop(pc, 'NEED_CPU_ENTRY_REGISTER_STORAGE: ' + str(exc))
        self.events.append(self.memory.domain._record(self.memory.actor,
            'cpu-entry-register-read' if value is None else 'cpu-entry-register-write', pc, None, 8,
            register=name, value=result if value is None else value,
            semantics='explicit-register-storage-projection'))
        return result

    def target_msr(self, pc, word, name, value):
        self._bound(pc)
        row = self.code_words.get(pc-B)
        if (row is None or row[0] != word or not row[1].startswith('msr ') or
            row[1].split(' ', 1)[1].split(', ', 1)[0] != name):
            self._stop(pc, 'NEED_BOUND_CPU_ENTRY_MSR')
        if name == 'spsel':
            if (pc, word, value) != (B+0x60de8, 0xd50041bf, 1):
                self._stop(pc, 'UNSUPPORTED_CPU_ENTRY_SPSEL')
            with self.memory.domain.serial_section():
                k, outgoing, names = self.caller._stack(pc)
                old_sp, old_mode = self.state['sp'], k['pstate_sp']
                incoming = names[value]
                k['sp_banks'][outgoing] = old_sp
                k['pstate_sp'] = self.state['pstate_sp'] = value
                self.state['active_sp_bank'] = incoming
                self.state['sp'] = k['sp_banks'][incoming]
                self.events.append(self.memory.domain._record(self.memory.actor, 'pstate-spsel',
                    pc, None, 8, before_mode=old_mode, after_mode=value, outgoing_bank=outgoing,
                    incoming_bank=incoming, saved_live_sp=old_sp, loaded_sp=self.state['sp']))
            return
        self._project(pc, word, name, value)

    def atomic_set_half(self, pc, word, address, operand):
        self._bound(pc)
        if (pc, word, address) != (B+0x89e64, 0x7829314a, B+0xa53f2):
            self._stop(pc, 'NEED_TARGET_CPU_ENTRY_LDSETH')
        if type(operand) is not int or not 0 <= operand <= 0xffffffff:
            self._stop(pc, 'NEED_CPU_ENTRY_LDSETH_OPERAND')
        memory = self.memory
        with memory.domain.serial_section():
            if (memory.completion_contract != 'synchronous-return' or memory.pending or
                memory.unresolved or self.pending_half):
                self._stop(pc, 'NEED_COMPLETED_CPU_ENTRY_ATOMIC_MEMORY')
            self.pending_half.append(dict(pc=pc, address=address, operand=operand & 0xffff))
            try:
                old = int.from_bytes(memory.read(pc, address, 2), 'little')
                memory.write(pc, address, (old | (operand & 0xffff)).to_bytes(2, 'little'))
            finally:
                self.pending_half.pop()
            self.events.append(memory.domain._record(memory.actor, 'cpu-entry-ldseth', pc, address, 2,
                observed=old, operand=operand & 0xffff, result=old | (operand & 0xffff),
                order='relaxed', model='same-domain locked synchronous RMW'))
            return old

    def exception_return(self, pc, word, state):
        if (pc, word) != (B+0x60b60, 0xd69f03e0) or state is not self.state:
            self._stop(pc, 'NEED_BOUND_CPU_ENTRY_ERET')
        self._bound(pc)
        self.events.append(self.memory.domain._record(self.memory.actor, 'gxf-eret-required',
            pc, None, 0, instruction='ERET',
            projected_registers=dict(self.register_projection.registers),
            source='target60ab8-register-writes', transition_executed=False))
        self._stop(pc, 'NEED_EXPLICIT_GXF_ERET_TRANSITION')


def initialize(route, token, *, return_pc):
    if route.s['pc'] != B+0x89d5c:
        raise startup.OwnerPACError(route.s['pc'], 'NEED_REAL_CPU_INITIALIZER_ENTRY')
    return startup.execute(route, token, 0x89d5c, return_pc=return_pc)


def enter_txm(route, token):
    """60de0 produces event0; table next-state is stored before real BRAA."""
    if route.s['pc'] != B+0x60de0:
        raise startup.OwnerPACError(route.s['pc'], 'NEED_ACTUAL_EVENT0_CALLER_ENTRY')
    return startup.execute(route, token, 0x60de0)
