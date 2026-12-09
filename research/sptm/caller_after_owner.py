"""Actual 60324 caller tail with explicit current-world PSTATE/CPU inputs."""
if __package__:
    from .owner_pac import OwnerPACArch, OwnerPACError
else:
    from owner_pac import OwnerPACArch, OwnerPACError

B = 0xfffffff027000000
M = (1 << 64) - 1
DAIF = 0x3c0
WORDS = {0x602cc: 0xd503237f, 0x602d0: 0xa9bf7bfd, 0x602d4: 0x910003fd,
         0x60324: 0xd5034fdf, 0x60328: 0xd53efb28, 0x6032c: 0x91104108,
         0x60330: 0x9100e108, 0x60334: 0xa9000500, 0x60338: 0xa9010d02,
         0x6033c: 0xa9021504, 0x60340: 0xa9031d06, 0x60344: 0x910003bf,
         0x60348: 0xa8c17bfd, 0x6034c: 0xd65f0fff,
         0x6026c: 0xd53efb28, 0x60270: 0x91104108, 0x60274: 0xd50041bf}
WORDS.update({0x60278: 0xf9400d09, 0x6027c: 0x9100013f, 0x60280: 0xf940190a,
              0x60284: 0xd100054a, 0x60288: 0xf100055f, 0x6028c: 0x5400000c,
              0x60290: 0xf100055f, 0x60294: 0x5400000c, 0x60298: 0x54000060,
              0x6029c: 0x9101e109, 0x602a0: 0x14000002, 0x602a4: 0x9104c109,
              0x602a8: 0xa949793d, 0x602ac: 0xf900051f, 0x602b0: 0xd28000a0,
              0x602b4: 0xd2800001, 0x602b8: 0x1000005e, 0x602bc: 0x1400b997,
              0x8e918: 0xd503237f})


class CallerArch(OwnerPACArch):
    """Caller bank PAC plus DAIFSet; other architecture operations delegate.

    Context banks are explicit world/PSTATE input, not reconstructed hardware.
    The inherited key config is an independent, explicit effective APIB input.
    """
    SITES = {B + 0x602cc: WORDS[0x602cc], B + 0x6034c: WORDS[0x6034c]}
    SIGN_PC = B + 0x602cc

    def __init__(self, owner_arch, memory, state, *, config, context=None, stack_context=None):
        super().__init__(owner_arch, memory, state, config=config)
        self.context = context
        self.stack_context = stack_context
        self.caller_events = []

    def _selected(self, pc):
        self._context(pc)
        if self.provider.state is not self.state or self.provider.memory is not self.memory:
            self._stop(pc, 'NEED_SHARED_CALLER_OWNER_FRAME_AND_MEMORY')
        owner_config = self.provider._context(pc)
        c = self.context
        if not isinstance(c, dict) or set(c) != {
            'complete', 'current_el', 'guarded', 'bank', 'banks', 'cpu_data_pointer', 'cpu_data_bank'}:
            self._stop(pc, 'NEED_EXPLICIT_CALLER_EXECUTION_CONTEXT')
        if (c['complete'] is not True or type(c['current_el']) is not int or c['current_el'] not in (1, 2) or
            type(c['guarded']) is not bool or not isinstance(c['bank'], str) or not c['bank'] or
            not isinstance(c['banks'], dict) or c['bank'] not in c['banks']):
            self._stop(pc, 'NEED_EXPLICIT_CALLER_PSTATE_BANK')
        bank = c['banks'][c['bank']]
        if (not isinstance(bank, dict) or set(bank) != {'el', 'guarded', 'daif'} or
            type(bank['el']) is not int or type(bank['guarded']) is not bool or
            (bank['el'], bank['guarded']) != (c['current_el'], c['guarded']) or
            type(bank['daif']) is not int or bank['daif'] & ~DAIF or bank['daif'] < 0):
            self._stop(pc, 'NEED_MATCHING_CALLER_DAIF_BANK_VALUE')
        s = self.state
        if (type(s.get('current_el')) is not int or type(s.get('guarded')) is not bool or
            (s['current_el'], s['guarded'], s.get('pstate_bank'), s.get('daif')) !=
            (c['current_el'], c['guarded'], c['bank'], bank['daif']) or type(s.get('daif')) is not int or
            self.config['el'] != c['current_el'] or owner_config['el'] != c['current_el']):
            self._stop(pc, 'NEED_SAME_CALLER_FRAME_WORLD_AND_BANK')
        if ((c['current_el'] == 2 and self.config.get('guarded') != c['guarded']) or
            type(c['cpu_data_pointer']) is not int or not 0 <= c['cpu_data_pointer'] <= M - 0x488 or
            c['cpu_data_pointer'] % 8 or c['cpu_data_bank'] != c['bank']):
            self._stop(pc, 'NEED_BOUND_CALLER_CPU_DATA_POINTER')
        domain = self.memory.domain
        if domain is None or domain.backing is not self.memory.backing:
            self._stop(pc, 'NEED_CALLER_ORDER_DOMAIN')
        return c, bank

    def _stack(self, pc):
        c, _ = self._selected(pc)
        k = self.stack_context
        if not isinstance(k, dict) or set(k) != {
            'complete', 'current_el', 'guarded', 'world_bank', 'pstate_sp', 'sp_banks'}:
            self._stop(pc, 'NEED_EXPLICIT_SPSEL_AND_STACK_BANKS')
        if (k['complete'] is not True or type(k['current_el']) is not int or
            type(k['guarded']) is not bool or
            (k['current_el'], k['guarded'], k['world_bank']) !=
            (c['current_el'], c['guarded'], c['bank']) or
            type(k['pstate_sp']) is not int or k['pstate_sp'] not in (0, 1)):
            self._stop(pc, 'NEED_MATCHING_SPSEL_WORLD_AND_EL')
        names = ('SP_EL0', 'SP_EL' + str(c['current_el']))
        values = k['sp_banks']
        if (not isinstance(values, dict) or set(values) != set(names) or
            any(type(v) is not int or not 0 <= v <= M or v % 16 for v in values.values())):
            self._stop(pc, 'NEED_COMPLETE_ALIGNED_CURRENT_WORLD_SP_BANKS')
        active = names[k['pstate_sp']]
        s = self.state
        if (type(s.get('pstate_sp')) is not int or s['pstate_sp'] != k['pstate_sp'] or
            s.get('active_sp_bank') != active or s.get('sp_world_bank') != c['bank'] or
            type(s['sp']) is not int or s['sp'] != values[active]):
            self._stop(pc, 'NEED_LIVE_SP_BOUND_TO_SELECTED_BANK')
        return k, active, names

    def set_sp(self, pc, value):
        """Caller SP writes keep an already supplied active bank mirror current."""
        sources = {B + 0x60344: 'actual MOV SP,X29', B + 0x60348: 'actual LDP post-index #16',
                   B + 0x6027c: 'actual X9 loaded by 60278'}
        if pc not in sources or type(value) is not int or not 0 <= value <= M or value % 16:
            self._stop(pc, 'UNSUPPORTED_CALLER_LIVE_SP_WRITE')
        with self.memory.domain.serial_section() if self.memory.domain is not None else _no_domain(self, pc):
            # Without a supplied bank inventory the old caller tail can still
            # reach the explicit SPSel-input stop. A supplied inventory is kept
            # bound throughout the preceding MOV and LDP post-index as well.
            if self.stack_context is None and pc in (B + 0x60344, B + 0x60348):
                self.state['sp'] = value
                return
            k, active, _ = self._stack(pc)
            before = self.state['sp']
            k['sp_banks'][active] = self.state['sp'] = value
            self.caller_events.append(self.memory.domain._record(self.memory.actor, 'live-sp-write', pc, None, 8,
                bank=active, world_bank=k['world_bank'], before=before, after=value,
                source=sources[pc]))

    def pac(self, pc, state, operation):
        if pc in self.SITES:
            self._selected(pc)
        return super().pac(pc, state, operation)

    def write(self, pc, name, value):
        if pc == B + 0x60324:
            if name != 'daifset' or type(value) is not int or value != 15:
                self._stop(pc, 'NEED_TARGET_CALLER_DAIFSET_OPERATION')
            with self.memory.domain.serial_section() if self.memory.domain is not None else _no_domain(self, pc):
                c, bank = self._selected(pc)
                before = bank['daif']; after = before | ((value << 6) & DAIF)
                bank['daif'] = self.state['daif'] = after
                event = self.memory.domain._record(self.memory.actor, 'pstate-daifset', pc, None, 0,
                    current_el=c['current_el'], guarded=c['guarded'], bank=c['bank'],
                    immediate=value, before=before, after=after)
                self.caller_events.append(event)
                return
        if pc == B + 0x60274:
            if name != 'spsel' or type(value) is not int or value != 1:
                self._stop(pc, 'NEED_TARGET_CALLER_SPSEL_OPERATION')
            with self.memory.domain.serial_section() if self.memory.domain is not None else _no_domain(self, pc):
                k, outgoing, names = self._stack(pc)
                previous_sp, previous_mode = self.state['sp'], k['pstate_sp']
                incoming = names[value]
                # Both bank values and live binding were validated before mutation.
                k['sp_banks'][outgoing] = previous_sp
                k['pstate_sp'] = self.state['pstate_sp'] = value
                self.state['active_sp_bank'] = incoming
                self.state['sp'] = k['sp_banks'][incoming]
                self.caller_events.append(self.memory.domain._record(self.memory.actor, 'pstate-spsel', pc, None, 8,
                    current_el=k['current_el'], guarded=k['guarded'], world_bank=k['world_bank'],
                    before_mode=previous_mode, after_mode=value, outgoing_bank=outgoing,
                    incoming_bank=incoming, saved_live_sp=previous_sp, loaded_sp=self.state['sp']))
                return
        return self.provider.write(pc, name, value)

    def read(self, pc, name):
        if pc in (B + 0x60328, B + 0x6026c):
            if name != 's3_6_c15_c11_1':
                self._stop(pc, 'NEED_TARGET_CALLER_CPU_DATA_REGISTER')
            with self.memory.domain.serial_section() if self.memory.domain is not None else _no_domain(self, pc):
                c, _ = self._selected(pc)
                event = self.memory.domain._record(self.memory.actor, 'explicit-cpu-data-read', pc, None, 8,
                    value=c['cpu_data_pointer'], bank=c['bank'], source='caller-supplied-current-world-register')
                self.caller_events.append(event)
                return c['cpu_data_pointer']
        return self.provider.read(pc, name)


def _no_domain(arch, pc):
    arch._stop(pc, 'NEED_CALLER_ORDER_DOMAIN')


def _word(route, pc, token=None):
    route.s['pc'] = B + pc
    if token is not None:
        route.a.admit_compiled_fetch(B + pc, token, route.s)
    if route.m.read(B + pc, B + pc, 4) != WORDS[pc].to_bytes(4, 'little'):
        raise OwnerPACError(B + pc, 'NEED_TARGET_CALLER_WORD')


def prepare_bank_frame(route):
    """Only real 602cc..602d4; later call-entry inputs remain explicit."""
    _word(route, 0x602cc); route.need_arch('pac', 0x602cc, route.s, 'PACIBSP')
    _word(route, 0x602d0); route.s['sp'] = (route.s['sp'] - 16) & M
    route.pair(0x602d0, route.s['sp'], 29)
    _word(route, 0x602d4); route.x[29] = route.s['sp']; route.s['pc'] = B + 0x602d8


def resume_60324(route, token, *, stop_before_event_arguments=False):
    """Same owner-return Frame/backing/epoch; execute each actual caller word."""
    if route.s['pc'] != B + 0x60324:
        raise OwnerPACError(route.s['pc'], 'NEED_AUTHENTICATED_OWNER_RETURN_60324')
    x, s = route.x, route.s
    _word(route, 0x60324, token); route.need_arch('write', 0x60324, 'daifset', 15)
    _word(route, 0x60328, token); x[8] = route.need_arch('read', 0x60328, 's3_6_c15_c11_1')
    _word(route, 0x6032c, token); x[8] = (x[8] + 0x410) & M
    _word(route, 0x60330, token); x[8] = (x[8] + 0x38) & M
    for pc, index in ((0x60334, 0), (0x60338, 2), (0x6033c, 4), (0x60340, 6)):
        _word(route, pc, token); route.pair(pc, x[8] + index * 8, index)
    _word(route, 0x60344, token); route.a.set_sp(B + 0x60344, x[29])
    _word(route, 0x60348, token); x[29], x[30] = route.restore(0x60348, s['sp'])
    route.a.set_sp(B + 0x60348, (s['sp'] + 16) & M)
    _word(route, 0x6034c, token); s['pc'] = route.need_arch('pac', 0x6034c, s, 'RETAB')
    if s['pc'] != B + 0x6026c:
        raise OwnerPACError(s['pc'], 'NEED_ACTUAL_CALLER_RETURN_CONTINUATION')
    _word(route, 0x6026c, token); x[8] = route.need_arch('read', 0x6026c, 's3_6_c15_c11_1')
    _word(route, 0x60270, token); x[8] = (x[8] + 0x410) & M
    s['pc'] = B + 0x60274
    return resume_60274(route, token, stop_before_event_arguments=stop_before_event_arguments)


def resume_60274(route, token, *, stop_before_event_arguments=False):
    """SPSel and actual local successor; stop before the next dispatcher PAC."""
    if route.s['pc'] != B + 0x60274:
        raise OwnerPACError(route.s['pc'], 'NEED_CALLER_SPSEL_RESUME_PC')
    x, s = route.x, route.s
    _word(route, 0x60274, token); route.need_arch('write', 0x60274, 'spsel', 1)
    s['pc'] = B + 0x60278
    return resume_60278(route, token, stop_before_event_arguments=stop_before_event_arguments)


def resume_60278(route, token, *, stop_before_event_arguments=False):
    """Resume after successful SPSel without repeating the bank switch."""
    if route.s['pc'] != B + 0x60278:
        raise OwnerPACError(route.s['pc'], 'NEED_CALLER_POST_SPSEL_RESUME_PC')
    x, s = route.x, route.s
    _word(route, 0x60278, token); x[9] = route.read(0x60278, x[8] + 0x18)
    _word(route, 0x6027c, token); route.a.set_sp(B + 0x6027c, x[9])
    _word(route, 0x60280, token); x[10] = route.read(0x60280, x[8] + 0x30)
    _word(route, 0x60284, token); x[10] = (x[10] - 1) & M
    for compare_pc, branch_pc in ((0x60288, 0x6028c), (0x60290, 0x60294)):
        _word(route, compare_pc, token); route.cmp(x[10], 1)
        _word(route, branch_pc, token)
        n, z, v = bool(s['nzcv'] & 8), bool(s['nzcv'] & 4), bool(s['nzcv'] & 1)
        if not z and n == v:
            return dict(status='TARGET_SPIN', pc=B + branch_pc)
    _word(route, 0x60298, token)
    if s['nzcv'] & 4:
        _word(route, 0x602a4, token); x[9] = (x[8] + 0x130) & M
    else:
        _word(route, 0x6029c, token); x[9] = (x[8] + 0x78) & M
        _word(route, 0x602a0, token)
    _word(route, 0x602a8, token); x[29], x[30] = route.restore(0x602a8, (x[9] + 0x90) & M)
    _word(route, 0x602ac, token); route.write(0x602ac, (x[8] + 8) & M, 0)
    s['pc'] = B + 0x602b0
    if stop_before_event_arguments:
        return dict(status='BEFORE_ACTUAL_EVENT_ARGUMENTS', pc=s['pc'])
    return resume_602b0(route, token)


def resume_602b0(route, token):
    """Actual event argument producer; also resumes an explicit call boundary."""
    x, s = route.x, route.s
    if s['pc'] != B + 0x602b0:
        raise OwnerPACError(s['pc'], 'NEED_CALLER_EVENT_ARGUMENT_RESUME_PC')
    _word(route, 0x602b0, token); x[0] = 5
    _word(route, 0x602b4, token); x[1] = 0
    _word(route, 0x602b8, token); x[30] = B + 0x602c0
    _word(route, 0x602bc, token); s['pc'] = B + 0x8e918
    _word(route, 0x8e918, token)
    return dict(status='NEXT_ARCH_OPERATION', pc=s['pc'], word=WORDS[0x8e918], operation='PACIBSP')
