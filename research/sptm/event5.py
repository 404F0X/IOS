# SPDX-License-Identifier: LGPL-2.1-or-later
# APIA authentication uses QEMU v9.2.0 pauth_helper.c (Linaro, Ltd., 2019).
# See event5-source.md and ../txm_pacia/COPYING.LESSER.
"""Target event-5 dispatch and state-2 action, with explicit PAC/SP inputs."""
if __package__:
    from .owner_pac import OwnerPACArch, OwnerPACError, authenticate48, qarma, LOW, HIGH
else:
    from owner_pac import OwnerPACArch, OwnerPACError, authenticate48, qarma, LOW, HIGH

B = 0xfffffff027000000
M = (1 << 64) - 1
TABLE = B + 0x59af8
SLOT = B + 0x59ea0
ACTION = B + 0x60eb4
RAW_FIXUP = 0x8100d7e10005ceb4
WORDS = {
    0x8e918: 0xd503237f, 0x8e91c: 0xd10283ff, 0x8e920: 0xa9065ff8,
    0x8e924: 0xa90757f6, 0x8e928: 0xa9084ff4, 0x8e92c: 0xa9097bfd,
    0x8e930: 0x910243fd, 0x8e934: 0xaa0103f3, 0x8e938: 0xd53ef808,
    0x8e93c: 0xb4000b08, 0x8e940: 0xd53efb35, 0x8e944: 0x3950e2a8,
    0x8e948: 0x7100451f, 0x8e94c: 0x54000ac2, 0x8e950: 0x7100301f,
    0x8e954: 0x54000b02, 0x8e958: 0x10e58d09, 0x8e95c: 0xd503201f,
    0x8e960: 0x2a0003ea, 0x8e964: 0x5280300b, 0x8e968: 0x9bab2509,
    0x8e96c: 0x8b0a1529, 0x8e970: 0x39400136, 0x8e974: 0x710046df,
    0x8e978: 0x54000a62, 0x8e97c: 0xf9400537, 0x8e980: 0xb4000ab7,
    0x8e984: 0x3940412a, 0x8e988: 0xf9400d28, 0x8e98c: 0x391042aa,
    0x8e990: 0x37000068, 0x8e994: 0xd2800018, 0x8e998: 0x14000021,
    0x8ea1c: 0x36081168, 0x8ea9c: 0xd53cd055, 0x8eaa0: 0x17ffffa9,
    0x8eaa4: 0xf90003e8, 0x8eaa8: 0x70bfe040, 0x8eaac: 0xd503201f,
    0x8eab0: 0x940017f5, 0x8eab4: 0xf90003e0, 0x8eab8: 0x30bfe060,
    0x8eabc: 0xd503201f, 0x8eac0: 0x940017f1, 0x8eac4: 0xf90003f6,
    0x8eac8: 0x10bfe0a0, 0x8eacc: 0xd503201f, 0x8ead0: 0x940017ed,
    0x8ead4: 0x50bfe4c9, 0x8ead8: 0xd503201f, 0x8eadc: 0xa9014fe0,
    0x8eae0: 0xa90023e9, 0x8eae4: 0x70bfe060, 0x8eae8: 0xd503201f,
    0x8eaec: 0x940017d6, 0x8ec48: 0x3910e2b6, 0x8ec4c: 0x529afc28,
    0x8ec50: 0xaa1303e0, 0x8ec54: 0xaa1803e1, 0x8ec58: 0x1000005e,
    0x8ec5c: 0xd71f0ae8,
    0x60eb4: 0xd53efb28, 0x60eb8: 0x91104108, 0x60ebc: 0xf9400d09,
    0x60ec0: 0x9100013f, 0x60ec4: 0x9100e109, 0x60ec8: 0xa9400520,
    0x60ecc: 0xa9410d22, 0x60ed0: 0xa9421524, 0x60ed4: 0xa9431d26,
    0x60ed8: 0xf9400908, 0x60edc: 0xd50040bf, 0x60ee0: 0x9100011f,
    0x60ee4: 0xb000001e, 0x60ee8: 0x913b13de, 0x60eec: 0xd280001d,
    0x60ef0: 0x14005376,
    0x75cc8: 0xd503237f, 0x75ccc: 0xd10103ff, 0x75cd0: 0xa9024ff4,
    0x75cd4: 0xa9037bfd, 0x75cd8: 0x9100c3fd, 0x75cdc: 0x1017b8e8,
    0x75ce0: 0xd503201f, 0x75ce4: 0xf8bfc109, 0x75ce8: 0x367004a9,
    0x75d7c: 0x10c869c0, 0x75d80: 0xd503201f, 0x75d84: 0x94007b30,
    0x94a44: 0xd503237f, 0x94a48: 0xd10083ff, 0x94a4c: 0xa9017bfd,
    0x94a50: 0x910043fd, 0x94a54: 0x910043a8, 0x94a58: 0xf90007e8,
    0x94a5c: 0x910043a1, 0x94a60: 0x97ffff5d,
    0x94a84: 0xd503237f, 0x94a88: 0xd10083ff, 0x94a8c: 0xa9017bfd,
    0x94a90: 0x910043fd, 0x94a94: 0x910043a8, 0x94a98: 0xf90007e8,
    0x94a9c: 0x910043a1, 0x94aa0: 0x97ffff4d,
}


class _EntryPAC(OwnerPACArch):
    """A distinct nonreturning function frame, with genuine PACIBSP arithmetic."""
    def __init__(self, provider, memory, state, config, pc):
        self.SIGN_PC = pc
        self.SITES = {pc: WORDS[pc - B]}
        super().__init__(provider, memory, state, config=config)


class Event5Arch:
    """Same-world experimental APIB frames, APIA BRAA, CPU selector and SP banks.

    mode/TPIDR, effective keys and all current-world banks are execution inputs.
    Runtime fixup signing/publication is outside the target handler execution.
    """
    def __init__(self, provider, caller, memory, state, *, key_b, key_a=None, cpu_context=None):
        self.provider, self.caller, self.memory, self.state = provider, caller, memory, state
        self.key_b, self.key_a, self.cpu_context = key_b, key_a, cpu_context
        self.events = []
        self.signers = {B + p: _EntryPAC(provider, memory, state, key_b, B + p)
                        for p in (0x8e918, 0x75cc8, 0x94a44, 0x94a84)}

    def __getattr__(self, method):
        return getattr(self.provider, method)

    def _stop(self, pc, why):
        raise OwnerPACError(pc, why)

    def _bound(self, pc):
        c, _ = self.caller._selected(pc)
        if (self.caller.state is not self.state or self.caller.memory is not self.memory or
            self.memory.domain is None or self.memory.domain.backing is not self.memory.backing):
            self._stop(pc, 'NEED_SHARED_EVENT5_FRAME_MEMORY_AND_DOMAIN')
        return c

    def pac(self, pc, state, operation):
        if pc not in self.signers:
            return self.provider.pac(pc, state, operation)
        c = self._bound(pc)
        conf = self.signers[pc]._context(pc)
        if (conf != self.caller.config or conf['el'] != c['current_el'] or
            (conf['el'] == 2 and conf['guarded'] != c['guarded'])):
            self._stop(pc, 'NEED_EVENT5_APIB_CURRENT_WORLD')
        return self.signers[pc].pac(pc, state, operation)

    def read(self, pc, name):
        sites = {B + 0x8e938: 's3_6_c15_c8_0', B + 0x8e940: 's3_6_c15_c11_1',
                 B + 0x8ea9c: 'tpidr_el2', B + 0x60eb4: 's3_6_c15_c11_1'}
        if pc not in sites:
            return self.provider.read(pc, name)
        c = self._bound(pc); k = self.cpu_context
        if (name != sites[pc] or not isinstance(k, dict) or set(k) !=
            {'complete', 'world_bank', 'mode', 'tpidr_el2'} or k['complete'] is not True or
            k['world_bank'] != c['bank'] or type(k['mode']) is not int or not 0 <= k['mode'] <= M):
            self._stop(pc, 'NEED_EXPLICIT_EVENT5_CPU_REGISTER_CONTEXT')
        value = k['mode'] if name == 's3_6_c15_c8_0' else c['cpu_data_pointer']
        if name == 'tpidr_el2':
            value = k['tpidr_el2']
            if type(value) is not int or not 0 <= value <= M - 0x488 or value % 8:
                self._stop(pc, 'NEED_EXPLICIT_EVENT5_TPIDR_EL2')
        with self.memory.domain.serial_section():
            self.events.append(self.memory.domain._record(self.memory.actor, 'explicit-event5-register-read',
                pc, None, 8, register=name, value=value, world_bank=c['bank']))
        return value

    def set_sp(self, pc, value):
        if pc not in {B + p for p in (0x8e91c, 0x60ec0, 0x60ee0, 0x75ccc, 0x94a48, 0x94a88)}:
            return self.provider.set_sp(pc, value)
        if type(value) is not int or not 0 <= value <= M or value % 16:
            self._stop(pc, 'NEED_ALIGNED_EVENT5_SP_VALUE')
        self._bound(pc)
        with self.memory.domain.serial_section():
            self._bound(pc); k, active, _ = self.caller._stack(pc)
            before = self.state['sp']
            self.state['sp'] = k['sp_banks'][active] = value
            self.events.append(self.memory.domain._record(self.memory.actor, 'event5-live-sp-write',
                pc, None, 8, before=before, after=value, bank=active, world_bank=k['world_bank']))

    def write(self, pc, name, value):
        if pc != B + 0x60edc:
            return self.provider.write(pc, name, value)
        if name != 'spsel' or type(value) is not int or value != 0:
            self._stop(pc, 'NEED_TARGET_EVENT5_SPSEL_ZERO')
        self._bound(pc)
        with self.memory.domain.serial_section():
            self._bound(pc); k, outgoing, names = self.caller._stack(pc)
            old_sp, old_mode = self.state['sp'], k['pstate_sp']
            incoming = names[value]
            k['sp_banks'][outgoing] = old_sp
            k['pstate_sp'] = self.state['pstate_sp'] = value
            self.state['active_sp_bank'] = incoming
            self.state['sp'] = k['sp_banks'][incoming]
            self.events.append(self.memory.domain._record(self.memory.actor, 'pstate-spsel', pc, None, 8,
                before_mode=old_mode, after_mode=value, outgoing_bank=outgoing, incoming_bank=incoming,
                saved_live_sp=old_sp, loaded_sp=self.state['sp'], world_bank=k['world_bank']))

    def authenticate_action(self, pc, target, modifier, state):
        if pc != B + 0x8ec5c or state is not self.state:
            self._stop(pc, 'NEED_TARGET_EVENT5_BRAA_SITE_AND_FRAME')
        a = self._apia_context(pc)
        if self.memory.read(pc, pc, 4) != WORDS[0x8ec5c].to_bytes(4, 'little'):
            self._stop(pc, 'NEED_TARGET_EVENT5_BRAA_WORD')
        try:
            qarma.u64(modifier)
            result, matched = authenticate48(target, modifier, a['key_lo'], a['key_hi'],
                algorithm=a['algorithm'], version=a['version'])
        except ValueError as exc:
            self._stop(pc, 'UNSUPPORTED_EVENT5_APIA_INPUT: ' + str(exc))
        if not matched:
            # QEMU base APIA keynumber=0 error_code=1; failed combined
            # branch/exception delivery is an explicit unsupported boundary.
            if a['version'] == 'base':
                original = (target & LOW) | (HIGH if target & (1 << 55) else 0)
                result = (original & ~(3 << 61)) | (1 << 61)
            self.events.append(dict(kind='event5-action-auth-failed', pc=pc,
                                    signed_pointer=target, modifier=modifier, qemu_auth_result=result))
            self._stop(pc, 'UNSUPPORTED_EVENT5_BRAA_AUTH_FAILURE_BRANCH')
        self.events.append(self.memory.domain._record(self.memory.actor, 'event5-action-authenticated',
            pc, None, 8, signed_pointer=target, modifier=modifier, target=result, key_name='APIA',
            algorithm=a['algorithm'], version=a['version'], key_material_logged=False))
        return result

    def _apia_context(self, pc):
        """Shared finite APIA CPU/key admission; each instruction binds its own site."""
        c = self._bound(pc); a = self.key_a
        if not isinstance(a, dict) or a.get('key_name') != 'APIA' or 'enia' not in a or 'enib' in a:
            self._stop(pc, 'NEED_EXPLICIT_EVENT5_APIA_CONTEXT')
        # The enabled-key/trap/VA/feature admission rules are shared with APIB;
        # the effective APIA key remains independent and authentication uses it.
        converted = dict(a, key_name='APIB', enib=a['enia']); del converted['enia']
        if converted.get('key_scope') == 'caller-supplied-effective-APIA-for-selected-world':
            converted['key_scope'] = 'caller-supplied-effective-APIB-for-selected-world'
        conf = OwnerPACArch(None, self.memory, self.state, config=converted)._context(pc)
        if conf['el'] != c['current_el'] or (conf['el'] == 2 and conf['guarded'] != c['guarded']):
            self._stop(pc, 'NEED_EVENT5_APIA_CURRENT_WORLD')
        common = ('algorithm', 'version', 'va_bits', 'tbi', 'el', 'el2_enabled', 'hcr_api',
                  'el3_present', 'scr_api', 'fpac', 'fpaccombined', 'bti', 'gcs', 'pauth_lr', 'guarded')
        if any(conf.get(k) != self.caller.config.get(k) for k in common):
            self._stop(pc, 'NEED_SAME_EVENT5_APIA_CPU_CONTEXT')
        return a


def _word(r, pc, token):
    r.s['pc'] = B + pc
    r.a.admit_compiled_fetch(B + pc, token, r.s)
    if r.m.read(B + pc, B + pc, 4) != WORDS[pc].to_bytes(4, 'little'):
        raise OwnerPACError(B + pc, 'NEED_TARGET_EVENT5_WORD')


def _diagnostic(r, token, entry):
    """Complete 94a44/94a84 varargs wrapper, through real BL to 947d4."""
    x, s = r.x, r.s
    _word(r, entry, token); r.need_arch('pac', entry, s, 'PACIBSP')
    _word(r, entry + 4, token); r.a.set_sp(B + entry + 4, (s['sp'] - 0x20) & M)
    _word(r, entry + 8, token); r.pair(entry + 8, s['sp'] + 0x10, 29)
    _word(r, entry + 12, token); x[29] = (s['sp'] + 0x10) & M
    _word(r, entry + 16, token); x[8] = (x[29] + 0x10) & M
    _word(r, entry + 20, token); r.write(entry + 20, s['sp'] + 8, x[8])
    _word(r, entry + 24, token); x[1] = (x[29] + 0x10) & M
    _word(r, entry + 28, token); x[30] = B + entry + 32; s['pc'] = B + 0x947d4
    r.a.admit_compiled_fetch(s['pc'], token, s)
    r.stop(0x947d4, 'NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4')


def run_8e918(r, token):
    """Event-5 flags[1:0]=0 path and real malformed-row diagnostics.

    Every event-5 static row has zero flags. Other runtime flags stop at their
    actual local branch target rather than choosing the unflagged path.
    """
    x, s = r.x, r.s
    if s['pc'] != B + 0x8e918 or (x[0] & 0xffffffff) != 5:
        raise OwnerPACError(s['pc'], 'NEED_CALLER_EVENT5_ENTRY')
    _word(r, 0x8e918, token); r.need_arch('pac', 0x8e918, s, 'PACIBSP')
    _word(r, 0x8e91c, token); r.a.set_sp(B + 0x8e91c, (s['sp'] - 0xa0) & M)
    for pc, disp, first, second in ((0x8e920, 0x60, 24, 23), (0x8e924, 0x70, 22, 21),
                                   (0x8e928, 0x80, 20, 19), (0x8e92c, 0x90, 29, 30)):
        _word(r, pc, token)
        r.write(pc, s['sp'] + disp, x[first]); r.write(pc, s['sp'] + disp + 8, x[second])
    _word(r, 0x8e930, token); x[29] = (s['sp'] + 0x90) & M
    _word(r, 0x8e934, token); x[19] = x[1]
    _word(r, 0x8e938, token); x[8] = r.need_arch('read', 0x8e938, 's3_6_c15_c8_0')
    _word(r, 0x8e93c, token)
    pc = 0x8e940 if x[8] else 0x8ea9c
    _word(r, pc, token); x[21] = r.need_arch('read', pc, 's3_6_c15_c11_1' if x[8] else 'tpidr_el2')
    if pc == 0x8ea9c: _word(r, 0x8eaa0, token)
    _word(r, 0x8e944, token); x[8] = r.read(0x8e944, x[21] + 0x438, 1)
    _word(r, 0x8e948, token); r.cmp(x[8], 17, 32)
    _word(r, 0x8e94c, token)
    if s['nzcv'] & 2: return _bad_row(r, token, 0x8eaa4, 8, 0xe6b3)
    _word(r, 0x8e950, token); r.cmp(x[0] & 0xffffffff, 12, 32)
    _word(r, 0x8e954, token)
    if s['nzcv'] & 2: return _bad_row(r, token, 0x8eab4, 0, 0xe6c5)
    _word(r, 0x8e958, token); x[9] = TABLE
    _word(r, 0x8e95c, token)
    _word(r, 0x8e960, token); x[10] = x[0] & 0xffffffff
    _word(r, 0x8e964, token); x[11] = 0x180
    _word(r, 0x8e968, token); x[9] = (x[9] + (x[8] & 0xffffffff) * x[11]) & M
    _word(r, 0x8e96c, token); x[9] = (x[9] + (x[10] << 5)) & M
    _word(r, 0x8e970, token); x[22] = r.read(0x8e970, x[9], 1)
    _word(r, 0x8e974, token); r.cmp(x[22], 17, 32)
    _word(r, 0x8e978, token)
    if s['nzcv'] & 2: return _bad_row(r, token, 0x8eac4, 22, 0xe6dc)
    _word(r, 0x8e97c, token); x[23] = r.read(0x8e97c, x[9] + 8)
    _word(r, 0x8e980, token)
    if not x[23]:
        _word(r, 0x8ead4, token); x[9] = B + 0xe76e
        _word(r, 0x8ead8, token)
        _word(r, 0x8eadc, token); r.write(0x8eadc, s['sp'] + 0x10, x[0]); r.write(0x8eadc, s['sp'] + 0x18, x[19])
        _word(r, 0x8eae0, token); r.write(0x8eae0, s['sp'], x[9]); r.write(0x8eae0, s['sp'] + 8, x[8])
        _word(r, 0x8eae4, token); x[0] = B + 0xe6f3
        _word(r, 0x8eae8, token)
        _word(r, 0x8eaec, token); x[30] = B + 0x8eaf0
        return _diagnostic(r, token, 0x94a44)
    _word(r, 0x8e984, token); x[10] = r.read(0x8e984, x[9] + 0x10, 1)
    _word(r, 0x8e988, token); x[8] = r.read(0x8e988, x[9] + 0x18)
    _word(r, 0x8e98c, token); r.write(0x8e98c, x[21] + 0x410, x[10], 1)
    _word(r, 0x8e990, token)
    if x[8] & 1: r.stop(0x8e99c, 'NEED_EVENT5_FLAG0_LOCAL_PATH')
    _word(r, 0x8e994, token); x[24] = 0
    _word(r, 0x8e998, token)
    _word(r, 0x8ea1c, token)
    if x[8] & 2: r.stop(0x8ea20, 'NEED_EVENT5_FLAG1_LOCAL_PATH')
    _word(r, 0x8ec48, token); r.write(0x8ec48, x[21] + 0x438, x[22], 1)
    _word(r, 0x8ec4c, token); x[8] = 0xd7e1
    _word(r, 0x8ec50, token); x[0] = x[19]
    _word(r, 0x8ec54, token); x[1] = x[24]
    _word(r, 0x8ec58, token); x[30] = B + 0x8ec60
    s['pc'] = B + 0x8ec5c
    return resume_8ec5c(r, token)


def _bad_row(r, token, pc, index, message):
    _word(r, pc, token); r.write(pc, r.s['sp'], r.x[index])
    _word(r, pc + 4, token); r.x[0] = B + message
    _word(r, pc + 8, token)
    _word(r, pc + 12, token); r.x[30] = B + pc + 16
    return _diagnostic(r, token, 0x94a84)


def resume_8ec5c(r, token):
    if r.s['pc'] != B + 0x8ec5c:
        raise OwnerPACError(r.s['pc'], 'NEED_EVENT5_ACTION_AUTH_RESUME_PC')
    _word(r, 0x8ec5c, token)
    target = r.a.authenticate_action(B + 0x8ec5c, r.x[23], r.x[8], r.s)
    r.s['pc'] = target
    if target != ACTION:
        r.stop(target - B, 'NEED_OTHER_EVENT5_ACTION_BODY')
    return action_60eb4(r, token)


def action_60eb4(r, token):
    """All sixteen reachable instructions of the nonreturning state-2 action."""
    x, s = r.x, r.s
    if s['pc'] != ACTION: raise OwnerPACError(s['pc'], 'NEED_EVENT5_ACTION_ENTRY')
    _word(r, 0x60eb4, token); x[8] = r.need_arch('read', 0x60eb4, 's3_6_c15_c11_1')
    _word(r, 0x60eb8, token); x[8] = (x[8] + 0x410) & M
    _word(r, 0x60ebc, token); x[9] = r.read(0x60ebc, x[8] + 0x18)
    _word(r, 0x60ec0, token); r.a.set_sp(B + 0x60ec0, x[9])
    _word(r, 0x60ec4, token); x[9] = (x[8] + 0x38) & M
    for pc, i in ((0x60ec8, 0), (0x60ecc, 2), (0x60ed0, 4), (0x60ed4, 6)):
        _word(r, pc, token); x[i], x[i + 1] = r.restore(pc, x[9] + i * 8)
    _word(r, 0x60ed8, token); x[8] = r.read(0x60ed8, x[8] + 0x10)
    _word(r, 0x60edc, token); r.need_arch('write', 0x60edc, 'spsel', 0)
    _word(r, 0x60ee0, token); r.a.set_sp(B + 0x60ee0, x[8])
    _word(r, 0x60ee4, token); x[30] = B + 0x61000
    _word(r, 0x60ee8, token); x[30] = (x[30] + 0xec4) & M
    _word(r, 0x60eec, token); x[29] = 0
    _word(r, 0x60ef0, token); s['pc'] = B + 0x75cc8
    r.trace.append(dict(kind='event5-restored-tail-branch', pc=hex(B + 0x60ef0),
        target=hex(s['pc']), arguments=list(x[:8]), sp=hex(s['sp']), fp=hex(x[29]),
        lr=hex(x[30]), pstate_sp=s['pstate_sp'], active_sp_bank=s['active_sp_bank']))
    return entry_75cc8(r, token)


def entry_75cc8(r, token):
    """Real guard and diagnostic; the bit14-set initialization body stays local."""
    x, s = r.x, r.s
    admission = getattr(r.a, 'admit_75cc8_entry', None)
    if callable(admission): admission(B + 0x75cc8)
    _word(r, 0x75cc8, token); r.need_arch('pac', 0x75cc8, s, 'PACIBSP')
    _word(r, 0x75ccc, token); r.a.set_sp(B + 0x75ccc, (s['sp'] - 0x40) & M)
    _word(r, 0x75cd0, token); r.write(0x75cd0, s['sp'] + 0x20, x[20]); r.write(0x75cd0, s['sp'] + 0x28, x[19])
    _word(r, 0x75cd4, token); r.pair(0x75cd4, s['sp'] + 0x30, 29)
    _word(r, 0x75cd8, token); x[29] = (s['sp'] + 0x30) & M
    _word(r, 0x75cdc, token); x[8] = B + 0xa53f8
    _word(r, 0x75ce0, token)
    _word(r, 0x75ce4, token); x[9] = r.acquire_read(B + 0x75ce4, x[8], 8)
    _word(r, 0x75ce8, token)
    if x[9] & (1 << 14):
        continuation = getattr(r.a, 'run_75cec', None)
        if callable(continuation): return continuation(r, token)
        r.stop(0x75cec, 'NEED_LOCAL_BIT14_SET_INITIALIZATION_BODY')
    _word(r, 0x75d7c, token); x[0] = B + 0x6ab4
    _word(r, 0x75d80, token)
    _word(r, 0x75d84, token); x[30] = B + 0x75d88
    return _diagnostic(r, token, 0x94a44)
