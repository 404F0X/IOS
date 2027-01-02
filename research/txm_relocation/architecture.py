"""Two target IA operations and an explicit pending SVC boundary."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('txm_relocation_qarma', Path(__file__).resolve().parents[1] / 'txm_pacia/qarma.py')
qarma = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qarma)
B = 0xfffffff017000000
SIGN, AUTH = B + 0x540b8, B + 0x50e84
WORDS = {SIGN: 0xd503211f, AUTH: 0xd73f0911}
LOW = (1 << 48) - 1
HIGH = qarma.MASK ^ LOW


class RelocationArch:
    """PACIA1716(pointer=X17,modifier=X16); BLRAA(pointer=X8,modifier=X17).

    Keys are explicitly supplied effective IA inputs. Actual M4 key selection,
    implementation-defined algorithm and runtime registers remain unbound.
    Authentication mismatch stops before the combined branch; invalid-target
    exception routing is outside this supported subset.
    """
    def __init__(self, provider, bus, *, signing=None, authentication=None):
        self.provider, self.bus = provider, bus
        self.signing, self.authentication = signing, authentication
        self.events = []

    def context(self, pc):
        c = self.signing if pc == SIGN else self.authentication
        required = {'algorithm', 'key_lo', 'key_hi', 'va_bits', 'tbi', 'version',
                    'el', 'enia', 'el2_enabled', 'hcr_api', 'el3_present', 'scr_api',
                    'bti', 'gcs', 'pauth_lr'}
        if not isinstance(c, dict) or set(c) != required:
            raise KeyError(('NEED_EXPLICIT_EFFECTIVE_IA_CONTEXT', pc))
        if (type(c['va_bits']) is not int or c['va_bits'] != 48 or c['tbi'] is not False or
            type(c['el']) is not int or c['el'] != 1 or
            any(type(c[k]) is not bool for k in ('enia', 'el2_enabled', 'hcr_api', 'el3_present', 'scr_api', 'bti', 'gcs', 'pauth_lr')) or
            any(c[k] for k in ('bti', 'gcs', 'pauth_lr'))):
            raise KeyError(('UNSUPPORTED_RELOCATION_IA_CONTEXT', pc))
        if not c['enia'] or (c['el2_enabled'] and not c['hcr_api']) or (c['el3_present'] and not c['scr_api']):
            raise KeyError(('NEED_ENABLED_UNTRAPPED_RELOCATION_IA', pc))
        return c

    def operation(self, pc, word, pointer, modifier):
        if pc == B + 0x5805c:
            if word != 0xd4000001 or self.bus.code.get(pc) != word.to_bytes(4, 'little'):
                raise KeyError(('NEED_TARGET_TXM_SVC_WORD', pc, word))
            self.events.append(dict(kind='svc-pending', pc=pc, message=pointer,
                                    call_number=modifier, exception_delivered=False))
            raise KeyError(('NEED_TXM_SVC_EXCEPTION_CONTEXT', pc))
        if pc not in WORDS:
            return self.provider.operation(pc, word, pointer, modifier)
        if word != WORDS[pc] or self.bus.code.get(pc) != word.to_bytes(4, 'little'):
            raise KeyError(('NEED_TARGET_RELOCATION_IA_WORD', pc, word))
        c = self.context(pc)
        try:
            if pc == SIGN:
                result = qarma.sign_canonical48(pointer, modifier, c['key_lo'], c['key_hi'],
                                                algorithm=c['algorithm'], version=c['version'])
            else:
                qarma.u64(pointer)
                original = (pointer & LOW) | (HIGH if pointer & (1 << 55) else 0)
                expected = qarma.sign_canonical48(original, modifier, c['key_lo'], c['key_hi'],
                                                  algorithm=c['algorithm'], version=c['version'])
                if pointer != expected:
                    self.events.append(dict(kind='authentication-rejected', pc=pc, pointer=pointer,
                                            modifier=modifier, branch_taken=False))
                    raise KeyError(('UNSUPPORTED_BLRAA_AUTH_FAILURE_BRANCH', pc))
                result = original
        except ValueError as exc:
            raise KeyError(('UNSUPPORTED_RELOCATION_IA_INPUT', pc, str(exc))) from exc
        self.events.append(dict(kind='relocation-signed' if pc == SIGN else 'callback-authenticated',
                                pc=pc, word=word, pointer=pointer, modifier=modifier, result=result,
                                algorithm=c['algorithm'], version=c['version'], key_material_logged=False))
        return result
