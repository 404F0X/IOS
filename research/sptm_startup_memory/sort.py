"""Complete target qsort closure and pmap-range comparator on the live Frame.

SortMixin cooperates with StartupArch/AllocationArch. Keys and selected world
are existing explicit APIA/APIB experiment inputs. Code pointers are genuinely
signed and authenticated; missing/bad contexts retain their original PC.
"""
from research.sptm import startup
from research.sptm.owner_pac import authenticate48, qarma
from .sort_words import WORDS, FUNCTION_ENTRIES

B = startup.B
COMPARATOR = B+0x86660
MODIFIER = 0xe4fe


class SortMixin:
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(self.code_words)
        self.code_words.update(WORDS)
        self.function_entries = tuple(sorted(set(self.function_entries) | set(FUNCTION_ENTRIES)))

    def sign_code_pointer(self, pc, word, target, modifier, state):
        if ((pc, word, target, modifier) != (B+0x8a224, 0xdac10230, COMPARATOR, MODIFIER) or
            state is not self.state or state['x'][16] != target or state['x'][17] != modifier):
            self._stop(pc, 'NEED_TARGET_SORT_COMPARATOR_PACIA')
        if self.memory.read(pc, pc, 4) != word.to_bytes(4, 'little'):
            self._stop(pc, 'NEED_TARGET_SORT_PACIA_WORD')
        a = self._apia_context(pc)
        result = qarma.sign_canonical48(target, modifier, a['key_lo'], a['key_hi'],
            algorithm=a['algorithm'], version=a['version'])
        self.events.append(self.memory.domain._record(self.memory.actor, 'sort-code-pointer-signed',
            pc, None, 8, target=target, modifier=modifier, signed_pointer=result,
            key_name='APIA', key_material_logged=False))
        return result

    def authenticated_call(self, pc, word, pointer, modifier, state):
        row = WORDS.get(pc-B)
        if (state is not self.state or row is None or row[0] != word or
            row[1] not in ('blraa x8, x17', 'blraa x22, x17') or modifier != MODIFIER):
            self._stop(pc, 'NEED_TARGET_SORT_BLRAA')
        if self.memory.read(pc, pc, 4) != word.to_bytes(4, 'little'):
            self._stop(pc, 'NEED_TARGET_SORT_BLRAA_WORD')
        a = self._apia_context(pc)
        try:
            result, matched = authenticate48(pointer, modifier, a['key_lo'], a['key_hi'],
                algorithm=a['algorithm'], version=a['version'])
        except ValueError as exc:
            self._stop(pc, 'NEED_VALID_SORT_APIA_OPERAND: '+str(exc))
        if not matched:
            self.events.append(self.memory.domain._record(self.memory.actor, 'sort-comparator-auth-failed',
                pc, None, 8, signed_pointer=pointer, modifier=modifier, branch_executed=False))
            self._stop(pc, 'NEED_SORT_COMPARATOR_AUTHENTICATION')
        if result != COMPARATOR:
            self._stop(pc, 'NEED_IMPLEMENTED_SORT_COMPARATOR_'+format(result, 'X'))
        self.events.append(self.memory.domain._record(self.memory.actor, 'sort-comparator-authenticated',
            pc, None, 8, signed_pointer=pointer, modifier=modifier, target=result,
            continuation=pc+4, key_name='APIA', key_material_logged=False))
        return result


def resume(route, token, *, return_pc=B+0x8a234, limit=300000):
    return startup.execute(route, token, route.s['pc']-B, return_pc=return_pc, limit=limit)
