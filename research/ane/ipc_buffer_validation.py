"""Target H16 ANE IPC validation fragment, VA 0x19224..0x1923c.

Caller supplies registers and memory. This six-instruction fragment returns at
one of its two assertion blocks or at the following command-state calculation.
"""
import struct

from ane_inspect import macho

ENTRY = 0x19224
WORDS = (0xb9401288, 0x7100111f, 0x540006a2,
         0xb9401a89, 0x7100253f, 0x540007e2)


def read_va(image, segments, va, size):
    for segment in segments:
        start = int(segment['vmaddr'], 16)
        if start <= va and va+size <= start+segment['filesize']:
            offset = segment['fileoff']+va-start
            return image[offset:offset+size]
    raise ValueError(f'VA {va:#x}+{size:#x} is not file-backed')


def bind_target(image):
    parsed = macho(image)
    expected_uuid = 'ccdf9835-1b7b-3e14-b2f9-a57ed24f0167'
    if parsed is None or parsed['uuid'] != [expected_uuid]:
        raise ValueError('different target ANE image')
    code = read_va(image, parsed['segments'], ENTRY, len(WORDS)*4)
    if struct.unpack('<6I', code) != WORDS:
        raise ValueError('target IPC validation instructions differ')
    assertion = b'pCmd->bufNbr <= maxAneIpcBufMsg\0'
    if read_va(image, parsed['segments'], 0xb6f80, len(assertion)) != assertion:
        raise ValueError('target buffer-count assertion differs')
    return dict(entry=hex(ENTRY), words=[hex(w) for w in WORDS],
                buffer_count_offset='0x18', accepted_buffer_count=[0, 8],
                first_index_offset='0x10', accepted_first_index=[0, 3])


def subtract_flags(left, right):
    result = (left-right) & 0xffffffff
    negative = result >> 31
    zero = int(result == 0)
    carry = int(left >= right)
    overflow = int(bool((left ^ right) & (left ^ result) & 0x80000000))
    return negative << 31 | zero << 30 | carry << 29 | overflow << 28


def run(state, read_u32):
    """Mutate full caller state; read_u32(pc, address) supplies exact memory.

    On a memory exception, preserve the current PC and all prior effects. The
    assertion destinations are handoffs; diagnostic code is outside this body.
    """
    if state['pc'] != ENTRY or len(state['x']) != 31:
        raise ValueError('expected fragment entry and 31 caller registers')
    x = state['x']
    x[8] = read_u32(ENTRY, (x[20]+0x10) & ((1 << 64)-1)) & 0xffffffff
    state['pc'] = 0x19228
    state['nzcv'] = subtract_flags(x[8], 4)
    state['pc'] = 0x1922c
    if state['nzcv'] & (1 << 29):
        state['pc'] = 0x19300
        return 'first-index-assertion'
    state['pc'] = 0x19230
    x[9] = read_u32(0x19230, (x[20]+0x18) & ((1 << 64)-1)) & 0xffffffff
    state['pc'] = 0x19234
    state['nzcv'] = subtract_flags(x[9], 9)
    state['pc'] = 0x19238
    if state['nzcv'] & (1 << 29):
        state['pc'] = 0x19334
        return 'buffer-count-assertion'
    state['pc'] = 0x1923c
    return 'continue-command-state'
