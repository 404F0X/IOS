"""Constructor PACIA requires explicit algorithm/key/configuration authority."""
from qarma import sign_canonical48

B = 0xfffffff017000000
SITES = {B + x for x in (0x1b378, 0x1b38c, 0x1b3e8, 0x1b3fc, 0x1b41c,
                         0x1b438, 0x1b44c, 0x1b468, 0x1b47c)}


class PACIAArch:
    def __init__(self, provider, bus, *, config=None):
        self.provider, self.bus, self.config = provider, bus, config
        self.events = []

    def operation(self, pc, word, pointer, modifier):
        if pc not in SITES:
            return self.provider.operation(pc, word, pointer, modifier)
        c = self.config
        required = {'algorithm', 'key_lo', 'key_hi', 'va_bits', 'tbi', 'version',
                    'el', 'enia', 'el2_enabled', 'hcr_api', 'el3_present', 'scr_api'}
        if not isinstance(c, dict) or set(c) != required:
            raise KeyError(('NEED_EXPLICIT_PACIA_CONTEXT', pc))
        if word != 0xdac10230 or self.bus.code.get(pc) != word.to_bytes(4, 'little'):
            raise KeyError(('NEED_TARGET_PACIA_WORD', pc, word))
        if (c['va_bits'] != 48 or c['tbi'] is not False or type(c['el']) is not int or
                c['el'] != 1 or any(type(c[k]) is not bool for k in
                                   ('enia', 'el2_enabled', 'hcr_api', 'el3_present', 'scr_api'))):
            raise KeyError(('UNSUPPORTED_PACIA_TRANSLATION_CONTEXT', pc))
        if not c['enia'] or (c['el2_enabled'] and not c['hcr_api']) or (c['el3_present'] and not c['scr_api']):
            raise KeyError(('NEED_ENABLED_UNTRAPPED_PACIA', pc))
        try:
            signed = sign_canonical48(pointer, modifier, c['key_lo'], c['key_hi'],
                                      algorithm=c['algorithm'], version=c['version'])
        except ValueError as exc:
            raise KeyError(('UNSUPPORTED_PACIA_CONFIG', pc, str(exc))) from exc
        self.events.append(dict(pc=pc, word=word, pointer=pointer, modifier=modifier,
                                result=signed, algorithm=c['algorithm'], version=c['version'],
                                va_bits=48, tbi=False, key_material_logged=False))
        return signed
