"""Explicit register-storage projection; no GXF delivery or MMU effects."""
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM


class RegisterProjection:
    def __init__(self, code, registers, banks, *, spsel):
        if type(spsel) is not int or spsel not in (0, 1):
            raise ValueError('explicit selected stack bank required')
        self.code = code
        self.registers = dict(registers)
        self.banks = dict(banks)
        self.spsel = spsel
        self.pan = None
        self.events = []
        self.cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def fork(self):
        result = RegisterProjection(self.code, self.registers, self.banks, spsel=self.spsel)
        result.spsel, result.pan = self.spsel, self.pan
        result.events = [list(event) for event in self.events]
        return result

    def operation(self, pc, word, a, b):
        if self.code.get(pc) != word.to_bytes(4, 'little'):
            raise KeyError(('different target word', pc))
        i = next(self.cs.disasm(self.code[pc], pc))
        parts = i.op_str.split(', ')
        if i.mnemonic == 'mrs':
            name = parts[1]
            value = self.spsel if name == 'spsel' else self.registers[name]
            self.events.append(['read', pc, name, value])
            return value
        if i.mnemonic == 'msr':
            name = parts[0]
            if name == 'pan':
                assert parts[1] == '#0'
                self.pan = 0
                self.events.append(['write', pc, name, 0])
            elif name == 'spsel':
                mode = int(parts[1].removeprefix('#'), 0)
                if set(self.banks) != {0, 1} or mode not in (0, 1):
                    raise KeyError(('NEED_COMPLETE_EXPLICIT_STACK_BANKS', pc))
                if any(type(v) is not int or not 0 <= v < 1 << 64 or v % 16
                       for v in (*self.banks.values(), a)):
                    raise KeyError(('NEED_ALIGNED_STACK_BANKS', pc))
                self.banks[self.spsel] = a
                self.spsel = mode
                self.events.append(['select-sp', pc, mode, a, self.banks[mode]])
                return self.banks[mode]
            elif name in self.registers:
                self.registers[name] = a
                self.events.append(['write', pc, name, a])
            else:
                raise KeyError(('NEED_DECLARED_REGISTER_SLOT', pc, name))
            return 0
        raise KeyError(('UNSUPPORTED_ARCHITECTURE_EFFECT', pc, i.mnemonic))
