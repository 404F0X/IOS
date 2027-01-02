"""Same-backing panic translation with explicit serial order and APIB inputs."""
from pathlib import Path
import sys

R = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(R / 'txm_sptm_panic'))
sys.path.insert(0, str(R.parent))
from check import Bus as BaseBus
from panic_target import B
from research.sptm.ordered_memory import OrderedMemory, SerialOrderDomain
from research.sptm.owner_pac import OwnerPACArch, OwnerPACError


class _Backing:
    def __init__(self, bus): self.bus = bus

    def read(self, pc, address, width):
        self.bus.pc = pc
        return BaseBus.read(self.bus, address, width)

    def write(self, pc, address, data):
        self.bus.pc = pc
        return BaseBus.write(self.bus, address, data)


class Bus(BaseBus):
    def __init__(self, sources, code, memory, *, ordered=True):
        super().__init__(sources, code, memory)
        backing = _Backing(self)
        self.domain = SerialOrderDomain(backing, name='explicit-serial-panic-translation') if ordered else None
        self.ordered = OrderedMemory(backing, self.domain, actor='SPTM-panic-receiver')

    def read(self, address, width):
        return b''.join(self.ordered.read(self.pc, address + k, min(8, width - k))
                        for k in range(0, width, 8))

    def write(self, address, data):
        for k in range(0, len(data), 8):
            self.ordered.write(self.pc, address + k, data[k:k + 8])


class _PAC(OwnerPACArch):
    SIGN_PC = B + 0x87a74
    SITES = {SIGN_PC: 0xd503237f, B + 0x87b34: 0xd65f0fff}

    def __init__(self, provider, memory, state, *, config, sign_pc=None, return_pc=None):
        if sign_pc is not None:
            self.SIGN_PC = sign_pc
            self.SITES = {sign_pc: 0xd503237f, return_pc: 0xd65f0fff}
        super().__init__(provider, memory, state, config=config)


class TranslationArch:
    def __init__(self, bus, projection, *, config):
        self.bus, self.projection = bus, projection
        # This is the two-operand PAC operation state; the executor owns Frame.
        self.operands = {'x': [0] * 31, 'sp': 0}
        self.signer = _PAC(self, bus.ordered, self.operands, config=config)
        self.signers = [self.signer] + [_PAC(self, bus.ordered, self.operands, config=config,
                        sign_pc=B + sign, return_pc=B + ret)
                        for sign, ret in ((0x8c08c, 0x8c150), (0x86694, 0x86794))]
        self.pac_sites = {site: signer for signer in self.signers for site in signer.SITES}

    def operation(self, pc, word, a, b):
        if self.bus.code.get(pc) != word.to_bytes(4, 'little'):
            raise KeyError(('different translation target word', pc))
        self.bus.pc = pc
        try:
            if pc in self.pac_sites:
                signer = self.pac_sites[pc]
                self.operands['x'][30], self.operands['sp'] = a, b
                result = signer.pac(pc, self.operands,
                                    'PACIBSP' if pc == signer.SIGN_PC else 'RETAB')
                return self.operands['x'][30] if result is None else result
            if pc in {B + p for p in (0x87a94, 0x8c0ec, 0x86708, 0x86850)}:
                if a != B + 0xa53f8 or b != 8:
                    raise KeyError(('wrong acquire operands', a, b))
                return self.bus.ordered.acquire_read(pc, a, b)
            return self.projection.operation(pc, word, a, b)
        except (OwnerPACError, RuntimeError) as exc:
            raise KeyError(str(exc)) from exc
