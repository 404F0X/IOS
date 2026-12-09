"""Explicit register banks, VA48 XPACI, relaxed CASH, and serial DMB ISH."""
from pathlib import Path
import json
import sys

R = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(R / 'txm_panic_translation'))
sys.path.insert(0, str(R / 'txm_sptm_panic'))
from projection import RegisterProjection
from panic_target import B
from runtime import Bus as OrderedBus
from receiver_adapter import load_abi

MASK = (1 << 64) - 1
LOW = (1 << 48) - 1
OWNER = B + 0x9c014


class Bus(OrderedBus):
    def __init__(self, sources, code, memory, *, cas_failure_writeback=None, ordered=True):
        super().__init__(sources, code, memory, ordered=ordered)
        self.cas_failure_writeback = cas_failure_writeback

    def compare_exchange_halfword(self, pc, address, expected, desired):
        if self.domain is None:
            raise KeyError('NEED_PANIC_CAS_ORDER_DOMAIN')
        if address != OWNER:
            raise KeyError(('NEED_ACTUAL_PANIC_OWNER_ADDRESS', address))
        self.pc = pc
        with self.domain.serial_section():
            observed = int.from_bytes(self.read(address, 2), 'little')
            if observed == expected & 0xffff:
                self.write(address, (desired & 0xffff).to_bytes(2, 'little'))
            elif self.cas_failure_writeback == 'observed-value':
                # Explicit concrete backend profile; never a generic no-op-write
                # trace filter. This write retains ordinary permission/fault effects.
                self.write(address, observed.to_bytes(2, 'little'))
            elif self.cas_failure_writeback != 'none':
                raise KeyError('NEED_EXPLICIT_FAILED_CAS_WRITEBACK_PROFILE')
            self.record_cas(pc, address, expected, desired, observed)
            return observed

    def record_cas(self, pc, address, expected, desired, observed):
        self.domain._record(self.ordered.actor, 'target-cas', pc, address, 2,
            expected=expected & 0xffff, desired=desired & 0xffff, observed=observed,
            exchanged=observed == expected & 0xffff, order='relaxed',
            failed_writeback=(observed != expected & 0xffff and
                              self.cas_failure_writeback == 'observed-value'))


class PanicProjection(RegisterProjection):
    def __init__(self, code, registers, banks, *, spsel, pointer_profile, dmb_inventory):
        super().__init__(code, registers, banks, spsel=spsel)
        self.pointer_profile, self.dmb_inventory = pointer_profile, dmb_inventory
        self.daif = None

    def synchronize_sp(self, pc, value):
        if self.spsel not in self.banks or type(value) is not int or not 0 <= value <= MASK or value % 16:
            raise KeyError(('NEED_BOUND_ALIGNED_PANIC_STACK', pc))
        self.banks[self.spsel] = value
        self.events.append(['working-sp', pc, self.spsel, value])
        return value

    def operation(self, pc, word, a, b):
        if self.code.get(pc) != word.to_bytes(4, 'little'):
            raise KeyError(('different panic dispatch word', pc))
        if pc == B + 0x61008:
            self.daif = 0x3c0  # All four DAIF mask bits are explicitly set.
            self.events.append(['write', pc, 'daif', self.daif])
            return 0
        if pc in (B + 0x6101c, B + 0x61058):
            return self.synchronize_sp(pc, a)
        if pc == B + 0x61020:
            if self.pointer_profile != dict(va_bits=48, tbi=False, address_type='instruction'):
                raise KeyError('NEED_EXPLICIT_XPACI_VA_PROFILE')
            # QEMU v9.2 pauth_strip -> pauth_original_ptr, VA48/TBI off.
            value = a | (MASK ^ LOW) if a & (1 << 55) else a & LOW
            self.events.append(['strip-instruction-pointer', pc, a, value])
            return value
        if pc == B + 0x61044:
            if self.spsel != 1 or 0 not in self.banks:
                raise KeyError('NEED_INACTIVE_SP_EL0_BANK')
            value = self.banks[0]
            self.events.append(['read', pc, 'sp_el0', value])
            return value
        return super().operation(pc, word, a, b)


class DispatchArch:
    def __init__(self, bus, projection):
        self.bus, self.projection = bus, projection

    def operation(self, pc, word, a, b):
        if self.bus.code.get(pc) != word.to_bytes(4, 'little'):
            raise KeyError(('different panic dispatch word', pc))
        self.bus.pc = pc
        if pc == B + 0x61074:
            return self.bus.compare_exchange_halfword(pc, b, a & 0xffffffff, a >> 32)
        if pc == B + 0x61098:
            if self.projection.dmb_inventory != dict(
                    complete=True, ordinary_memory='same-domain-synchronous-serial',
                    other_async_operations=[]):
                raise KeyError('NEED_COMPLETE_PANIC_DMB_INVENTORY')
            if self.bus.domain is None:
                raise KeyError('NEED_PANIC_DMB_ORDER_DOMAIN')
            with self.bus.domain.serial_section():
                self.bus.domain._record(self.bus.ordered.actor, 'target-dmb', pc, None, 0,
                    scope='ISH', access='all', contract='synchronous-serial-normal-memory')
            return 0
        return self.projection.operation(pc, word, a, b)


def resume(bus, arch, frame, *, artifact_root, map_directory, boundary=B + 0x8e918):
    """Execute the current PC without installing an entry state or service result."""
    if not isinstance(arch, DispatchArch) or arch.bus is not bus:
        raise ValueError('panic architecture must own the same bus')
    directory = Path(map_directory)
    receipt = json.loads((directory / 'source-receipt.json').read_text())
    code = dict(bus.code)
    for fn in receipt['functions']:
        for row in fn['words']:
            pc, raw = int(row[0], 16), bytes.fromhex(row[1])
            if pc in code and code[pc] != raw:
                raise ValueError(('conflicting panic dispatch word', pc))
            code[pc] = raw
    abi = load_abi(Path(artifact_root))
    engine = abi.Native(bus, arch, frame, directory / 'map.so')
    bus.code = arch.projection.code = code
    stop = engine.run(boundary)
    return dict(stop=stop, pc=frame.pc, error=frame.error, detail=frame.detail,
                reached_boundary=stop is None and frame.pc == boundary)
