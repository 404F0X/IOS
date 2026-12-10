"""The two target log atomics in an explicit single-backing serial schedule.

This hook implements exact u32 read/modify/write and old-value return. Release
annotates already completed writes through this bus. Cross-domain propagation
and asynchronous memory providers are outside this finite backend contract.
"""
from threading import RLock

B = 0xfffffff017000000
ALLOCATE = B + 0x1cd64
PUBLISH = B + 0x1cdf8


def serial_bus(base):
    class SerialLogBus(base):
        def __init__(self, raw, parsed, *, completion_contract):
            super().__init__(raw, parsed)
            if completion_contract != 'serial-synchronous':
                raise ValueError('explicit serial-synchronous backing contract required')
            self.completion_contract = completion_contract
            self.serial_lock = RLock()
            self.completed_writes = []
            self.atomic_events = []

        def read(self, address, width):
            with self.serial_lock:
                return super().read(address, width)

        def write(self, address, value):
            with self.serial_lock:
                result = super().write(address, value)
                self.completed_writes.append(dict(pc=self.pc, address=address,
                                                  width=len(value), value=bytes(value).hex()))
                return result

    return SerialLogBus


class SerialLogArch:
    def __init__(self, provider, bus):
        if bus.completion_contract != 'serial-synchronous':
            raise ValueError('explicit serial-synchronous backing contract required')
        self.provider, self.bus = provider, bus

    def operation(self, pc, word, address, addend):
        expected = {ALLOCATE: (0xb82a0129, B + 0x5c364, 'relaxed'),
                    PUBLISH: (0xb8690108, B + 0x5c368, 'release')}
        if pc not in expected:
            return self.provider.operation(pc, word, address, addend)
        encoding, destination, order = expected[pc]
        if (word != encoding or address != destination or address & 3 or
                not 0 <= addend < 1 << 32 or
                self.bus.code.get(pc) != word.to_bytes(4, 'little')):
            raise KeyError(('unsupported target log atomic', pc, word, address, addend))
        with self.bus.serial_lock:
            self.bus.pc = pc
            value = bytes(self.bus.read(address, 4))
            if len(value) != 4:
                raise KeyError(('exact u32 atomic read required', pc, address))
            old = int.from_bytes(value, 'little')
            new = (old + addend) & 0xffffffff
            self.bus.write(address, new.to_bytes(4, 'little'))
            self.bus.atomic_events.append(dict(pc=pc, word=word, address=address,
                                               width=4, old=old, new=new, addend=addend,
                                               order=order,
                                               prior_completed_write_calls=len(self.bus.completed_writes),
                                               authority='same-backing serial-synchronous'))
            return old
