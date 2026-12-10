"""Explicit serial execution subset: ordered reads plus RCpc events.

This is a controlled serial schedule, not a complete RCpc implementation.
A domain is an explicit caller
contract: accesses to its backing memory during execution go through this domain.
No read-from or propagation relation is inferred from equal numeric values.
"""
from contextlib import contextmanager
from threading import RLock


class OrderedMemoryError(RuntimeError):
    """Required order domain or current backing value is unavailable."""


class SerialOrderDomain:
    def __init__(self, backing, *, name):
        if not isinstance(name, str) or not name.strip():
            raise ValueError('an explicit order-domain name is required')
        self.backing = backing
        self.name = name
        self.events = []
        self._lock = RLock()

    @contextmanager
    def serial_section(self):
        """Caller-selected indivisible section in this finite execution schedule."""
        with self._lock:
            yield

    def _record(self, actor, kind, pc, address, width, **fields):
        event = dict(sequence=len(self.events) + 1, domain=self.name, actor=actor,
                     kind=kind, pc=pc, address=address, width=width, **fields)
        self.events.append(event)
        return event

    def target_release(self, *, actor, pc, address, width, source, **fields):
        """Annotate a source-identified target publication after its actual RMW.

        The executor must hold serial_section across its RMW and this annotation.
        This event changes no memory and establishes no cross-domain relation.
        """
        with self._lock:
            return self._record(actor, 'target-release-publication', pc, address,
                                width, order='release', source=source, **fields)


class OrderedMemory:
    """Preserve the backing object; add ordered events without cached read values.

    Existing protocol: read(pc,address,width)->bytes; write(pc,address,bytes);
    atomic(pc,op,address,width,expected,desired,order)->observed integer. Atomics
    retain the backing provider's effect/authority and are never replaced here.
    With no domain, ordinary operations delegate unchanged and acquire stops.
    """
    def __init__(self, backing, domain, *, actor):
        if domain is not None and (not isinstance(domain, SerialOrderDomain)
                                   or domain.backing is not backing):
            raise ValueError('order domain must own this same backing object')
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError('an explicit actor is required')
        self.backing = backing
        self.domain = domain
        self.actor = actor
        self.faults = []

    def _bytes(self, pc, address, width):
        if not isinstance(width, int) or width <= 0:
            raise ValueError('memory width must be positive')
        value = self.backing.read(pc, address, width)
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise OrderedMemoryError('NEED_MEMORY_VALUE: exact-width backing bytes required')
        value = bytes(value)
        if len(value) != width:
            raise OrderedMemoryError('NEED_MEMORY_VALUE: exact-width backing bytes required')
        return value

    def read(self, pc, address, width):
        if self.domain is None:
            return self.backing.read(pc, address, width)
        with self.domain.serial_section():
            value = self._bytes(pc, address, width)
            self.domain._record(self.actor, 'read', pc, address, width,
                                value=value.hex(), order='ordinary')
            return value

    def write(self, pc, address, value):
        if self.domain is None:
            return self.backing.write(pc, address, value)
        with self.domain.serial_section():
            result = self.backing.write(pc, address, value)
            self.domain._record(self.actor, 'write', pc, address, len(value),
                                value=bytes(value).hex(), order='ordinary')
            return result

    def atomic(self, pc, op, address, width, expected, desired, order):
        if self.domain is None:
            return self.backing.atomic(pc, op, address, width, expected, desired, order)
        with self.domain.serial_section():
            observed = self.backing.atomic(pc, op, address, width, expected, desired, order)
            if not isinstance(observed, int) or not 0 <= observed < 1 << (8 * width):
                raise OrderedMemoryError('NEED_MEMORY_VALUE: invalid atomic observation')
            self.domain._record(self.actor, 'atomic', pc, address, width, op=op,
                                expected=expected, desired=desired, observed=observed,
                                order=order, authority='backing.atomic')
            return observed

    def acquire_read(self, pc, address, width):
        if self.domain is None:
            reason = 'NEED_ORDER_DOMAIN acquire_read'
            self.faults.append(dict(kind='fault', operation='acquire-read', pc=pc,
                                    address=address, width=width, reason=reason))
            raise OrderedMemoryError(reason)
        with self.domain.serial_section():
            try:
                value = self._bytes(pc, address, width)
            except (OrderedMemoryError, KeyError, ValueError, TypeError, IndexError, OSError) as exc:
                reason = (str(exc) if isinstance(exc, OrderedMemoryError) else
                          'NEED_MEMORY_VALUE acquire_read: ' + type(exc).__name__)
                event = self.domain._record(self.actor, 'fault', pc, address, width,
                                            operation='acquire-read', reason=reason)
                self.faults.append(event)
                raise OrderedMemoryError(reason) from exc
            observed = int.from_bytes(value, 'little')
            self.domain._record(self.actor, 'completed-acquire', pc, address, width,
                                value=value.hex(), observed=observed, order='RCpc-acquire')
            return observed
