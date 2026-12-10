"""Local target getPhysicalAddress wrapper and its one map-method callee.

Memory, authenticated pointers, TPIDR_EL1 and unresolved services are explicit
inputs. No PAC, lock slow helper or descriptor method is silently synthesized.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MASK64 = (1 << 64) - 1
WRAPPER = 0xFFFFFE00086682E0
MAP_METHOD = 0xFFFFFE000865DDA0
LOCK_POINTER = 0xFFFFFE000ABF7E90


class NeedInput(Exception):
    def __init__(self, kind, **fields):
        self.detail = dict(kind=kind, **fields)
        super().__init__(str(self.detail))


def number(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def blend(address, diversity):
    return (address & ((1 << 48) - 1)) | (diversity << 48)


@dataclass
class State:
    memory: dict = field(default_factory=dict)
    tpidr_el1: int | None = None
    authentications: list = field(default_factory=list)
    services: list = field(default_factory=list)
    service_provider: object = None
    trace: list = field(default_factory=list)
    driver_this: int | None = None
    provenance: str = "explicit state; origin not asserted"

    @classmethod
    def from_json(cls, obj):
        state = cls(tpidr_el1=number(obj["tpidr_el1"]) if "tpidr_el1" in obj else None,
                    driver_this=number(obj["driver_this"]) if "driver_this" in obj else None,
                    provenance=obj.get("provenance", "explicit state; origin not asserted"))
        for block in obj.get("memory", []):
            addr = number(block["address"])
            for i, value in enumerate(bytes.fromhex(block["data_hex"])):
                if addr + i in state.memory:
                    raise ValueError("overlapping state memory")
                state.memory[addr + i] = value
        state.authentications = obj.get("authentications", [])
        state.services = obj.get("services", [])
        return state

    def load(self, address, width, pc):
        address &= MASK64
        missing = [address + i for i in range(width) if address + i not in self.memory]
        if missing:
            raise NeedInput("memory", address=address, width=width, pc=pc,
                            first_missing=missing[0])
        value = int.from_bytes(bytes(self.memory[address + i] for i in range(width)), "little")
        self.trace.append(dict(op="load", pc=pc, address=address, width=width, value=value))
        return value

    def store(self, address, width, value, pc):
        address &= MASK64
        raw = (value & ((1 << (width * 8)) - 1)).to_bytes(width, "little")
        for i, byte in enumerate(raw):
            self.memory[address + i] = byte
        self.trace.append(dict(op="store", pc=pc, address=address, width=width,
                               value=int.from_bytes(raw, "little")))

    def cas(self, address, width, expected, desired, pc, order):
        # Serialized local state semantics. Native atomic ordering remains an
        # explicit architecture integration boundary, recorded in the trace.
        observed = self.load(address, width, pc)
        if observed == expected:
            self.store(address, width, desired, pc)
        self.trace.append(dict(op="cas", pc=pc, address=address, width=width,
            expected=expected, desired=desired, observed=observed, order=order,
            execution="serialized local state"))
        return observed

    def authenticate(self, key, raw, modifier, pc):
        for proof in self.authentications:
            if proof["key"] == key and number(proof["raw"]) == raw and number(proof["modifier"]) == modifier:
                result = number(proof["result"])
                self.trace.append(dict(op="authentication_input", pc=pc, key=key,
                    raw=raw, modifier=modifier, result=result))
                return result
        raise NeedInput("authenticated_pointer", key=key, raw=raw, modifier=modifier, pc=pc)

    def dispatch(self, target, args, pc, role):
        event = dict(op="service", pc=pc, target=target, args=list(args), role=role)
        self.trace.append(event)
        if self.service_provider is not None:
            result = self.service_provider(self, event)
            if result is not None:
                return number(result) & MASK64
        for service in self.services:
            if number(service["target"]) == target and list(map(number, service["args"])) == list(args):
                for write in service.get("writes", []):
                    self.store(number(write["address"]), number(write["width"]), number(write["value"]), pc)
                return number(service["return_x0"]) & MASK64
        raise NeedInput("service", **{k: v for k, v in event.items() if k != "op"})


def virtual_target(state, obj, slot, diversity, load_pc, auth_pc, slot_pc, branch_pc):
    raw_vtable = state.load(obj, 8, load_pc)
    vtable = state.authenticate("DA", raw_vtable, blend(obj, 0xCDA1), auth_pc)
    slot_address = (vtable + slot) & MASK64
    raw_method = state.load(slot_address, 8, slot_pc)
    return state.authenticate("IA", raw_method, blend(slot_address, diversity), branch_pc)


def map_get_physical_segment(state, map_object, offset, length_pointer, options):
    """865dda0..865debc, including local recursive-lock fast/slow dispatch.

    The descriptor virtual method is the next source boundary: it is not
    expanded beyond this one authorized map-method callee.
    """
    if state.tpidr_el1 is None:
        raise NeedInput("system_register", name="TPIDR_EL1", pc=0xFFFFFE000865DDD8)
    thread = state.tpidr_el1
    lock = state.load(LOCK_POINTER, 8, 0xFFFFFE000865DDD0)
    owner = state.load(lock + 0x18, 8, 0xFFFFFE000865DDD4)
    if owner == thread:
        count = state.load(lock + 0x20, 4, 0xFFFFFE000865DE08)
        count = (count + 1) & 0xFFFFFFFF
    else:
        thread_id = state.load(thread + 0x4A0, 4, 0xFFFFFE000865DDE8)
        observed = state.cas(lock + 8, 8, 0, thread_id, 0xFFFFFE000865DDF0, "acquire")
        if observed != 0:
            state.dispatch(0xFFFFFE000802BD98, (lock, thread, 0), 0xFFFFFE000865DEA8,
                           "recursive_lock_contended_helper")
        state.store(lock + 0x18, 8, thread, 0xFFFFFE000865DDFC)
        count = 1
    state.store(lock + 0x20, 4, count, 0xFFFFFE000865DE10)
    descriptor = state.load(map_object + 0x10, 8, 0xFFFFFE000865DE14)
    base_offset = state.load(map_object + 0x20, 8, 0xFFFFFE000865DE18)
    target = virtual_target(state, descriptor, 0x98, 0x649A,
        0xFFFFFE000865DE20, 0xFFFFFE000865DE2C, 0xFFFFFE000865DE30, 0xFFFFFE000865DE48)
    address = state.dispatch(target, (descriptor, (base_offset + offset) & MASK64,
        length_pointer, options & 0xFFFFFFFF), 0xFFFFFE000865DE48,
        "descriptor_getPhysicalSegment")
    lock = state.load(LOCK_POINTER, 8, 0xFFFFFE000865DE50)
    count = state.load(lock + 0x20, 4, 0xFFFFFE000865DE54)
    count = (count - 1) & 0xFFFFFFFF
    state.store(lock + 0x20, 4, count, 0xFFFFFE000865DE5C)
    if count == 0:
        state.store(lock + 0x18, 8, 0, 0xFFFFFE000865DE64)
        thread_id = state.load(thread + 0x4A0, 4, 0xFFFFFE000865DE6C)
        observed = state.cas(lock + 8, 4, thread_id, 0, 0xFFFFFE000865DE74, "release")
        if observed != thread_id:
            state.dispatch(0xFFFFFE000802CA00, (lock, thread, observed), 0xFFFFFE000865DEB4,
                           "recursive_lock_release_helper_defined_x0_x1_x2")
    state.trace.append(dict(op="return", pc=0xFFFFFE000865DE98, x0=address))
    return address


def get_physical_address(state):
    """Call site 8964748..4754, wrapper 86682e0..8318, then one callee."""
    if state.driver_this is None:
        raise NeedInput("register", name="X19 (AppleAVD this)", pc=0xFFFFFE0008964748,
            field="uint64 map-object pointer at this+0x100")
    map_object = state.load(state.driver_this + 0x100, 8, 0xFFFFFE0008964748)
    target = virtual_target(state, map_object, 0x80, 0xACFE,
        0xFFFFFE00086682E4, 0xFFFFFE00086682F0, 0xFFFFFE00086682F4, 0xFFFFFE0008668314)
    if target != MAP_METHOD:
        raise NeedInput("unimplemented_virtual_override", target=target, slot=0x80,
                        args=[map_object, 0, 0, 0], pc=0xFFFFFE0008668314)
    result = map_get_physical_segment(state, map_object, 0, 0, 0)
    state.trace.append(dict(op="caller_move", pc=0xFFFFFE0008964750,
                           destination="X25", value=result))
    return result


def select_h16_from_state(avd_version_bytes, soc_generation_bytes, state, *, mmio_word=None):
    from selector import select_h16
    try:
        x25 = get_physical_address(state)
    except NeedInput as missing:
        return dict(status="needs_accessor_state", required=missing.detail,
                    state_provenance=state.provenance, trace=state.trace)
    selection = select_h16(avd_version_bytes, soc_generation_bytes,
        mmio_word=mmio_word, map_getter_x25=x25)
    return dict(status="accessor_returned", x25=x25, state_provenance=state.provenance,
                selection=selection, trace=state.trace)
