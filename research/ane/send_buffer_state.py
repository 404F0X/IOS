"""Readable state projection of H16 SendBufMsg, 0x19224..0x194e0.

Memory callbacks receive (instruction_pc, address[, value]). They must raise
on missing input. Effects before a fault remain committed. This projection
exposes the endpoint protocol; handler_adapter runs the full CPU instruction
window, including the real prologue, stack and diagnostic arguments.
"""
from dataclasses import dataclass

ENDPOINT_STRIDE = 0x1130
STATE_OFFSET = 0x2c0


@dataclass(frozen=True)
class Boundary:
    pc: int
    reason: str
    endpoint: int
    state: int | None = None
    ring_mode: int | None = None


def run(manager, command, read32, read64, write32):
    endpoint = read32(0x19224, command + 0x10)
    if endpoint >= 4:
        return Boundary(0x291a4, 'endpoint-assertion', endpoint)
    buffers = read32(0x19230, command + 0x18)
    if buffers >= 9:
        return Boundary(0x291a4, 'buffer-count-assertion', endpoint)
    record = manager + endpoint * ENDPOINT_STRIDE
    state = read32(0x19244, record + STATE_OFFSET)
    if state == 0:
        return Boundary(0x291a4, 'idle-state-assertion', endpoint, state)
    # B.GE is signed; the following B.HI catches negative u32 values.
    if 3 <= state < 0x80000000:
        return Boundary(0x291a4, 'maximum-state-assertion', endpoint, state)
    if state > 2:
        return Boundary(0x19c04, 'state-trap', endpoint, state)
    counter = record + state * 0x2c + 0x1384
    value = read32(0x19264, counter)
    write32(0x1926c, counter, (value + 1) & 0xffffffff)
    # The firmware really reloads both inputs after the counter store.
    endpoint = read32(0x19270, command + 0x10)
    if endpoint > 3:
        return Boundary(0x19c04, 'reloaded-endpoint-trap', endpoint, state)
    record = manager + endpoint * ENDPOINT_STRIDE
    state = read32(0x19284, record + STATE_OFFSET)
    if state == 0:
        log_level = read32(0x19294, manager + 8)
        if 10 <= log_level < 0x80000000:
            read32(0x192a0, record + 0x1384)
            return Boundary(0x290f0, 'state-changed-idle-log', endpoint, state)
        return Boundary(0x192c8, 'state-changed-idle-return', endpoint, state)
    slots = manager + endpoint * 8
    ring_in = read64(0x193d4 if state == 1 else 0x193f0, slots + 0x280)
    if state == 1:
        if ring_in == 0:
            return Boundary(0x291a4, 'missing-input-ring', endpoint, state)
        ring_out = read64(0x193dc, slots + 0x2a0)
        if ring_out == 0:
            return Boundary(0x291a4, 'missing-output-ring', endpoint, state)
        mode = 0
    else:
        if ring_in != 0:
            return Boundary(0x291a4, 'unexpected-input-ring', endpoint, state)
        ring_out = read64(0x19460, slots + 0x2a0)
        if ring_out != 0:
            return Boundary(0x291a4, 'unexpected-output-ring', endpoint, state)
        mode = 1
    return Boundary(0x935b4, 'initialize-local-message', endpoint, state, mode)
