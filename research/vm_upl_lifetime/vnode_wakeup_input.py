"""Explicit empty global waitq inputs for 21G93 vnode async-reclaim wakeup.

Existing memory and architectural state take priority. The default covers
the event's slot in a 64-entry table, with no threads and IRQs masked.
The current thread, CPU, preemption depth and AST flags come from the caller.
"""

B = 0xfffffe0000000000
EVENT = B+0xab86a68
RETURN = B+0x81a10d8
TABLE = B+0x19400000
SPANS = [(0x8047c54, 0x8047d74), (0x8082c04, 0x8082d1c),
         (0x8080cb4, 0x80810a4), (0x80815b4, 0x80816cc),
         (0x802f57c, 0x802f5d0), (0x815ab30, 0x815ab98)]


def event_hash(event):
    h = 0
    for byte in event.to_bytes(8, 'little'):
        h = (h+byte) & 0xffffffff
        h = (h+(h << 10)) & 0xffffffff
        h ^= h >> 6
    h = (h+(h << 3)) & 0xffffffff
    h ^= h >> 11
    return (h+(h << 15)) & 0xffffffff


def inventory(c,event=EVENT,return_pc=RETURN):
    """Append only absent backing bytes; never reset an existing queue/CPU."""
    cells = {block['address']+i: byte for block in c['blocks']
             for i, byte in enumerate(bytes.fromhex(block['data']))}
    added = []

    def supply(address, data):
        start, buf = None, bytearray()
        for offset, byte in enumerate(data):
            at = address+offset
            if at not in cells:
                if start is None:
                    start = at
                buf.append(byte)
                cells[at] = byte
            elif start is not None:
                added.append(dict(address=start, data=buf.hex()))
                start, buf = None, bytearray()
        if start is not None:
            added.append(dict(address=start, data=buf.hex()))

    def number(address, n=8):
        return int.from_bytes(bytes(cells[address+i] for i in range(n)), 'little')

    supply(B+0x79d3a60, TABLE.to_bytes(8, 'little'))
    supply(B+0x79d3a68, (64).to_bytes(4, 'little'))
    table, count = number(B+0x79d3a60), number(B+0x79d3a68, 4)
    queue = (table+(event_hash(event) & ((count-1) & 0xffffffff))*24) & ((1 << 64)-1)
    # WQT_QUEUE=1; the lock's byte 1 has the waitq-valid bit. Both ticket
    # counters, the compact circleq head, and the event bitmap start empty.
    supply(queue, (1).to_bytes(4, 'little')+(0x100).to_bytes(4, 'little')+bytes(16))
    c['blocks'].extend(added)
    c.setdefault('architecture', {}).setdefault('daif', 0x80)
    c.setdefault('vnode_wakeup_input', dict(
        event=hex(event), return_pc=hex(return_pc), table=hex(table), count=count,
        queue=hex(queue), appended_ranges=[dict(address=hex(b['address']),
            size=len(b['data'])//2) for b in added],
        queue_policy='explicit software WQT_QUEUE, empty circleq and event bitmap',
        architecture_policy='existing CPU/thread retained; absent DAIF declared IRQ-masked',
        supported='serialized uncontended global queue; actual waiting threads stop at 8081600',
        native_scheduler=False))
    return c
