"""Run the ordinary chip-revision prefix from saved topology-offset memory."""

import struct

from monitor_cpu_first import SOURCE
import pmap_bootstrap_topology_rows_check as rows


STOP = rows.selection.B + 0x815C304
CURSOR = rows.selection.B + 0xABF8468


def revision_target(raw, exhausted, tail):
    assert not exhausted['status'] and exhausted['stop'] == rows.TAIL
    assert not tail['status'] and tail['stop'] == rows.END
    binding = rows.load(SOURCE.parent / 'topology-publication/source.json')
    assert binding['build'] == '21G93' and binding['entry'] == rows.END
    words = {pc: bytes.fromhex(data) for pc, data, _, _ in binding['words']}
    decoded = {pc: (op, args) for pc, _, op, args in binding['words']}
    cells = rows.memory(tail['blocks'])
    for declaration in binding['declarations']:
        for offset, value in enumerate(bytes.fromhex(declaration['data'])):
            cells.setdefault(declaration['address'] + offset, value)

    # Offset ABIs use fresh scratch registers; their input memory and the
    # exhausted iterator's DT base registers form the next ordinary ABI.
    frame = tail['frame']
    registers = list(frame['x'])
    registers[22:24] = exhausted['frame']['x'][22:24]
    arg = dict(raw, entry=rows.END, stop_pc=STOP,
               blocks=rows.cpu.blocks(cells), registers=registers,
               sp=frame['sp'], initial_q=frame['q'],
               initial_nzcv=frame['nzcv'] << 28, architecture={},
               component_scope='ordinary chip revision before boot_cpu load',
               parser_returned=False, registration_executed=False)
    # Keep the caller's command and RAM in memory; only aggregate results leave
    # this helper, and no snapshot is serialized.
    guest = rows.group.original(arg, words, decoded, limit=80000)
    assert not guest['status'] and guest['stop'] == STOP, (
        'chip-revision prefix', hex(guest['stop']))
    assert rows.selection.REGISTER not in guest['trace']
    target = rows.memory(guest['blocks'])
    info = rows.cpu.read(target, rows.selection.INFO, 0x70)
    return dict(info=info,
                search_cursor=int.from_bytes(rows.cpu.read(target, CURSOR, 8), 'little'),
                arm_io=int.from_bytes(rows.cpu.read(target, rows.SP + 0x78, 8), 'little'),
                revision=struct.unpack_from('<I', info, 0x38)[0],
                words=guest['instructions'], accesses=len(guest['accesses']))
