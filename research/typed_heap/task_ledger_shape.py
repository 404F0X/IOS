"""Read-only 21G93 task-ledger shape from code, strings and C registrations.

This does not instantiate a ledger or manufacture a runtime template. The SFI
shape is conditional on the target's declared startup registrations having run.
Only immutable KC input and local public XNU source are read.
"""
import argparse
import json
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
import permanent_zone_init as prior

B = prior.B
START, END = B + 0x805ad8c, B + 0x805b818
ADD = B + 0x8028e68
INDICES = B + 0x7a65488


def main():
    root = Path(__file__).resolve().parents[2]
    artifacts = root.parent / 'recovered-artifacts'
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument('--kernel', type=Path, default=artifacts /
        'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')
    parser.add_argument('--out', type=Path, default=root.parents[1] /
        'typed-task-ledger-shape')
    args = parser.parse_args()
    _, _, image, fixups = prior.v.image_binding(args.kernel)
    read = lambda a, n: bytes(image.raw_byte(a + j) for j in range(n))

    def string(a):
        assert isinstance(a, int), a
        out = bytearray()
        while len(out) < 128:
            c = image.raw_byte(a + len(out))
            if not c:
                return out.decode('ascii')
            out.append(c)
        raise AssertionError(('unterminated string', hex(a)))

    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    decoder.detail = True
    instructions = list(decoder.disasm(read(START, END - START), START))
    reg = {}
    fixed = []

    def key(i, o):
        return i.reg_name(o.reg).replace('w', 'x', 1)

    def value(i, o):
        if o.type == ARM64_OP_IMM:
            return o.imm & ((1 << 64) - 1)
        if o.type == ARM64_OP_REG:
            name = key(i, o)
            return 0 if name in ('xzr', 'wzr') else reg.get(name)
        return None

    for i in instructions:
        ops, m = i.operands, i.mnemonic
        if m in ('adr', 'adrp', 'mov'):
            reg[key(i, ops[0])] = value(i, ops[1])
        elif m == 'movk':
            k = key(i, ops[0]); old = reg.get(k)
            reg[k] = ((old & ~(0xffff << ops[1].shift.value)) |
                (ops[1].imm << ops[1].shift.value)) if isinstance(old, int) else None
        elif m in ('add', 'sub'):
            a, b = value(i, ops[1]), value(i, ops[2])
            reg[key(i, ops[0])] = (a + b if m == 'add' else a - b) if (
                isinstance(a, int) and isinstance(b, int)) else None
        elif m == 'bl':
            target = value(i, ops[0])
            if target == ADD and not B + 0x805b334 <= i.address < B + 0x805b434:
                row = dict(call=hex(i.address), name=string(reg.get('x1')),
                    group=string(reg.get('x2')), units=string(reg.get('x3')),
                    requested_flags=reg.get('x4'), string_addresses=[hex(reg.get('x'+str(j)))
                        for j in (1, 2, 3)])
                assert isinstance(row['requested_flags'], int)
                fixed.append(row)
                result = ('entry', len(fixed) - 1)
            else:
                result = None
            for j in range(19):
                reg['x'+str(j)] = None
            reg['x0'] = result
        elif m in ('str', 'stur') and ops[0].type == ARM64_OP_REG:
            val = value(i, ops[0]); base = reg.get(i.reg_name(ops[1].mem.base))
            if isinstance(val, tuple) and isinstance(base, int):
                row = fixed[val[1]]
                row['index_store'] = hex(i.address)
                row['index_global'] = hex(base + ops[1].mem.disp)
                row['index_global_offset'] = base + ops[1].mem.disp - INDICES
        elif m in ('ldr', 'ldur', 'ldrh', 'ldrb', 'madd', 'and', 'csinc', 'csel'):
            if ops and ops[0].type == ARM64_OP_REG:
                reg[key(i, ops[0])] = None

    assert len(fixed) == 52, len(fixed)
    assert all('index_global' in e for e in fixed)

    # Read actual compiler-generated registration structs. A declaration has a
    # class id followed by continuation, class-name and ledger-name pointers.
    registrations = []
    for field, f in sorted(fixups.items()):
        if not B + 0x7000000 <= f['target'] < B + 0x7100000:
            continue
        if read(f['target'], 10) != b'SFI_CLASS_' or field + 8 not in fixups:
            continue
        if read(fixups[field + 8]['target'], 10) != b'SFI_CLASS_':
            continue
        name = string(fixups[field + 8]['target'])
        if not name.startswith('SFI_CLASS_'):
            continue
        spec = field - 16
        references = [a for a, v in fixups.items() if v['target'] == spec]
        assert len(references) == 1
        startup = references[0] - 16
        assert startup + 8 in fixups
        registrations.append(dict(class_id=int.from_bytes(read(spec, 4), 'little'),
            class_name=string(f['target']), name=name, declaration=hex(spec),
            name_address=hex(fixups[field + 8]['target']), startup_record=hex(startup),
            callback=hex(fixups[startup + 8]['target'])))
    registrations.sort(key=lambda e: e['class_id'])
    assert [e['class_id'] for e in registrations] == list(range(1, 17))
    assert len({r['callback'] for r in registrations}) == 1
    assert registrations[0]['callback'] == hex(B + 0x873090c)

    aliases, sfi = {}, []
    for r in registrations:
        if r['name'] not in aliases:
            aliases[r['name']] = r['class_id']
            sfi.append(dict(name=r['name'], group=string(B + 0x7050169),
                units=string(B + 0x705016d), requested_flags=0x7b,
                first_class_id=r['class_id'], call='0xfffffe000805b414',
                index_global=hex(INDICES + 0xa4 + r['class_id'] * 4),
                declaration=r['declaration']))
        r['alias_class_id'] = aliases[r['name']]

    # SFI insertion is between interrupt_wakeups and cpu_time_billed_to_me.
    at = next(j for j, e in enumerate(fixed) if e['name'] == 'cpu_time_billed_to_me')
    entries = fixed[:at] + sfi + fixed[at:]
    offset = 0
    for j, e in enumerate(entries):
        width = 16 if e['requested_flags'] & ~0x44 == 0 else 48
        e.update(order=j, width=width, offset=offset,
            entry_id=(width << 16) | (offset // 16))
        offset += width
    for r in registrations:
        e = next(e for e in sfi if e['first_class_id'] == r['alias_class_id'])
        r['entry_id'] = e['entry_id']

    source = artifacts / 'sources/xnu-xnu-10063.141.1/osfmk/kern'
    task = (source / 'task.c').read_text()
    region_start = task.index('init_task_ledgers(void)\n{')
    region_end = task.index('\n}\n', region_start)
    region = task[region_start:region_end]
    pattern = re.compile(r'task_ledgers\.([a-z_]+)\s*=\s*ledger_entry_add(?:_with_flags)?\(t,\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)"')
    public = [dict(field=m[1], name=m[2], group=m[3], units=m[4],
        line=task.count('\n', 0, region_start + m.start()) + 1)
        for m in pattern.finditer(region)]
    byname = {e['name']: e for e in public}
    assert len(public) == 56
    for e in fixed:
        p = byname[e['name']]
        assert (e['group'], e['units']) == (p['group'], p['units'])
        e['source_field'] = p['field']; e['source_line'] = p['line']
        start = region.index('task_ledgers.' + p['field'] + ' =')
        statement = region[start:region.index(';', start)]
        if 'ledger_entry_add_with_flags' in statement:
            names = re.findall(r'LEDGER_ENTRY_[A-Z_]+', statement)
            flags = dict(LEDGER_ENTRY_ALLOW_PANIC_ON_NEGATIVE=4,
                LEDGER_ENTRY_ALLOW_DEBIT=8)
            assert names and all(n in flags for n in names)
            flag_value = 0
            for name in names:
                flag_value |= flags[name]
            assert e['requested_flags'] == flag_value
        else:
            assert e['requested_flags'] == 0x7b
    omitted = [p for p in public if p['name'] not in {e['name'] for e in fixed}]
    assert [e['field'] for e in omitted] == ['pages_grabbed', 'pages_grabbed_kern',
        'pages_grabbed_iopl', 'pages_grabbed_upl']
    expected = [e['name'] for e in public if e not in omitted]
    assert expected == [e['name'] for e in fixed]

    sfi_source = (source / 'sfi.c').read_text()
    public_reg = dict(re.findall(r'^SFI_CLASS_REGISTER\((\w+), (\w+)\);', sfi_source, re.M))
    assert len(public_reg) == 16
    assert all('SFI_CLASS_' + public_reg[r['class_name'][10:]] == r['name'] for r in registrations)

    # Bind every layout claim to exact target words, not host ctypes layout.
    evidence_ranges = [(B + 0x8029080, B + 0x802912c + 4),
        (B + 0x805b770, B + 0x805b7a0),
        (B + 0x805b334, B + 0x805b434),
        (B + 0x873090c, B + 0x8730978)]
    evidence = []
    for lo, hi in evidence_ranges:
        evidence += [dict(pc=hex(i.address), bytes=i.bytes.hex(),
            instruction=i.mnemonic + ' ' + i.op_str)
            for i in decoder.disasm(read(lo, hi - lo), lo)]
    code = {int(e['pc'], 16): e['instruction'] for e in evidence}
    for pc, text in {0x8029084: 'mov w10, #0x70',
        0x80290bc: 'mov x8, #-0x45', 0x80290d0: 'mov w8, #0x30',
        0x80290d4: 'mov w9, #0x10', 0x80290d8: 'csel w23, w9, w8, eq',
        0x80290e0: 'ldrh w8, [x21, #0x2a]',
        0x80290f0: 'ldrh w8, [x21, #0x2c]',
        0x802912c: 'bfi w22, w23, #0x10, #6',
        0x805b774: 'add x1, x8, #0x18',
        0x8730964: 'ldr x9, [x0, #0x18]',
        0x8730968: 'str x9, [x8, #0x58]'}.items():
        assert code[B + pc] == text, (hex(pc), code[B + pc])

    executed_path = root.parents[1] / 'sptm-boot-region-transition-live/apfs-nx-ledger-template/compact.json'
    executed = json.loads(executed_path.read_text())
    assert (executed['count'], executed['bytes'], executed['request']) == (len(entries), offset, offset + 24)
    assert len(executed['entries']) == len(entries)
    for e, actual in zip(entries, executed['entries']):
        assert (e['name'], e['group'], e['units'], e['width'], e['offset']) == (
            actual['key'], actual['group'], actual['units'], actual['size'], actual['offset'])
    assert all(executed['sfi']['ledger_names'][str(r['class_id'])] == r['name_address']
        for r in registrations)
    result = dict(status='PASS', kind='static target ledger shape; no runtime object',
        kernel=str(args.kernel), function=[hex(START), hex(END)],
        template_publication=hex(B + 0xab56950), publication_pc=hex(B + 0x805b79c),
        counts=dict(fixed=len(fixed), sfi_classes=16, sfi_distinct=len(sfi),
            total=len(entries), small=sum(e['width'] == 16 for e in entries),
            full=sum(e['width'] == 48 for e in entries)),
        entry_storage_bytes=offset, ledger_header_bytes=24, ledger_zone_bytes=24 + offset,
        layout=dict(entry_template_bytes=112, key_group_units_bytes_each=32,
            entry_size_field_bits=16, entry_count_field_bits=16,
            next_offset_field_bits=16, entry_id='(entry_width << 16) | (byte_offset / 16)',
            small_flags_mask='0x44', legacy_flags='0x7b'),
        source_crosscheck=dict(task=str(source / 'task.c'), ledger=str(source / 'ledger.c'),
            fixed_order_names_groups_units_requested_flags_match=True, public_explicit_entries=len(public),
            public_entries_absent_in_target=omitted, sfi_registrations_match=True),
        source_evidence=dict(ledger_template_fields='ledger.c:182-216',
            add_size_offset_count='ledger.c:432-538', legacy_flags='ledger.c:541-550',
            ledger_zone_size='ledger.c:602-610', sfi_registration='sfi.c:156-223',
            sfi_aliases='sfi.c:256-290'),
        independent_execution_comparison=dict(path=str(executed_path), entries_compared=62,
            fields=['order', 'name', 'group', 'units', 'size', 'offset'],
            counts_and_zone_size_match=True, sfi_class_name_pointers_match=True),
        entries=entries, sfi_registrations=registrations, evidence=evidence,
        boundaries=['SFI counts/IDs are the declared startup-registration shape; table in raw image is zero-filled.',
            'No allocator result, runtime template, callback object or ledger instance is supplied.',
            'Entry flags are requested add flags; later track-max/credit-only calls change runtime flags.'])
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'compact.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ('status', 'counts', 'entry_storage_bytes',
        'ledger_zone_bytes', 'source_crosscheck')}))


if __name__ == '__main__':
    main()
