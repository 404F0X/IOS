"""Read-proof unchanged table segments and execute any changed segment."""
from itertools import groupby

from sptm_entry_slot_tables_check import Q, OUTPUT, commit, tables, inventory, original_parent
from vnode_reference_check import compressed, load, save


class ChangedInput(Exception):
    """The old instruction journal no longer describes this recipient."""


def prove(case, registers, state, journal):
    if journal['initial_frame'] != state['frame']:
        raise ChangedInput('incoming CPU')
    assert journal['standard_pauth_keys'] == state['standard_pauth_keys']
    reader = inventory.top.dtmain.LoaderBacking(case['plan'])
    writes = {}
    constants = {}
    invariant = set()
    paths = {}
    fetches = {}

    def translate(va):
        # Translation is stable throughout a segment only if no logged store
        # changes any slot used by its fetches or data accesses.
        page = va & ~0x3fff
        if page not in paths:
            ttbr = registers['ttbr1_el1' if va >> 63 else 'ttbr0_el1']
            physical, path = commit.fixups.mmu.tables.walk(reader, ttbr, page)
            assert physical is not None
            for level in path:
                slot = level['slot']
                invariant.update(range(slot, slot + 8))
            paths[page] = physical, path
        base, path = paths[page]
        return base + (va - page), path

    try:
        for span in state['overlays']:
            reader.write(span['address'], bytes.fromhex(span['data']))
        for pc, receipt in zip(journal['trace'], journal['fetches'], strict=True):
            if pc not in fetches:
                pa, path = translate(pc)
                invariant.update(range(pa, pa + 4))
                fetches[pc] = dict(pc=pc, physical=pa, word=reader.read(pa, 4).hex(), path=path)
            assert fetches[pc] == receipt, hex(pc)
        reads = 0
        for access, receipt in zip(journal['accesses'], journal['translated_accesses'], strict=True):
            mode, pc, va, size, data = access
            pa, path = translate(va)
            assert (va & 0x3fff) + size <= 0x4000
            assert receipt == dict(mode=mode, pc=pc, VA=va, PA=pa, bytes=size, path=path)
            raw = bytes.fromhex(data)
            assert len(raw) == size
            if mode == 'w':
                reader._bounds(pa, size)
                writes.update(enumerate(raw, pa))
                continue
            assert mode == 'r'
            reads += 1
            if not any(a in writes for a in range(pa, pa + size)):
                key = (pa, size)
                if key not in constants:
                    constants[key] = reader.read(pa, size)
                actual = constants[key]
            else:
                actual = bytes(writes[a] if a in writes else reader.read(a, 1)[0]
                               for a in range(pa, pa + size))
            if actual != raw:
                raise ChangedInput(f'read at PC {pc:#x} PA {pa:#x}: {data} -> {actual.hex()}')
        assert invariant.isdisjoint(writes), 'translation or code modified in replay'
        # Coalesce only after every intermediate read has been checked.
        for _, group in groupby(enumerate(sorted(writes)), lambda item: (item[1] - item[0], item[1] >> 12)):
            addresses = [a for _, a in group]
            reader.write(addresses[0], bytes(writes[a] for a in addresses))
        return tables.compact(dict(journal, overlays=reader.state()['overlays'])), reads
    finally:
        reader.close()


def advance(case, out, phase, state, counters):
    base = Q / ('sptm-main-source-' + phase)
    folder = out / phase
    folder.mkdir(exist_ok=True)
    manifest = folder / 'segments.json'
    records = load(manifest) if manifest.exists() else []
    if records:
        state = load(folder / records[-1]['checkpoint'])
        counters = records[-1]['counters']
    parent = original_parent(state)
    for row in load(base / 'original-segments.json')[len(records):]:
        index = row['index']
        path = base / 'original' / row['target']
        target = load(path)
        changed = None
        try:
            next_state, reads = prove(case, parent['architecture']['registers'], state, target)
        except ChangedInput as reason:
            changed = str(reason)
            print(phase, index, changed, flush=True)
            dest = folder / f'{index:04d}'
            dest.mkdir(exist_ok=True)
            path = dest / 'target.json.gz'
            del target
            if not path.exists():
                if phase == 'tables':
                    target = tables.original_segment(case, parent, state, dest)
                else:
                    target = commit.original_segment(case, parent, state, dest, counters)
                compressed(path, target)
            else:
                target = load(path)
            next_state = tables.compact(target)
            reads = 0
        assert next_state['stop'] == int(row['stop'], 16) and next_state['strict'] == row['strict']
        counters = commit.advanced(case, counters, target)
        if phase == 'commit':
            assert counters == row['serial_barrier_state']
        state = next_state
        checkpoint = f'{index:04d}.json.gz'
        compressed(folder / checkpoint, state)
        records.append(dict(index=index, source=path.relative_to(Q).as_posix(),
                            checkpoint=checkpoint, changed=changed, words=target['instructions'],
                            ordered_reads_proved=reads, counters=counters, stop=row['stop']))
        save(manifest, records)
        if changed or index % 5 == 0:
            print(phase, index, row['stop'], counters['public_accesses'], flush=True)
        del target
    return state, counters


def main(out=OUTPUT):
    case = load(out / 'input.json.gz')
    state = load(out / 'inventory-checkpoint.json.gz')
    counters = dict(public_accesses=0, public_writes=0, order_epoch=0, fetch_epoch=0)
    for phase in ('tables', 'commit'):
        state, counters = advance(case, out, phase, state, counters)
        compressed(out / (phase + '-checkpoint.json.gz'), state)
        print(phase, hex(state['stop']), counters, flush=True)


if __name__ == '__main__':
    main()
