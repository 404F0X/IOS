"""Follow the original static I/O PA query to its first architectural input.

Resume the saved ordinary pmap_find_pa call. Its kernel_pmap identity branch
calls the existing mmu_kvtop routine directly. Preserve the first unprovided
architectural input before its translation operation; do not supply a DAIF,
PAR result, page table, physical page or successful translation return. The
static layout fields are already carried by the saved input actor.
"""
import argparse
from pathlib import Path

import apfs_nx_wire_layout_check as prior
from apfs_nx_wire_layout_check import (ACTORS, B, BACKING, HIGH, KC, LIVE,
    LOW, PMAP, TRANSLATE, compressed, load, memory, parent, save, select,
    stop, value)
from apfs_nx_map_range_check import add_words

MMU, AT = B+0x7fc60f8, B+0x7fc6100


def image(k):
    return add_words(k, prior.image(k), [(0x814519c, 0x8145340)])


def decoded(k, lo, hi):
    cs = parent.Cs(parent.CS_ARCH_ARM64, parent.CS_MODE_ARM)
    result = []
    for pc in range(B+lo, B+hi, 4):
        raw = k.word(pc)[0]
        i = next(cs.disasm(raw, pc))
        result.append([hex(pc), raw.hex(), i.mnemonic, i.op_str])
    return result


def follow(root, args, k, words):
    cases = {a: load(args.parent/root.name/f'static-{a}.json.gz') for a in ACTORS}
    first = cases['target']
    m = memory(first['blocks'])
    end, old_sp = first['registers'][30], first['sp']
    assert first['entry'] == TRANSLATE and first['registers'][:2] == [PMAP, BACKING]
    assert value(m, LOW) <= BACKING < value(m, HIGH)
    assert all(PMAP+i not in m for i in range(0xa0))
    payload = bytes(m[BACKING+i] for i in range(4096))
    for c in cases.values():
        assert c['entry'] == TRANSLATE and c['registers'][:2] == [PMAP, BACKING]
        assert 'daif' not in c['architecture'] and 'par_el1' not in c['architecture']
        c['static_lookup_profile'] = dict(
            source='actual saved static I/O query Frame, inherited software arm_vm bounds',
            new_memory_or_architecture_inputs=[], translation_result_supplied=False)
    word = int.from_bytes(k.word(MMU)[0], 'little')
    assert (word & ~31) == 0xd53b4220  # MRS X2, DAIF
    rows = stop(root, 'query', cases, words, k, end, [3, MMU, word, 0])
    trace = [pc for r in rows for pc in
        load(root/'query'/f"slice-{r['slice']:02d}"/'target.json.gz')['trace']]
    assert B+0x8145208 in trace and trace[-1] == MMU and AT not in trace
    accesses = {}
    for actor, c in cases.items():
        frames = [load(root/'query'/f"slice-{r['slice']:02d}"/f'{actor}.json.gz') for r in rows]
        accesses[actor] = [a for f in frames for a in f['accesses']]
        after = memory(c['blocks'])
        assert c['entry'] == MMU and c['registers'][0] == BACKING
        assert c['registers'][30] == B+0x814520c and c['sp'] == old_sp-0x40
        assert not any(PMAP <= a[2] < PMAP+0xa0 for a in accesses[actor])
        assert bytes(after[BACKING+i] for i in range(4096)) == payload
        compressed(root/f'{actor}.json.gz', c)
    save(root/'memory-order.json', accesses)
    report = dict(rows=rows, traced_words=sum(r['words'] for r in rows),
        completed=False, query=hex(TRANSLATE), query_return=hex(end),
        actual_path='kernel_pmap_store identity -> mmu_kvtop',
        dispatch_call=hex(B+0x8145208), callee=hex(MMU), translation_instruction=hex(AT),
        pmap_pointer=hex(PMAP), virtual_address=hex(BACKING),
        inherited_static_range=[hex(value(m, LOW)), hex(value(m, HIGH))],
        inherited_layout_source=str(prior.prepare.LAYOUT),
        new_external_memory_fields=[], new_architecture_fields=[],
        pmap_pointee_read=False, translation_instruction_executed=False,
        physical_result='unprovided', original_page_preserved=True,
        missing=dict(kind=3, pc=hex(MMU), instruction_word=hex(word), register='DAIF',
            role='first unprovided architectural input at existing MMU translation helper entry'),
        next_translation_dependency='actual architectural translation state/result for AT S1E1R and PAR_EL1; not supplied',
        current_frame=dict(pc=hex(first['entry']), x0=hex(first['registers'][0]),
            LR=hex(first['registers'][30]), sp=hex(first['sp'])),
        packaging=dict(stage='query', source_inputs=[str(args.parent/root.name/f'static-{a}.json.gz') for a in ACTORS],
            new_external_seed_files=[], output_checkpoint_files=[f'{a}.json.gz' for a in ACTORS]))
    save(root/'report.json', report)
    return report


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    words = image(k)
    save(args.output/'source.json', dict(kernel=str(args.kernel),
        public_source='osfmk/arm64/sptm/pmap/pmap.c:6051-6085 pmap_find_pa_nofault / pmap_find_pa',
        source_semantics='kernel_pmap calls mmu_kvtop first; software pmap walk is fallback after an actual zero translation result',
        query_words=decoded(k, 0x814519c, 0x8145280),
        architectural_helper_prefix=decoded(k, 0x7fc60f8, 0x7fc6110),
        helper_prefix_role='read-only source identification; execution stops before its missing first MRS input',
        privilege_implementation_added=False, translation_result_supplied=False,
        external_seed_files=[]))
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='original kernel identity dispatch reaches the existing MMU helper and stops at missing architectural input',
        failure='supplied hardware result, new physical backing, skipped query branch, or KC/C mismatch'))
    reports = {name: follow(args.output/name, args, k, words) for name in ('vm', '8g')}
    result = dict(status='PASS_APFS_NX_STATIC_LOOKUP_BOUNDARY', reports=reports,
        stage_names=['query'], new_external_inputs=[],
        returned_to_static_IO_caller=False, physical_translation_produced=False,
        implementation='original KC query and existing scalar-C transcription; first unprovided architecture read remains strict')
    save(args.output/'compact.json', result)
    for name, r in reports.items():
        print(name, 'words', r['traced_words'], 'stop', r['missing'], flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-wire-layout')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-static-lookup')
    run(p.parse_args())
