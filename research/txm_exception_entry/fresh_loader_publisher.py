"""New correctly serialized loader DT -> real publication -> TXM publisher.

Forks the saved first-publication startup Bus, before its second DT init bit.
The new explicit LAB BootArgs-copy ABI supplies a fresh DT input.  Target
73684/72924 produce BootArgs/wrapper/node/flags; no old checkpoint is patched.
The later publisher suffix is a separate declared LAB call on that SAME Bus.
"""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm import startup
from research.recovery.sptm_loader_restore import (restore_base, read_frame,
    overlays, relative_reference)
from research.recovery.sptm_boot_base import jsonable
from research.sptm_startup_memory.loader_layout import (runtime_dt,
    serialize_loader_fields, LOADER_ATTRIBUTE_FIELDS)
from research.sptm_startup_memory.ctrr_range import ProjectedLoaderView
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.post_counter_oracle import original
from research.txm_exception_entry.txm_entry_publisher import (
    B, ENTRY, END, GLOBAL, FAILURES, install, admit_lab_suffix, resume, binding)

DT, COPY, COPIED, BOOTARGS = B+0x410000, B+0x73684, B+0x73698, B+0x3DF000
PRODUCER_SP = B+0x3D9000


def bind_backing(p, dt, source):
    backing = ProjectedLoaderView(p.backing, DT, dt, source)
    backing.loader['provenance'] = 'NEW source-canonical LAB loader input; original DT length-bit projection'
    p.backing = backing
    p.domain.backing = p.memory.backing = p.memory.memory.backing = backing
    return backing


def restore(args):
    """Restore this new component's actual writes/cursor; execute no words."""
    saved = json.loads(args.checkpoint.read_text())
    meta = saved['fresh_loader_publisher']
    base = (args.checkpoint.parent/meta['base_checkpoint']).resolve()
    p, arch, _ = restore_base(SimpleNamespace(artifact_root=args.artifact_root, checkpoint=base))
    for row in saved['ram']['overlays']:
        value = bytes.fromhex(row['bytes'])
        p.backing.data[row['offset']:row['offset']+len(value)] = value
    p.backing.storages[0]['data'][:] = (args.checkpoint.parent/saved['separate_storage'][0]['path']).read_bytes()
    dt = (args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    bind_backing(p, dt, str(args.checkpoint.parent/saved['loader_layout']['runtime_dt']))
    p.state.clear()
    p.state.update(read_frame(saved['frame']))
    p.bank_arch.stack_context = copy.deepcopy(saved['stack_banks'])
    arch.genter_state = copy.deepcopy(saved['genter_state'])
    return p, install(p, arch, args.artifact_root,
        saved_state=meta['publisher_state']), saved


def compare(p, arch, initial, physical, stack, dt, boundary):
    raw = original(physical, stack, initial, p.backing.abi, arch.key_b,
                   DT, dt, arch.code_words, boundary)
    assert raw['frame'] == {k:p.state[k] for k in raw['frame']}
    assert raw['physical'] == bytes(p.backing.data)
    assert raw['stack'] == bytes(p.backing.storages[0]['data'])
    return raw


def run(args):
    args.out.mkdir(parents=True, exist_ok=False)
    source_description = args.layout or args.artifact_root/'runs/rebuilt-sptm-loader-layout/layout.json'
    description = json.loads(source_description.read_text())
    template = (args.artifact_root/'firmware/DeviceTree.j717ap.im4p.payload').read_bytes()
    # Descriptor values are existing source-derived layout outputs.  Only
    # source ADT attribute spelling changes in this new serialization.
    dt, nodes, projected = runtime_dt(template, description['memory_map'])
    names = serialize_loader_fields(description['memory_map'])
    assert all(k not in names for k in LOADER_ATTRIBUTE_FIELDS)
    assert names['TXM-entry'] == [description['images']['TXM']['entry'], 0]
    assert names['TXM-entry'][0] == 0x54000
    (args.out/'runtime.dtb').write_bytes(dt)
    (args.out/'layout.json').write_text(json.dumps(description, indent=2)+'\n')
    p, arch, saved = restore_base(args)
    assert p.backing.integer(B+0xA53F8)&6 == 2
    old_global = p.backing.integer(GLOBAL)
    base_physical = bytes(p.backing.data)
    backing = bind_backing(p, dt, str(args.out/'runtime.dtb'))
    # The complete previous target-copied BootArgs provides all unchanged
    # fields.  The fresh loader ABI supplies its new DT address/length pair.
    # Put that explicit input in independent LAB caller storage; 73690 does
    # the actual copy into 58258, including the 582b8 DT pair.
    bootargs = bytearray(backing.read(0, B+0x58258, 0x488))
    struct.pack_into('<QI', bootargs, 0x60, DT, len(dt))
    backing.write(0, BOOTARGS, bootargs)
    arch = install(p, arch, args.artifact_root)
    first = len(p.domain.events)
    before = p.state['pc']
    p.state.update(pc=COPY, sp=PRODUCER_SP)
    p.state['x'][1] = BOOTARGS
    p.bank_arch.stack_context['sp_banks'][p.state['active_sp_bank']] = PRODUCER_SP
    arch.genter_state['worlds']['SPTM']['sp_el0'] = PRODUCER_SP
    p.domain._record(p.memory.actor, 'fresh-loader-bootargs-copy-abi', None, None, 0,
        previous_cursor=before, entry=COPY, sp=PRODUCER_SP, x1=BOOTARGS,
        same_bus_cpu=True, original_caller_connected=False, historical_backfill=False,
        input_dt=DT, input_length=len(dt), destination_fields_host_written=False)
    initial = copy.deepcopy(p.state)
    physical, stack = bytes(backing.data), bytes(backing.storages[0]['data'])
    result = startup.execute(p.route, p.token, COPY-B, return_pc=COPIED, limit=200000)
    synchronize_component_pstate(arch)
    assert result == dict(status='RETURNED', pc=COPIED)
    assert backing.integer(B+0x582B8) == DT
    assert backing.integer(B+0x582C0, 4) == len(dt)
    assert backing.integer(B+0x586F8) == DT+nodes['/device-tree/chosen/memory-map']
    wrapper = backing.integer(B+0x589A0)
    assert backing.integer(wrapper) == DT and backing.integer(wrapper+8) == len(dt)
    assert backing.integer(B+0xA53F8)&6 == 6
    publication = compare(p, arch, initial, physical, stack, dt, COPIED)
    publication_words = {pc for pc in publication['visited']}
    assert {B+0x73690,B+0x72954,B+0x729A4} <= publication_words
    # Only now start the new TXM publisher ABI.  It consumes the same target-
    # published DT node and live region rows; no pointer/result is supplied.
    admit_lab_suffix(p, arch)
    initial = copy.deepcopy(p.state)
    physical, stack = bytes(backing.data), bytes(backing.storages[0]['data'])
    try:
        result = resume(p, arch)
    except Exception as exc:
        pc, why = getattr(exc, 'pc', None), getattr(exc, 'why', None)
        if FAILURES.get(pc) != why:
            raise
        stop = dict(pc=pc, reason=why, physical_input=p.state['x'][0])
    else:
        assert result == dict(status='RETURNED', pc=END)
        stop = dict(pc=END, reason='TARGET_TXM_ENTRY_PUBLISHED')
    publisher = compare(p, arch, initial, physical, stack, dt, stop['pc'])
    assert publisher['query_names'][:2] == ['TXM-entry','TXM-ro']
    assert B+0x75044 in publisher['visited'] and p.state['x'][21] == 0x54000
    sources = binding(p, args.artifact_root, args.out/'continued.json',
                      dict(loader_layout=dict(layout='layout.json')))
    assert not sources['missing_target_properties']
    target_stores = [row for row in publisher['writes'] if row[2] == GLOBAL]
    if stop['pc'] == B+0x87314:
        assert not target_stores and not sources['txm_ro_covered']
        assert stop['physical_input'] == sources['live_properties']['TXM-ro']['value'][0]
        assert backing.integer(GLOBAL) == old_global
    else:
        assert stop['pc'] == END and len(target_stores) == 1
    continued = copy.deepcopy(saved)
    continued.update(frame=p.state, stack_banks=p.bank_arch.stack_context,
        genter_state=arch.genter_state)
    continued['ram'] = dict(saved['ram'], path=relative_reference(args.out/'continued.json',
        args.checkpoint.parent/saved['ram']['path']),
        format='fresh-loader-publisher-base-plus-target-overlays',
        overlays=overlays(base_physical, backing.data))
    continued['separate_storage'][0]['path'] = 'continued.stack.bin'
    continued['loader_layout'] = dict(layout='layout.json', runtime_dt='runtime.dtb', dt_address=hex(DT))
    continued['fresh_loader_publisher'] = dict(base_checkpoint=relative_reference(args.out/'continued.json',
        args.checkpoint), publisher_state=arch.txm_publisher_state, stop=stop,
        source_layout=relative_reference(args.out/'continued.json', source_description),
        publication_complete=True, publication_entry=COPY,
        copied_bootargs_input=BOOTARGS, same_bus_cpu=True, original_boot_caller_connected=False)
    (args.out/'continued.stack.bin').write_bytes(backing.storages[0]['data'])
    (args.out/'continued.json').write_text(json.dumps(jsonable(continued), indent=2)+'\n')
    rp, ra, _ = restore(SimpleNamespace(artifact_root=args.artifact_root,
                                      checkpoint=args.out/'continued.json'))
    assert rp.state == p.state and bytes(rp.backing.data) == bytes(backing.data)
    assert bytes(rp.backing.storages[0]['data']) == bytes(backing.storages[0]['data'])
    assert ra.txm_publisher_state == arch.txm_publisher_state
    result = dict(status='PASS', loader_attribute_fields=list(LOADER_ATTRIBUTE_FIELDS),
        serialized_attribute_fields=[k.replace('_','-') for k in LOADER_ATTRIBUTE_FIELDS],
        dt_bytes=len(dt), projected_template_lengths=len(projected),
        real_bootargs_copy_and_dt_publication_instructions=len(publication['visited']),
        publisher_instructions=len(publisher['visited']), query_names=publisher['query_names'],
        target_entry_offset=p.state['x'][21], target_entry_stores=target_stores,
        global_before=old_global, global_after=backing.integer(GLOBAL), stop=stop,
        original_words_full_frame_backing_stack_match=True, zero_target_restore=True,
        source_binding=sources, same_bus_cpu=True,
        original_boot_caller_connected=False, old_dt_checkpoint_edited=False)
    (args.out/'result.json').write_text(json.dumps(jsonable(result), indent=2)+'\n')
    (args.out/'new-events.json').write_text(json.dumps(jsonable(p.domain.events[first:]), indent=2)+'\n')
    print(json.dumps(jsonable({k:v for k,v in result.items() if k != 'source_binding'})))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', required=True, type=Path)
    parser.add_argument('--checkpoint', type=Path)
    parser.add_argument('--layout', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.checkpoint = args.checkpoint or args.artifact_root/'runs/rebuilt-sptm-boot-base/continued.json'
    run(args)
