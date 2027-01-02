"""Execute the target's TXM-entry publisher on the existing startup Bus.

The callable suffix has a NEW explicit LAB entry ABI.  It does not repair an
earlier pre-TXM call.  All DT queries, physical-address conversion and the
586e8 store are target instructions.  Missing loader properties/regions stop
before the target diagnostic, without installing an entry pointer.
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
from research.sptm_startup_memory.post_counter import PostCounterArch
from research.sptm_startup_memory.counter_setup import CounterSetupArch
from research.sptm_startup_memory.post_counter_check import restore as restore_previous
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.ctrr_control_tail_check import rebase
from research.sptm_startup_memory.loader_layout import (macho, serialize_loader_fields,
    LOADER_ATTRIBUTE_FIELDS)
from research.recovery.sptm_loader_restore import overlays, relative_reference
from research.recovery.sptm_boot_base import jsonable
from research.txm_sptm_panic.panic_target import B, images, image_read

ENTRY, END, GLOBAL = B+0x75034, B+0x75088, B+0x586E8
FAILURES = {B+0x728E0: 'NEED_LIVE_CHOSEN_MEMORY_MAP_NODE',
            B+0x728EC: 'NEED_REQUIRED_LOADER_DT_PROPERTY',
            B+0x72908: 'NEED_16_BYTE_LOADER_DT_PROPERTY',
            B+0x87314: 'NEED_TXM_RO_PHYSICAL_REGION_PRODUCER'}
PIN = '1c6e5d8914628250709350418546f6bdc426f8cd'
# m1n1 ADTNode.__setattr__ performs this spelling conversion.  These are
# Python attribute spellings, never the serialized target property names.
LOADER_ATTRIBUTES = LOADER_ATTRIBUTE_FIELDS


def serialized_loader_fields(memory_map):
    """Input to a FUTURE fresh loader DT build; change no existing Bus/history.

    Matches pinned hv/__init__.py:2164-2189 and adt.py:650-656.  Numeric
    descriptors remain caller/source-produced; no TXM pointer is supplied.
    """
    return serialize_loader_fields(memory_map)


def target_words(root):
    from capstone import Cs, CS_ARCH_ARM64
    source = images(root)
    decoder = Cs(CS_ARCH_ARM64, 0)
    words = {}
    # Include CL4's adjacent publisher and both actual ELR consumers as
    # source evidence, but resume() starts at the TXM-only suffix.
    for lo, hi in ((0x74FE8, 0x75088), (0x872B0, 0x87334),
                   (0x601F0, 0x6021C), (0x60AD0, 0x60AE0)):
        data = image_read(source, B+lo, hi-lo)
        for i in decoder.disasm(data, B+lo):
            words[i.address-B] = (int.from_bytes(i.bytes, 'little'),
                i.mnemonic+(' '+i.op_str if i.op_str else ''))
        assert all(off in words for off in range(lo, hi, 4))
    assert words[0x75084] == (0xF9037528, 'str x8, [x9, #0x6e8]')
    assert image_read(source, B+0x6A88, 10) == b'TXM-entry\0'
    return words


def live_properties(p):
    """Inspect the already published DT node on this same backing."""
    node = p.backing.integer(B+0x586F8)
    count = p.backing.integer(node, 4)
    pos, rows = node+8, {}
    for _ in range(count):
        name = p.backing.read(0, pos, 32).split(b'\0', 1)[0].decode()
        length = p.backing.integer(pos+32, 4)
        if length & (1<<31):
            raise ValueError('unprojected runtime DT length')
        value = p.backing.read(0, pos+36, length)
        rows[name] = dict(header=pos, address=pos+36, length=length,
                          value=list(struct.unpack('<QQ', value)) if length == 16 else None)
        pos = (pos+36+length+3)&~3
    return node, rows


def binding(p, root, checkpoint, saved):
    """Bind Mach-O, source loader output and live consumer addresses."""
    images(root)  # The two target UUIDs are mandatory.
    txm = macho(root/'firmware/txm.iphoneos.release.im4p.payload')
    layout = json.loads((checkpoint.parent/saved['loader_layout']['layout']).read_text())
    assert txm['entry'] == layout['images']['TXM']['entry']
    assert txm['vmin'] == layout['images']['TXM']['vmin']
    node, props = live_properties(p)
    relevant = {k:v for k,v in props.items()
                if k.startswith(('TXM-', 'TXM_', 'CL4-', 'CL4_')) or k == 'SPTM_rm'}
    n = p.backing.integer(B+0xA5A58, 4)
    regions = [dict(physical=p.backing.integer(B+0xA5A60+i*24),
                    virtual=p.backing.integer(B+0xA5A68+i*24),
                    pages=p.backing.integer(B+0xA5A70+i*24, 4)) for i in range(n)]
    ro = props['TXM-ro']['value'][0]
    return dict(txm_macho=dict(uuid='fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34',
                preferred_entry=txm['vmin']+txm['entry'], vmin=txm['vmin'],
                entry_offset=txm['entry'], text_boot_exec=txm['segments']['__TEXT_BOOT_EXEC']),
        loader_source=layout['source'], loader_pin=PIN,
        live_node=node, live_properties=relevant,
        expected_target_properties=['TXM-entry', 'TXM-ro', 'TXM-virt'],
        missing_target_properties=[k for k in ('TXM-entry','TXM-ro','TXM-virt') if k not in props],
        source_descriptor_fields={k:layout['memory_map'][k] for k in
            ('TXM_entry','TXM_virt','CL4_entry','CL4_virt','CL4_dummypage','CL4-rx')},
        formula='phys_to_va(TXM-ro.base) + TXM-entry[0] - TXM-virt[0]',
        publisher=B+0x75084, global_address=GLOBAL,
        shortest_target_chain=[B+0x75034,B+0x72858,B+0x726A0,B+0x7505C,
                               B+0x872B0,B+0x75070,B+0x75084],
        pre_txm_consumer=[B+0x60AD0,B+0x60AD8,B+0x60ADC],
        other_elr_consumer=[B+0x601F0,B+0x601F8,B+0x601FC],
        cl4_publisher=dict(start=B+0x74FE8, writer=B+0x75030, global_address=B+0x586E0,
            formula='CL4-rx.base + CL4-entry[0] - CL4-virt[0]'),
        sptm_args=dict(address=B+0xA5018, count_field=B+0xA5018+0xD8,
            count_pointer=p.backing.integer(B+0xA5018+0xD8),
            rows_field=B+0xA5018+0xE0, rows_pointer=p.backing.integer(B+0xA5018+0xE0),
            export_writer=B+0x76064),
        region_flag=p.backing.integer(B+0xA53F8), regions=regions,
        txm_ro_covered=any(r['physical'] <= ro < r['physical']+(r['pages']<<14) for r in regions),
        region_publishers=[B+0x88658,B+0x88660,B+0x88678,B+0x8872C,B+0x88730],
        next_mapping_input='88770 loader descriptor/PA-backed storage covering TXM-ro; existing 2 regions do not cover it')


class PublisherMixin:
    def admit_compiled_fetch(self, pc, token, state):
        super().admit_compiled_fetch(pc, token, state)
        self._publisher_identity(pc)
        if pc in FAILURES:
            self._stop(pc, FAILURES[pc])

    def _publisher_identity(self, pc):
        q = self.txm_publisher_state
        if (self.memory is not self.txm_publisher_memory or self.state is not self.txm_publisher_frame
                or self.caller.context['cpu_data_pointer'] != q['cpu_pointer']
                or self.caller.context['bank'] != q['world_bank']
                or self.genter_state['current'] != 'SPTM'):
            self._stop(pc, 'NEED_SAME_TXM_PUBLISHER_STARTUP_BUS_CPU_WORLD')


class TXMEntryPublisherArch(PublisherMixin, PostCounterArch):
    pass


class FreshLoaderPublisherArch(PublisherMixin, CounterSetupArch):
    pass


def install(p, arch, root, *, saved_state=None):
    if not isinstance(arch, CounterSetupArch) or p.route.a is not arch:
        raise ValueError('same startup CounterSetupArch required')
    arch.__class__ = TXMEntryPublisherArch if isinstance(arch, PostCounterArch) else FreshLoaderPublisherArch
    arch.code_words = dict(arch.code_words)
    arch.code_words.update(target_words(root))
    arch.txm_publisher_memory, arch.txm_publisher_frame = p.memory, p.state
    arch.txm_publisher_state = copy.deepcopy(saved_state) if saved_state is not None else dict(
        cpu_pointer=p.context['cpu_data_pointer'], world_bank=p.context['bank'], entry_abi=None)
    arch._publisher_identity(p.state['pc'])
    return arch


def admit_lab_suffix(p, arch):
    """New suffix ABI: existing stack/PAC/DT/region banks, no supplied entry."""
    arch._publisher_identity(p.state['pc'])
    q = arch.txm_publisher_state
    if q['entry_abi'] is not None or p.state['sp'] & 15:
        raise ValueError('one fresh aligned-stack publisher suffix required')
    q['entry_abi'] = dict(kind='NEW explicit LAB TXM publisher suffix ABI',
        previous_cursor=p.state['pc'], entry=ENTRY, same_bus_cpu=True,
        original_caller_connected=False, historical_frame_backfill=False,
        loader_input_changed=False, supplied_entry_pointer=False)
    p.state['pc'] = ENTRY
    p.domain._record(p.memory.actor, 'txm-publisher-new-suffix-abi', None, None, 0,
        **{k:v for k,v in q['entry_abi'].items() if k != 'kind'})


def resume(p, arch):
    arch._publisher_identity(p.state['pc'])
    if arch.txm_publisher_state['entry_abi'] is None:
        raise ValueError('explicit publisher ABI required')
    try:
        return startup.execute(p.route, p.token, p.state['pc']-B, return_pc=END, limit=200000)
    finally:
        synchronize_component_pstate(arch)


def restore(args):
    saved = json.loads(args.checkpoint.read_text())
    p, arch, saved = restore_previous(args, expected_pc=saved['frame']['pc'])
    return p, install(p, arch, args.artifact_root,
        saved_state=saved['txm_entry_publisher']['state']), saved


def run(args):
    from research.sptm_startup_memory.post_counter_oracle import original
    p, arch, saved = restore_previous(args)
    arch = install(p, arch, args.artifact_root)
    sources = binding(p, args.artifact_root, args.checkpoint, saved)
    args.out.mkdir(parents=True, exist_ok=False)
    # The experiment asks whether the saved actual loader descriptors reach
    # the target publisher.  A target DT diagnostic excludes that hypothesis.
    admit_lab_suffix(p, arch)
    initial = copy.deepcopy(p.state)
    physical, stack = bytes(p.backing.data), bytes(p.backing.storages[0]['data'])
    old_value, first = p.backing.integer(GLOBAL), len(p.domain.events)
    try:
        result = resume(p, arch)
    except Exception as exc:
        pc, why = getattr(exc, 'pc', None), getattr(exc, 'why', None)
        if FAILURES.get(pc) != why:
            raise
        stop = dict(pc=pc, reason=why)
    else:
        assert result == dict(status='RETURNED', pc=END)
        stop = dict(pc=END, reason='TARGET_TXM_ENTRY_PUBLISHED')
    dt = (args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    raw = original(physical, stack, initial, p.backing.abi, arch.key_b,
        B+0x410000, dt, arch.code_words, stop['pc'])
    assert raw['frame'] == {k:p.state[k] for k in raw['frame']}
    assert raw['physical'] == bytes(p.backing.data)
    assert raw['stack'] == bytes(p.backing.storages[0]['data'])
    publication = [w for w in raw['writes'] if w[2] == GLOBAL]
    if stop['pc'] != END:
        assert not publication and p.backing.integer(GLOBAL) == old_value
    else:
        assert len(publication) == 1 and publication[0][1] == B+0x75084
    continued = copy.deepcopy(saved)
    continued.update(frame=p.state, stack_banks=p.bank_arch.stack_context)
    base = (args.checkpoint.parent/saved['ram']['path']).read_bytes()
    continued['ram']['overlays'] = overlays(base, p.backing.data)
    rebase(continued, args.checkpoint, args.out/'continued.json')
    for component in ('ctrr_control_tail','post_counter'):
        continued[component]['source_checkpoint'] = relative_reference(args.out/'continued.json',
            args.checkpoint.parent/saved[component]['source_checkpoint'])
    continued['txm_entry_publisher'] = dict(state=arch.txm_publisher_state, stop=stop,
        source_checkpoint=relative_reference(args.out/'continued.json', args.checkpoint),
        binding=sources, loader_input_changed=False)
    (args.out/'continued.json').write_text(json.dumps(jsonable(continued), indent=2)+'\n')
    # Loading this new saved cursor executes zero target instructions.
    rp, ra, _ = restore(SimpleNamespace(artifact_root=args.artifact_root,
                                      checkpoint=args.out/'continued.json'))
    assert rp.state == p.state and bytes(rp.backing.data) == bytes(p.backing.data)
    assert ra.txm_publisher_state == arch.txm_publisher_state
    result = dict(status='PASS', new_target_instructions=len(raw['visited']),
        original_word_full_frame_backing_stack_match=True, zero_target_restore=True,
        dt_queries=raw['query_names'], target_entry_writes=publication,
        global_before=old_value, global_after=p.backing.integer(GLOBAL), stop=stop,
        source_binding=sources, loader_input_changed=False,
        same_bus_cpu=True, original_caller_connected=False,
        next_input='source-canonical TXM-entry/TXM-virt serialized DT names; then actual TXM-ro region producer')
    (args.out/'result.json').write_text(json.dumps(jsonable(result), indent=2)+'\n')
    (args.out/'new-events.json').write_text(json.dumps(jsonable(p.domain.events[first:]), indent=2)+'\n')
    print(json.dumps(jsonable({k:v for k,v in result.items() if k != 'source_binding'})))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', required=True, type=Path)
    parser.add_argument('--checkpoint', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.checkpoint = args.checkpoint or args.artifact_root/'runs/sptm-post-counter-20261210T195309.686629Z/continued.json'
    run(args)
