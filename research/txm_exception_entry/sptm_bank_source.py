"""Read-only register provenance on an existing SPTM startup LAB Bus.

Only SPRR_UPERM_EL0 and AGTCNTRDIR_EL1 have target writers in the saved
startup chain.  APCTL/SCTLR in genter_state.mmu_el20 are caller samples;
MDSCR is absent.  They deliberately have no entries in this interface.
No register bank, CPU save slot, Frame or backing byte is installed here.
"""
import argparse
import json
from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.txm_sptm_panic.panic_target import B, images, image_read

SPRR = 's3_6_c15_c1_5'
AGT = 's3_1_c15_c1_5'
MISSING = ('mdscr_el1', 's3_4_c15_c0_4', 'sctlr_el1')


def target_writers(artifact_root):
    """Bind complete constant-producing instructions and encoded MSRs."""
    source = images(artifact_root)
    value = covered = 0
    producers = []
    for offset in (0x6B7E8, 0x6B7EC, 0x6B7F0, 0x6B7F4):
        pc = B + offset
        word = int.from_bytes(image_read(source, pc, 4), 'little')
        if word & 0xFF80001F != 0xF2800000:
            raise ValueError('expected original MOVK X0 permission producer')
        shift = ((word >> 21) & 3) * 16
        mask = 0xFFFF << shift
        if covered & mask:
            raise ValueError('incomplete independent permission constant')
        covered |= mask
        value |= ((word >> 5) & 0xFFFF) << shift
        producers.append(dict(pc=pc, word=word))
    if covered != (1 << 64) - 1:
        raise ValueError('permission operand depends on an incoming register')
    sprr_word = int.from_bytes(image_read(source, B + 0x6B7F8, 4), 'little')
    agt_mov = int.from_bytes(image_read(source, B + 0x75314, 4), 'little')
    agt_word = int.from_bytes(image_read(source, B + 0x75318, 4), 'little')
    if (sprr_word, agt_mov, agt_word) != (0xD51EF1A0, 0x52800068, 0xD519F1A8):
        raise ValueError('different target source-register writers')
    return {
        SPRR: dict(value=value, writer=dict(pc=B + 0x6B7F8, word=sprr_word,
                    operand='X0; all four halfwords written by original MOVK',
                    producers=producers, bank_slot='control_bank.sprr_uperm_el0')),
        AGT: dict(value=(agt_mov >> 5) & 0xFFFF,
                  writer=dict(pc=B + 0x75318, word=agt_word,
                    operand='X8 from original MOV W8,#3',
                    producers=[dict(pc=B + 0x75314, word=agt_mov)],
                    bank_slot='counter_state.registers.agt_el1')),
    }


class SPTMBankSource:
    """A source handle bound to one current restored/live LAB memory and CPU.

    for_context returns only available register-value + writer records and
    rejects a recipient using another Bus, CPU or world.  It performs no
    cross-experiment copying and makes no hardware-continuity assertion.
    """
    def __init__(self, p, arch, artifact_root):
        self.p, self.arch = p, arch
        self.memory, self.backing = p.memory, p.backing
        self.cpu = p.context['cpu_data_pointer']
        self.world = p.context['bank']
        self.writers = target_writers(artifact_root)
        self._bound()

    def _bound(self):
        p, a = self.p, self.arch
        c, g, k = p.context, a.genter_state, a.control_context
        if (p.memory is not self.memory or p.backing is not self.backing or
                p.memory.backing is not self.backing or p.domain.backing is not self.backing or
                a.memory is not self.memory or a.state is not p.state or
                p.route.a is not a or a.caller is not p.bank_arch or
                c['cpu_data_pointer'] != self.cpu or c['bank'] != self.world or
                c['cpu_data_bank'] != self.world or not c['guarded'] or c['current_el'] != 1 or
                p.state['sp_world_bank'] != self.world or not p.state['guarded'] or
                not a.genter_done or g['current'] != 'SPTM' or
                g['tpidr_gl2'] != self.cpu or
                g['genter_link']['from_guarded'] is not True or
                g['genter_link']['world_switched'] is not False or
                g['genter_link']['mmu_switched'] is not False or
                k['world_bank'] != self.world or k['cpu_pointer'] != self.cpu or
                k['storage_bank'] != 'LAB-selected-active-EL1-control-bank' or
                a.control_operation != len(k['operation_pcs']) or
                B + 0x6B7F8 not in k['operation_pcs'] or
                B + 0x75318 not in a.counter_state['writes']):
            raise ValueError('NEED_SAME_SPTM_STARTUP_BUS_CPU_AND_PRODUCED_REGISTER_BANKS')
        actual = {SPRR: a.control_bank['sprr_uperm_el0'],
                  AGT: a.counter_state['registers']['agt_el1']}
        if any(actual[name] != row['value'] for name, row in self.writers.items()):
            raise ValueError('saved source slot differs from its actual target producer')

    def for_context(self, memory, *, cpu_pointer, world_bank):
        if memory is not self.memory or cpu_pointer != self.cpu or world_bank != self.world:
            raise ValueError('NEED_SAME_SPTM_BUS_CPU_WORLD_NO_CROSS_LAB_BANK_COPY')
        self._bound()
        return {name: dict(value=row['value'], writer=dict(row['writer'],
                    cpu_pointer=self.cpu, world_bank=self.world, current_world='SPTM',
                    provenance='actual target writer retained on this restored startup LAB Bus',
                    hardware_continuity=False, ttbr_transition_executed=False))
                for name, row in self.writers.items()}


def check(artifact_root, checkpoint):
    """One new source-binding check; restore only, zero target instructions."""
    from research.sptm_startup_memory.post_counter_check import restore
    p, arch, _ = restore(SimpleNamespace(artifact_root=artifact_root, checkpoint=checkpoint))
    before = dict(pc=p.state['pc'], events=len(p.domain.events),
                  requests=len(p.finite.requests), operation=arch.control_operation)
    source = SPTMBankSource(p, arch, artifact_root)
    rows = source.for_context(p.memory, cpu_pointer=p.context['cpu_data_pointer'],
                              world_bank=p.context['bank'])
    assert set(rows) == {SPRR, AGT} and all(name not in rows for name in MISSING)
    rejected = 0
    for memory, cpu, world in ((object(), source.cpu, source.world),
                               (p.memory, source.cpu + 8, source.world),
                               (p.memory, source.cpu, 'XNU')):
        try:
            source.for_context(memory, cpu_pointer=cpu, world_bank=world)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError('foreign source identity accepted')
    assert before == dict(pc=p.state['pc'], events=len(p.domain.events),
                          requests=len(p.finite.requests), operation=arch.control_operation)
    result = dict(status='PASS', new_source_checks=1, target_instructions=0,
                  checkpoint=str(checkpoint), cpu=hex(source.cpu), world_bank=source.world,
                  available={name: dict(value=hex(row['value']),
                             writer=hex(row['writer']['pc'])) for name, row in rows.items()},
                  missing=list(MISSING), foreign_identity_rejections=rejected,
                  source='same restored SPTM startup LAB Bus; read-only binding',
                  hardware_continuity=False)
    print(json.dumps(result))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--checkpoint', type=Path)
    args = parser.parse_args()
    checkpoint = args.checkpoint or args.artifact_root / 'runs' / \
        'sptm-post-counter-20261210T195309.686629Z/continued.json'
    check(args.artifact_root, checkpoint)
