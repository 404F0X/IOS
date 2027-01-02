"""Connect the real pre-TXM saver to the restored SPTM startup Bus.

This is a NEW explicit LAB function-entry ABI on that same CPU/backing, not
a continuation from the pending boot caller and not a repair of an old SVC.
Missing entry registers stay missing.  In particular the target's early
MDSCR/APCTL writers preserve incoming bits; their later constant/restore
writes cannot supply an earlier save.  SCTLR has an independent early
constant producer, but publishing it needs its MMU/PAC side effects.
"""
import argparse
import copy
import json
from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm import startup
from research.sptm_startup_memory.post_counter import PostCounterArch
from research.sptm_startup_memory.post_counter_check import restore as restore_previous
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.guarded_permissions import permission_view
from research.sptm_startup_memory.ctrr_control_tail_check import rebase
from research.recovery.sptm_loader_restore import overlays, relative_reference
from research.recovery.sptm_boot_base import jsonable
from research.txm_sptm_panic.panic_target import B, images, image_read
from research.txm_exception_entry.sptm_bank_source import SPTMBankSource, SPRR, AGT, target_writers

ENTRY, MDSCR_READ, ERET = B + 0x60AB8, B + 0x60B14, B + 0x60B60
PIN = '1c6e5d8914628250709350418546f6bdc426f8cd'
CONSTRAINTS = {
    'mdscr_el1': dict(early_read=B+0x6B77C, early_writer=B+0x6B784,
        operation='incoming_MDSCR_EL1 | 0x1000; all other bits retained',
        needs='same-active-mmu entry MDSCR; no independent constant before its first save',
        later_constant_writer=B+0x60B20, later_constant_is_after_save=True),
    's3_4_c15_c0_4': dict(early_read=B+0x6B61C, early_writer=B+0x6B630,
        operation='(incoming_APCTL_EL1 | 0x11) & ~0x6; other bits retained',
        needs='same-active-mmu entry APCTL plus sprr_update_pac effects',
        m1n1_initialization='hv_sprr.c:182 sets mmu_el20.apctl=APCTL_ENABLE_EL1; not the saved LAB sample'),
    'sctlr_el1': dict(producer_start=B+0x6B738, early_writer=B+0x6B748,
        operation='all four halfwords produced: 0x10001000fc14713d',
        needs='same-MMU sprr_write_sctlr: shadow build on M transition, PAC/VBAR update',
        m1n1_source='hv_sprr.c:1127-1146,1478,1548-1550'),
}


def target_words(artifact_root):
    from capstone import Cs, CS_ARCH_ARM64
    source = images(artifact_root)
    decoder = Cs(CS_ARCH_ARM64, 0)
    words = {i.address-B: (int.from_bytes(i.bytes, 'little'),
                          i.mnemonic + (' ' + i.op_str if i.op_str else ''))
             for i in decoder.disasm(image_read(source, ENTRY, ERET-ENTRY+4), ENTRY)}
    assert len(words) == 43 and words[0x60B14] == (0xD5300249, 'mrs x9, mdscr_el1')
    # Original upstream source slices, retained as constraints rather than
    # installing those values into the active register bank.
    expected = {
        0x6B61C: '80f03cd5000040b200007cb200f87e9200f87d9280f01cd5',
        0x6B738: '0000e2f20000c2f28082bff2a0278ef2001018d5',
        0x6B77C: '4c0230d58c0174b24c0210d5',
    }
    for off, value in expected.items():
        assert image_read(source, B+off, len(value)//2).hex() == value
    return words


class StartupPreTXMArch(PostCounterArch):
    def _entry_identity(self, pc):
        self._bound(pc)
        k = self.pre_txm_state
        if (self.memory is not self.pre_txm_memory or self.state is not self.pre_txm_frame or
                self.caller.context['cpu_data_pointer'] != k['cpu_pointer'] or
                self.caller.context['bank'] != k['world_bank'] or
                self.genter_state['current'] != 'SPTM' or
                self.genter_state['tpidr_gl2'] != k['cpu_pointer']):
            self._stop(pc, 'NEED_SAME_STARTUP_PRE_TXM_BUS_CPU_WORLD')

    def target_mrs(self, pc, word, register):
        if not ENTRY <= pc < ERET:
            return super().target_mrs(pc, word, register)
        self._entry_identity(pc)
        if self.code_words[pc-B][0] != word:
            self._stop(pc, 'NEED_ORIGINAL_PRE_TXM_MRS')
        if register == 's3_6_c15_c11_1':
            value = self.genter_state['tpidr_gl2']
        elif register == SPRR:
            value = self.control_bank['sprr_uperm_el0']
        elif register == AGT:
            value = self.counter_state['registers']['agt_el1']
        else:
            # APCTL/SCTLR genter samples deliberately do not participate.
            self._stop(pc, 'NEED_MEASURED_PRE_TXM_ENTRY_REGISTER_' + register)
        self.memory.domain._record(self.memory.actor, 'startup-pre-txm-register-read', pc, None, 8,
            word=word, register=register, value=value, cpu_pointer=self.pre_txm_state['cpu_pointer'])
        return value

    def target_msr(self, pc, word, register, value):
        if not ENTRY <= pc < ERET:
            return super().target_msr(pc, word, register, value)
        self._entry_identity(pc)
        if self.code_words[pc-B][0] != word or value != self.state['x'][word & 31]:
            self._stop(pc, 'NEED_ORIGINAL_PRE_TXM_MSR_OPERAND')
        with self.memory.domain.serial_section():
            if register == 's3_6_c15_c10_6':
                self.genter_state['worlds']['SPTM']['exception']['elr'] = value
            elif register == 's3_6_c15_c10_3':
                self.genter_state['worlds']['SPTM']['exception']['spsr'] = value
            elif register == SPRR:
                self.control_bank['sprr_uperm_el0'] = value
                q = self.permission_state
                q['view'] = permission_view(self.control_bank['sprr_pperm_el1'], value)
                q['rebuilds'] += 1
            else:
                self._stop(pc, 'NEED_PRE_TXM_REGISTER_WRITE_EFFECTS_' + register)
            row = dict(pc=pc, word=word, register=register, value=value)
            self.pre_txm_state['register_writes'].append(row)
            self.memory.domain._record(self.memory.actor, 'startup-pre-txm-register-write', pc, None, 8,
                **{k:v for k,v in row.items() if k != 'pc'}, hardware_permission_effects=False)

    def exception_return(self, pc, word, state):
        self._stop(pc, 'NEED_PRE_TXM_GXF_ERET_CONTEXT')


def install(p, arch, artifact_root, *, saved_state=None):
    """Extend the same live architecture object; replace no Bus/Frame/bank."""
    if not isinstance(arch, PostCounterArch) or p.route.a is not arch:
        raise ValueError('current SPTM post-counter architecture required')
    if saved_state is None:
        source = SPTMBankSource(p, arch, artifact_root)
        sources = source.for_context(p.memory, cpu_pointer=p.context['cpu_data_pointer'],
                                     world_bank=p.context['bank'])
        saved_state = dict(cpu_pointer=source.cpu, world_bank=source.world,
            source_bindings=sources, register_writes=[], entry_abi=None)
    else:
        saved_state = copy.deepcopy(saved_state)
        expected = target_writers(artifact_root)
        for name in (SPRR, AGT):
            assert saved_state['source_bindings'][name]['value'] == expected[name]['value']
        assert saved_state['cpu_pointer'] == p.context['cpu_data_pointer']
        assert saved_state['world_bank'] == p.context['bank']
        assert p.backing.integer(p.context['cpu_data_pointer']+0x960) == expected[SPRR]['value']
    arch.__class__ = StartupPreTXMArch
    arch.code_words = dict(arch.code_words)
    arch.code_words.update(target_words(artifact_root))
    arch.pre_txm_state = saved_state
    arch.pre_txm_memory, arch.pre_txm_frame = p.memory, p.state
    return arch


def admit_lab_call(p, arch, arguments):
    """NEW explicit EL1h function-entry ABI; no outgoing boot return invented."""
    if len(arguments) != 8 or any(type(v) is not int or not 0 <= v < 1<<64 for v in arguments):
        raise ValueError('eight explicit outgoing TXM arguments required')
    arch._entry_identity(p.state['pc'])
    if arch.pre_txm_state['entry_abi'] is not None:
        raise ValueError('pre-TXM component call already admitted')
    stack = p.bank_arch.stack_context
    before = dict(pc=p.state['pc'], sp=p.state['sp'], pstate_sp=p.state['pstate_sp'])
    stack['sp_banks'][p.state['active_sp_bank']] = p.state['sp']
    incoming = stack['sp_banks']['SP_EL1']
    if incoming & 15:
        raise ValueError('existing aligned SPTM SP_EL1 bank required')
    p.state.update(pc=ENTRY, sp=incoming, pstate_sp=1, active_sp_bank='SP_EL1')
    p.state['x'][:8] = list(arguments)
    stack['pstate_sp'] = 1
    arch.genter_state['physical_pstate'] |= 1
    arch.pre_txm_state['entry_abi'] = dict(kind='NEW explicit LAB pre-TXM function-entry ABI',
        before=before, arguments=list(arguments), entry=ENTRY,
        same_bus_cpu=True, native_boot_caller_connected=False, historical_frame_backfill=False)
    p.domain._record(p.memory.actor, 'startup-pre-txm-new-call-abi', None, None, 0,
        entry=ENTRY, cpu_pointer=p.context['cpu_data_pointer'], provenance='LAB',
        same_bus_cpu=True, native_boot_caller_connected=False)


def resume(p, arch):
    """Execute the actual saver on its current Frame; never fill a register."""
    arch._entry_identity(p.state['pc'])
    if not ENTRY <= p.state['pc'] <= ERET:
        raise ValueError('pre-TXM function cursor required')
    try:
        return startup.execute(p.route, p.token, p.state['pc']-B, limit=100)
    finally:
        synchronize_component_pstate(arch)


def restore(args):
    p, arch, saved = restore_previous(args, expected_pc=MDSCR_READ)
    return p, install(p, arch, args.artifact_root, saved_state=saved['startup_pre_txm']['state']), saved


def run(args):
    from research.sptm_startup_memory.post_counter_oracle import original
    p, old, saved = restore_previous(args)
    arch = install(p, old, args.artifact_root)
    args.out.mkdir(parents=True, exist_ok=False)
    admit_lab_call(p, arch, list(p.state['x'][:8]))
    initial = copy.deepcopy(p.state)
    physical, stack = bytes(p.backing.data), bytes(p.backing.storages[0]['data'])
    request_count, first = len(p.finite.requests), len(p.domain.events)
    try:
        resume(p, arch)
    except Exception as exc:
        if (getattr(exc, 'pc', None), getattr(exc, 'why', None)) != \
                (MDSCR_READ, 'NEED_MEASURED_PRE_TXM_ENTRY_REGISTER_mdscr_el1'):
            raise
        stop = dict(pc=MDSCR_READ, reason=exc.why)
    else:
        raise AssertionError('missing MDSCR entry value must stop')
    cpu = p.context['cpu_data_pointer']
    expected = arch.pre_txm_state['source_bindings'][SPRR]['value']
    assert p.backing.integer(cpu+0x960) == expected
    assert arch.control_bank['sprr_uperm_el0'] == 0x8004000C8080
    assert p.backing.read(0, cpu+0x968, 32) == physical[cpu+0x968-B:cpu+0x988-B]
    assert len(p.finite.requests) == request_count
    # One independent original-word comparison of this new integration path.
    # The oracle stops before the unprovided MDSCR MRS, with independent
    # register decoding and ordinary Unicorn execution for the other words.
    registers = {'s3_6_c15_c11_1':cpu, SPRR:expected}
    seen = []
    def architecture(u, pc, word, text, reg):
        if word & 0xFFC00000 != 0xD5000000:
            return False
        enc = ((word>>19)&3, (word>>16)&7, (word>>12)&15, (word>>8)&15, (word>>5)&7)
        names = {(3,6,15,11,1):'s3_6_c15_c11_1', (3,6,15,1,5):SPRR,
                 (3,6,15,10,6):'elr_gl1', (3,6,15,10,3):'spsr_gl1'}
        if enc not in names:
            return False
        name = names[enc]
        if word & (1<<21):
            value = registers[name]
            u.reg_write(reg('x'+str(word&31)), value)
        else:
            value = u.reg_read(reg('x'+str(word&31)))
            registers[name] = value
        seen.append(dict(pc=pc, register=name, value=value))
        u.reg_write(reg('pc'), pc+4)
        return True
    dt = (args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    raw = original(physical, stack, initial, p.backing.abi, arch.key_b, B+0x410000,
                   dt, arch.code_words, MDSCR_READ, architecture=architecture)
    assert raw['frame'] == {k:p.state[k] for k in raw['frame']}
    assert raw['physical'] == bytes(p.backing.data) and raw['stack'] == bytes(p.backing.storages[0]['data'])
    assert registers[SPRR] == arch.control_bank['sprr_uperm_el0']
    assert raw['writes'] == [['w', B+0x60AFC, cpu+0x960, expected.to_bytes(8,'little').hex()]]
    checkpoint = copy.deepcopy(saved)
    checkpoint.update(frame=p.state, stack_banks=p.bank_arch.stack_context,
        genter_state=arch.genter_state, gxf_control_bank=arch.control_bank,
        guarded_permission_state=arch.permission_state)
    base = (args.checkpoint.parent/saved['ram']['path']).read_bytes()
    checkpoint['ram']['overlays'] = overlays(base, p.backing.data)
    rebase(checkpoint, args.checkpoint, args.out/'continued.json')
    checkpoint['post_counter']['source_checkpoint'] = relative_reference(args.out/'continued.json',
        args.checkpoint.parent/saved['post_counter']['source_checkpoint'])
    checkpoint['startup_pre_txm'] = dict(state=arch.pre_txm_state, stop=stop,
        source_checkpoint=relative_reference(args.out/'continued.json', args.checkpoint),
        source_pin=PIN, upstream_constraints=CONSTRAINTS,
        real_boot_boundary='890b0 loader/TTBR gap retained; fresh component call')
    (args.out/'continued.json').write_text(json.dumps(jsonable(checkpoint), indent=2)+'\n')
    rp, ra, _ = restore(SimpleNamespace(artifact_root=args.artifact_root,
                                      checkpoint=args.out/'continued.json'))
    assert rp.state == p.state and ra.pre_txm_state == arch.pre_txm_state
    assert bytes(rp.backing.data) == bytes(p.backing.data)
    result = dict(status='PASS', new_target_instructions=len(raw['visited']),
        saved_environment_fields=1, cpu=hex(cpu), saved_sprr=hex(expected),
        register_writes=arch.pre_txm_state['register_writes'], stop=stop,
        original_word_full_frame_backing_stack_match=True, zero_target_restore=True,
        same_bus_cpu=True, entry_abi='NEW explicit LAB function-entry call',
        txm_entry_pointer=hex(arch.genter_state['worlds']['SPTM']['exception']['elr']),
        missing=['mdscr_el1','s3_4_c15_c0_4','sctlr_el1'], upstream_constraints=CONSTRAINTS)
    (args.out/'result.json').write_text(json.dumps(jsonable(result), indent=2)+'\n')
    (args.out/'new-events.json').write_text(json.dumps(jsonable(p.domain.events[first:]), indent=2)+'\n')
    print(json.dumps(jsonable(result)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--checkpoint', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.checkpoint = args.checkpoint or args.artifact_root/'runs/sptm-post-counter-20261210T195309.686629Z/continued.json'
    run(args)
