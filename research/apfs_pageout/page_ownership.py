"""Bind the actual SPTM boot handoff to the retained same-domain inventory.

The AVAILABLE writer is75d48 ->884c8 ->87b68/87c60 (kind0 ->11).
Its enclosing75cc8 first requires bit14, whose real76300 producer retypes
the named TXM-rx descriptor33 ->5. These entries execute on saved RAM;
this module supplies no flags, descriptor, frame-kind or query result.
"""
import copy
import json

from research.sptm import adapter
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm_startup_memory.shared_export import SharedExportArch, B
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.boot_caller_words import WORDS as CALLER_WORDS, FUNCTION_ENTRIES

HANDOFF = B + 0x75cc8
TXM_HANDSHAKE = B + 0x76300
AVAILABLE_KIND = 0
XNU_HANDOFF_KIND = 11
REQUEST = 0x100000001
TXM_DESCRIPTOR_SOURCE = B + 0x73e18


class PageOwnershipArch(SharedExportArch):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(self.code_words); self.code_words.update(CALLER_WORDS)
        self.function_entries = tuple(sorted(set(self.function_entries) | set(FUNCTION_ENTRIES)))


def restore(artifact_root, checkpoint):
    """Restore the accepted export RAM, Frame and explicit architecture domain."""
    saved = json.loads(checkpoint.read_text())
    p = prepare_owner_return(adapter.load_artifacts(artifact_root))
    p.backing.data[:] = (checkpoint.parent / saved['ram']['path']).read_bytes()
    p.context.clear(); p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context = copy.deepcopy(saved['stack_banks'])
    frame = copy.deepcopy(saved['frame'])
    frame['q'] = [bytes.fromhex(v) for v in frame['q']]
    c, k = p.context, p.bank_arch.stack_context
    frame.update(current_el=c['current_el'], guarded=c['guarded'], pstate_bank=c['bank'],
        daif=c['banks'][c['bank']]['daif'], pstate_sp=k['pstate_sp'], sp_world_bank=k['world_bank'],
        active_sp_bank='SP_EL0' if k['pstate_sp'] == 0 else 'SP_EL' + str(k['current_el']))
    p.state.clear(); p.state.update(frame)
    p.token.clear(); p.token.update(copy.deepcopy(saved['fetch_token']))
    p.finite.context.clear(); p.finite.context.update(copy.deepcopy(saved['finite_context']))
    for name in ('entries', 'accesses', 'requests'):
        getattr(p.finite, name)[:] = copy.deepcopy(saved['finite_' + name])
    pipeline = p.route.a
    pipeline.pipeline.clear(); pipeline.pipeline.update(copy.deepcopy(saved['pipeline']))
    kb = lab_config()
    ka = dict(kb, key_name='APIA', enia=kb['enib']); del ka['enib']
    ka['key_lo'] ^= 0x1111111111111111; ka['key_hi'] ^= 0x2222222222222222
    inventory = dict(complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete', other_async_operations=[])
    phys = int.from_bytes(p.backing.data[0x5bb40:0x5bb48], 'little')
    end = int.from_bytes(p.backing.data[0x5bb48:0x5bb50], 'little')
    arch = PageOwnershipArch(pipeline, p.bank_arch, p.memory, p.state,
        key_b=kb, key_a=ka, cpu_context=dict(complete=True,
            world_bank=c['bank'], mode=1, tpidr_el2=None),
        finite=p.finite, pipeline_arch=pipeline, scope_inventory=inventory,
        first_avail_range=(phys, end))
    for name in ('local_epoch', 'window', 'last_dsb', 'completed_requests', 'layout_dmb'):
        setattr(arch, name, copy.deepcopy(saved['maintenance'][name]))
    arch.token = p.token; p.route.a = arch
    return p, arch, kb, ka, saved


def enter_handoff(p, arch):
    """Explicit local call ABI: actual earlier BootArgs+20 producer's value."""
    p.state['pc'] = HANDOFF
    p.state['x'][0] = int.from_bytes(p.backing.data[0xa51a8:0xa51b0], 'little')
    arch.admit_75cc8_entry(HANDOFF)


def enter_txm_handshake(p):
    """Actual callback selected by class1/index1 request; no argument inputs."""
    p.state['pc'] = TXM_HANDSHAKE


def enter_txm_descriptor_source(p):
    """Real inlined73638 publisher prefix; its loader lookup precedes stores."""
    p.state['pc'] = TXM_DESCRIPTOR_SOURCE


def checkpoint(p, arch, saved):
    from research.sptm_startup_memory.sort_check import state_json
    result = copy.deepcopy(saved)
    result.update(frame=state_json(p.state), ram=dict(base=hex(B), path='continued.ram.bin'),
        stack_banks=p.bank_arch.stack_context, execution_context=p.context,
        fetch_token=p.token, finite_context=p.finite.context,
        finite_entries=p.finite.entries, finite_accesses=p.finite.accesses,
        finite_requests=p.finite.requests, pipeline=arch.pipeline_arch.pipeline)
    result['maintenance'] = {name: getattr(arch, name) for name in
        ('local_epoch', 'window', 'last_dsb', 'completed_requests', 'layout_dmb')}
    return result
