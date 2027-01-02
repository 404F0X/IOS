"""New guarded ERET only; reuse the accepted return-register checkpoint."""
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm import startup
from research.sptm_request_lifecycle import return_registers_check as previous
from research.sptm_request_lifecycle.eret import EretArch, return_plan, SEMANTICS, B, ERET
from research.sptm_startup_memory.sort_check import state_json
from research.txm_sptm_panic.panic_target import images, image_read
import unicorn
from unicorn import arm64_const as A

PRIOR = ROOT / 'runs/sptm-return-registers/20261210T091511.040393Z/continued.json'


def restore(args):
    saved = json.loads(PRIOR.read_text())
    p, old = previous.restore(args)
    p.backing.data[:] = (PRIOR.parent / saved['ram']).read_bytes()
    frame = copy.deepcopy(saved['frame'])
    frame['q'] = [bytes.fromhex(q) for q in frame['q']]
    p.state.clear(); p.state.update(frame)
    p.context.clear(); p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context = copy.deepcopy(saved['stack_banks'])
    p.token.clear(); p.token.update(saved['fetch_token'])
    p.finite.context.clear(); p.finite.context.update(saved['finite_context'])
    p.finite.entries[:] = saved['finite_entries']
    p.finite.accesses[:] = saved['finite_accesses']
    p.finite.requests[:] = saved['finite_requests']
    old.pipeline_arch.pipeline.clear(); old.pipeline_arch.pipeline.update(saved['pipeline'])
    arch = EretArch(old.provider, p.bank_arch, p.memory, p.state, key_b=old.key_b,
                    key_a=old.key_a, cpu_context=old.cpu_context, finite=p.finite,
                    pipeline_arch=old.pipeline_arch, entry_registers=saved['entry_registers'],
                    guarded_registers=copy.deepcopy(saved['guarded_registers']))
    p.route.a = arch; arch.begin(ERET, p.token)
    assert p.state['pc'] == ERET
    return p, arch, saved


def raw_hook(before, initial, saved, sp_banks):
    """Independent GXF hook around the unchanged ERET word, not native GXF.

    Unicorn has no guarded register banks. Its hook supplies only the pinned
    m1n1 virtual-EL2 route; it does not emulate cL4 mappings or keys.
    """
    u = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.mem_map(B, (len(before) + 4095) & ~4095); u.mem_write(B, before)
    for i, v in enumerate(initial['x']): u.reg_write(getattr(A, 'UC_ARM64_REG_X' + str(i)), v)
    for i, v in enumerate(initial['q']): u.reg_write(getattr(A, 'UC_ARM64_REG_Q' + str(i)), int.from_bytes(v, 'little'))
    u.reg_write(A.UC_ARM64_REG_SP, initial['sp'])
    u.reg_write(A.UC_ARM64_REG_NZCV, initial['nzcv'] << 28)
    seen = []
    def instruction(u, pc, width, _):
        assert pc == ERET and width == 4
        assert bytes(u.mem_read(pc, 4)) == bytes.fromhex('e0039fd6')
        value = saved['spsr_gl1']; mode = value & 31
        assert mode in (8, 9)
        physical = (value & ~31) + mode - 4
        bank = 'SP_EL1' if mode & 1 else 'SP_EL0'
        u.reg_write(A.UC_ARM64_REG_SP, sp_banks[bank])
        u.reg_write(A.UC_ARM64_REG_NZCV, value & 0xf0000000)
        u.reg_write(A.UC_ARM64_REG_PC, saved['elr_gl1'])
        seen.append(dict(pc=pc, word=0xd69f03e0, physical_pstate=physical, bank=bank))
        u.emu_stop()
    u.hook_add(unicorn.UC_HOOK_CODE, instruction)
    u.emu_start(ERET, 0, count=1)
    result = dict(x=[u.reg_read(getattr(A, 'UC_ARM64_REG_X' + str(i))) for i in range(31)],
                  q=[u.reg_read(getattr(A, 'UC_ARM64_REG_Q' + str(i))).to_bytes(16, 'little') for i in range(32)],
                  pc=u.reg_read(A.UC_ARM64_REG_PC), sp=u.reg_read(A.UC_ARM64_REG_SP),
                  nzcv=u.reg_read(A.UC_ARM64_REG_NZCV) >> 28)
    return result, bytes(u.mem_read(B, len(before))), seen


class Result(C.Structure):
    _fields_ = [(key, C.c_uint64) for key in ('pc', 'sp', 'pstate', 'bank')]


def inactive_sp_regression(args):
    p, arch, _ = restore(args)
    arch.eret_context = dict(semantics=SEMANTICS, provenance='LAB', world='SPTM',
        sprr_enabled=True, user=False, iss=0, host_locked=True)
    registers = arch.guarded_registers['registers']
    registers['spsr_gl1'] = 0x13c9
    banks = p.bank_arch.stack_context['sp_banks']
    banks['SP_EL0'] += 3
    before = copy.deepcopy(p.state); ram = bytes(p.backing.data); epoch = arch.local_epoch
    retained = dict(banks)
    target = registers['elr_gl1']
    assert startup.execute(p.route, p.token, ERET-B, return_pc=target, limit=3) == dict(status='RETURNED', pc=target)
    raw, raw_ram, _ = raw_hook(ram, before, registers, retained)
    assert state_json(raw) == state_json(p.state) and raw_ram == bytes(p.backing.data) == ram
    lib = C.CDLL(str(args.output / 'eret-readable.so'))
    lib.sptm_eret.argtypes = [C.c_uint64] * 4 + [C.c_int, C.c_int, C.POINTER(Result)]
    result = Result()
    assert lib.sptm_eret(0x13c9, target, retained['SP_EL0'], retained['SP_EL1'], 1, 0, C.byref(result)) == 0
    assert (result.pc, result.sp, result.pstate, result.bank) == (
        p.state['pc'], p.state['sp'], p.state['physical_pstate'], p.state['pstate_sp'])
    assert p.state['sp'] == before['sp'] == retained['SP_EL1'] and banks == retained
    assert arch.local_epoch == epoch + 1
    report = dict(result='PASS', new_case='EL1h return retains unaligned inactive SP_EL0',
        sp_banks={k:hex(v) for k,v in retained.items()}, plan=arch.last_return,
        full_frame_RAM_raw_hook_C_equal=True, prior_passed_checks_reexecuted=False)
    (args.output / 'inactive-sp-check.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))


def run(args):
    out = args.output; out.mkdir(parents=True, exist_ok=True)
    p, arch, saved = restore(args)
    assert image_read(images(args.artifact_root), ERET, 4) == bytes.fromhex('e0039fd6')
    initial = copy.deepcopy(p.state); ram = bytes(p.backing.data)
    base_context = copy.deepcopy(p.context); base_sp = copy.deepcopy(p.bank_arch.stack_context)
    token = copy.deepcopy(p.token); pipeline = copy.deepcopy(arch.pipeline_arch.pipeline)
    finite = copy.deepcopy((p.finite.entries, p.finite.accesses, p.finite.requests))
    epoch = arch.local_epoch
    context = dict(semantics=SEMANTICS, provenance='LAB', world='SPTM', sprr_enabled=True,
                   user=False, iss=0, host_locked=True)
    stop = p.stop(lambda: startup.execute(p.route, p.token, ERET - B))
    assert stop['reason'] == 'NEED_EXPLICIT_PINNED_GXF_ERET_CONTEXT'
    assert p.state == initial and p.context == base_context
    arch.eret_context = context
    current = p.stop(lambda: startup.execute(p.route, p.token, ERET - B))
    assert current['reason'] == 'NEED_CL4_MMU_KEYS_SP_AND_FETCH_CONTEXT'
    assert arch.guarded_registers['registers']['spsr_gl1'] == 0x13c5
    assert (p.state == initial and p.context == base_context and p.token == token
            and p.bank_arch.stack_context == base_sp and bytes(p.backing.data) == ram
            and arch.pipeline_arch.pipeline == pipeline and arch.last_return is None)
    so = out / 'eret-readable.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(so), str(Path(__file__).with_name('eret.c'))], check=True)
    lib = C.CDLL(str(so)); lib.sptm_eret.argtypes = [C.c_uint64] * 4 + [C.c_int, C.c_int, C.POINTER(Result)]
    regs = arch.guarded_registers['registers']; sp = base_sp['sp_banks']
    target = regs['elr_gl1']; sentinel = Result(1, 2, 3, 4)
    assert lib.sptm_eret(0x13c5, target, sp['SP_EL0'], sp['SP_EL1'], 1, 0, C.byref(sentinel)) == 2
    assert bytes(sentinel) == bytes(Result(1, 2, 3, 4))
    rows = []
    for sample in (0x13c8, 0xa00013c9):
        # New independent architecture ABI examples, never attributed to PRIOR.
        p.state.clear(); p.state.update(copy.deepcopy(initial))
        p.context.clear(); p.context.update(copy.deepcopy(base_context))
        p.bank_arch.stack_context = copy.deepcopy(base_sp)
        p.token.clear(); p.token.update(token)
        arch.pipeline_arch.pipeline.clear(); arch.pipeline_arch.pipeline.update(copy.deepcopy(pipeline))
        arch.local_epoch = epoch; arch.last_return = None
        regs['spsr_gl1'] = sample
        events = len(p.domain.events)
        assert startup.execute(p.route, p.token, ERET - B, return_pc=target, limit=3) == dict(status='RETURNED', pc=target)
        expected, raw_ram, trace = raw_hook(ram, initial, regs, sp)
        assert state_json(p.state) == state_json(expected)
        assert raw_ram == bytes(p.backing.data) == ram
        result = Result()
        assert lib.sptm_eret(sample, target, sp['SP_EL0'], sp['SP_EL1'], 1, 0, C.byref(result)) == 0
        assert (result.pc, result.sp, result.pstate, result.bank) == (
            p.state['pc'], p.state['sp'], p.state['physical_pstate'], p.state['pstate_sp'])
        assert arch.local_epoch == epoch + 1 and p.token['epoch'] == epoch + 1
        assert p.context['banks'][p.context['bank']]['daif'] == sample & 0x3c0
        assert not [e for e in p.domain.events[events:] if e['kind'] == 'write']
        assert finite == (p.finite.entries, p.finite.accesses, p.finite.requests)
        rows.append(dict(explicit_LAB_saved_spsr=hex(sample), actual_words=len(trace),
                         plan=arch.last_return, frame=state_json(p.state), raw_hook_trace=trace))
    report = dict(result='PASS', accepted_checkpoint=str(PRIOR), prior_checks_reexecuted=False,
                  accepted_input_result=current, accepted_spsr='0x13c5', accepted_mode='virtual EL1h',
                  accepted_world_target='CL4', accepted_input_state_preserved=True,
                  missing_context=stop, new_virtual_EL2_component_cases=rows,
                  raw_reference='unchanged ERET word with independent pinned-m1n1 architecture hook; Unicorn has no GXF',
                  independent_readable_C_equal=True, RAM_unchanged=True,
                  next='actual saved-mode producer and CL4 MMU/keys/SP/fetch context',
                  reference='https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1806-L1858')
    (out / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('result', 'accepted_input_result', 'accepted_world_target', 'RAM_unchanged')}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case', choices=('initial', 'inactive-sp'), default='initial')
    args=parser.parse_args()
    if args.case == 'inactive-sp': inactive_sp_regression(args)
    else: run(args)
