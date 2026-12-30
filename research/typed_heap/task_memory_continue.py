"""Resume the retained task memory-warning path with two APFS scalar inputs.

The old DT policy is provisional; this is an independent offline component.
Only max_mem's eight bytes cross from APFS. No task/proc/zone value is supplied.
Old checkpoints are read-only. Output is a new typed-task-memory-continue tree.
"""
import argparse
import ast
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import textwrap
import types

import task_footprint_producer as footprint
import permanent_zone_init as prior
import policy_startup as policy
import startup_log_runtime as logging
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc

v, s, B = prior.v, prior.s, prior.B
ENTRY, HANDOFF = B+0x8059220, B+0x80590dc
MAXMEM, WARNING, BOOTARGS = B+0xaba2ac0, B+0xab56970, B+0x7ad5568
PARENT = 'typed-task-footprint/checkpoint.json.gz'


def build(q, kernel, out):
    artifacts = Path(__file__).resolve().parents[3]/'recovered-artifacts'
    _, _, image, _ = v.image_binding(kernel)
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(vars(v))
    tree = ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n, ast.FunctionDef)],
        type_ignores=[]), str(lift), 'exec'), ns)
    old_translate = ns['translate']

    def translate(instruction):
        if instruction.mnemonic == 'sdiv':
            assert instruction.reg_name(instruction.operands[0].reg).startswith('w')
            a, b = ['(int64_t)(int32_t)('+ns['val'](instruction, operand)+')'
                    for operand in instruction.operands[1:]]
            return ns['target'](instruction.reg_name(instruction.operands[0].reg),
                               '('+b+' ? (uint32_t)('+a+'/'+b+') : 0)')
        return old_translate(instruction)

    ns['translate'] = translate
    script = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(script)) if isinstance(n, ast.For)
        and isinstance(n.target, ast.Name) and n.target.id == 'i'
        and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translator = textwrap.dedent(ast.get_source_segment(script, loop))
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    decoder.detail = True
    functions, lines = [], []
    spans = [('memory_warning_calculation', 0x8059220, 0x8059260),
             ('warning_publication_and_cpumon_call', 0x8058f8c, 0x8058fa4),
             ('cpumon_entry_to_first_BootArgs_read', 0x8068ce8, 0x8068d04)]
    for name, start, end in spans:
        address = B+start
        raw = bytes(image.raw_byte(pc) for pc in range(address, B+end))
        ctx = dict(vars(v), ns=ns, raw=raw, off=0, va=address,
            decoded=list(decoder.disasm(raw, address)), cases=[], words=[], unsupported=[], calls=set(), emitted=set())
        exec(compile(translator, __file__+':R77', 'exec'), ctx)
        assert not ctx['unsupported'], ctx['unsupported']
        functions.append(dict(name=name, entry=hex(address), end=hex(B+end), words=ctx['words']))
        lines += ctx['cases']
    source = dict(functions=functions, parent=PARENT, kernel=str(kernel),
        scope='independent offline task_init continuation; provisional uncommitted DT policy',
        stop_before_proc_size=hex(HANDOFF), task_or_zone_results_supplied=False,
        public_source='osfmk/kern/task.c:1044..1075 and proc_init_cpumon_params entry')
    directory = out/'map'
    directory.mkdir()
    for name in ('map.c', 'map.h'):
        (directory/name).write_bytes((r77/name).read_bytes())
    (directory/'lifted.inc').write_text('\n'.join(lines)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions), indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words'])+'\n')
    subprocess.run(['gcc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'), str(directory/'map.c')], check=True)
    subprocess.run(['gcc', '-shared', '-fPIC', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
        str(Path(__file__).with_suffix('.c')), '-o', str(out/'semantic.so')], check=True)
    return source


def apfs_scalar(q, name):
    path = q/'sptm-boot-region-transition-live/apfs-nx-dk'/name/'target.json.gz'
    with gzip.open(path, 'rt') as f:
        case = json.load(f)
    data, present = bytearray(8), bytearray(8)
    for block in case['blocks']:
        start, raw = block['address'], bytes.fromhex(block['data'])
        lo, hi = max(MAXMEM, start), min(MAXMEM+8, start+len(raw))
        if lo < hi:
            data[lo-MAXMEM:hi-MAXMEM] = raw[lo-start:hi-start]
            present[lo-MAXMEM:hi-MAXMEM] = b'\1'*(hi-lo)
    assert all(present), ('APFS max_mem incomplete', name)
    value = int.from_bytes(data, 'little')
    assert value == {'vm': 512 << 20, '8g': 8 << 30}[name]
    return bytes(data), dict(path=str(path), address=hex(MAXMEM), bytes=data.hex(), value=value,
        provenance=case.get('max_mem_source'), role='eight-byte scalar from separate explicit APFS software-memory model')


def run_case(q, out, source, name, semantic):
    saved, state, frame, abi = footprint.restore_checkpoint(q)
    assert frame.pc == ENTRY and frame.error == 1
    state.source = source
    state.trace = []
    original_pending = {k: x for k, x in saved.items() if k.startswith('pending_')}
    raw, origin = apfs_scalar(q, name)
    assert not any(MAXMEM+j in state.memory for j in range(8))
    state.memory.update((MAXMEM+j, b) for j, b in enumerate(raw))
    # Writable output declarations admit actual stores, without inventing reads.
    helper_stack = (frame.sp-0x30, frame.sp)
    state.output_extents = tuple(state.output_extents)+(helper_stack, (WARNING, WARNING+4))
    frame.error = frame.detail = 0
    initial = copy.deepcopy(state), abi.Frame.from_buffer_copy(bytes(frame))
    before = dict(state.memory)
    keys = {k: tuple(int(x, 16) for x in p) for k, p in saved['software_LAB_keys'].items()}
    words = [w for f in source['functions'] for w in f['words']]
    code = {int(w[0], 16): bytes.fromhex(w[1]) for w in words}
    sites = {int(w[0], 16): (int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2])
        for w in words if w[2] in ('pacibsp', 'retab', 'autibsp', 'mrs')}
    bus = prior.SerialBus(state)
    architecture = prior.Architecture(state, sites, keys, {})
    abi.Native(bus, architecture, frame, out/'map/map.so').run(HANDOFF)
    required = bus.required or architecture.required
    expected = dict(kind='memory', pc=B+0x8068d00, address=BOOTARGS, width=8, first_missing=BOOTARGS)
    assert required == expected and frame.error == 1, (required, hex(frame.pc), frame.error)
    oracle = types.FunctionType(policy.original.__code__, dict(policy.original.__globals__,
        s=types.SimpleNamespace(Bus=prior.SerialBus), Uc=Uc,
        Architecture=lambda st, si, ke: prior.Architecture(st, si, ke, {})))
    instructions = oracle(initial, code, sites, frame, state, keys)
    # Independent C checks the persistent scalar effect and identical next read.
    reference = copy.deepcopy(initial[0])
    reference.trace = []
    failures = []

    @s.READ
    def read(ctx, pc, address, width, result):
        try:
            result[0] = reference.load(address, width, pc)
            return 1
        except s.NeedInput as error:
            failures.append(error.detail)
            return 0

    @s.WRITE
    def write(ctx, pc, address, width, value):
        reference.store(address, width, value, pc)
        return 1

    level = C.c_uint32()
    env = v.Environment(None, read, write)
    policy_mb = initial[1].x[8] & 0xffffffff
    assert semantic.task_memory_continue_warning(C.byref(env), policy_mb, C.byref(level)) == 0
    assert failures == [expected]
    assert level.value == {'vm': 99, '8g': 98}[name]
    assert int.from_bytes(bytes(state.memory[WARNING+j] for j in range(4)), 'little') == level.value
    persistent = lambda trace: [r for r in trace if not helper_stack[0] <= r['address'] < helper_stack[1]]
    assert policy.check.ordered_bytes(persistent(reference.trace)) == policy.check.ordered_bytes(persistent(state.trace))
    assert {a: b for a, b in state.memory.items() if not helper_stack[0] <= a < helper_stack[1]} == {
        a: b for a, b in reference.memory.items() if not helper_stack[0] <= a < helper_stack[1]}
    for address, value in before.items():
        if not helper_stack[0] <= address < helper_stack[1] and not WARNING <= address < WARNING+4:
            assert state.memory[address] == value
    assert not any(B+0x7ad2790+j in state.memory for j in range(8))
    row = dict(status='PASS', input=origin, policy_mb=policy_mb,
        policy_provenance='inherited target-written DT-stage 5120 MiB; bootarg override uncommitted',
        warning_level=level.value, warning_address=hex(WARNING), new_original_instructions=instructions,
        stop=hex(frame.pc), required=required, original_lift_full_Frame_RAM_ordered_accesses_equal=True,
        handwritten_C_persistent_RAM_ordered_accesses_equal=True, kernel_task_published=False,
        proc_size_or_zone_inputs_supplied=False, pending_frames_preserved=True)
    folder = out/name
    folder.mkdir()
    metadata = {k: x for k, x in saved.items() if k not in ('frame', 'memory', 'trace', 'proofs',
        'check', 'source', 'output_extents', 'initial_frame')}
    metadata.update(check=row, source=str(out/'source.json'), parent_checkpoint=PARENT,
        output_extents=[dict(address=hex(a), end=hex(z)) for a, z in state.output_extents],
        max_mem_component_input=origin, other_Bus_RAM_imported=True, imported_bytes=8,
        native_committed_policy_known=False, **original_pending)
    s.save(folder/'checkpoint.json.gz', frame, state, metadata)
    return row


def run(q, kernel):
    out = q/'typed-task-memory-continue'
    if out.exists():
        assert not any(out.iterdir()), 'new output already contains results; do not overwrite'
    else:
        out.mkdir()
    source = build(q, kernel, out)
    semantic = C.CDLL(str(out/'semantic.so'))
    semantic.task_memory_continue_warning.argtypes = [C.POINTER(v.Environment), C.c_int32, C.POINTER(C.c_uint32)]
    rows = {name: run_case(q, out, source, name, semantic) for name in ('vm', '8g')}
    result = dict(status='PASS_TASK_MEMORY_CONTINUE', parent=str(q/PARENT), reports=rows,
        boundary='proc_init_cpumon_params needs PE_state.bootArgs at 8068D00; boot argument/DT services remain external',
        hardware_input=False, old_checkpoints_overwritten=False, old_prefixes_reexecuted=False,
        kernel_task_or_zone_results_supplied=False)
    (out/'compact.json').write_text(json.dumps(result, indent=2)+'\n')
    for name, row in rows.items():
        print(name, 'warning', row['warning_level'], 'instructions', row['new_original_instructions'],
            'stop', row['stop'], flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, default=v.DEFAULT_KERNEL)
    args = parser.parse_args()
    run(args.q, args.kernel)
