"""Resume the startup Bus's own pending PE initializer, without donor RAM."""
import argparse, ast, copy, ctypes as C, json, re, subprocess, textwrap, types
from pathlib import Path
import startup_callback as callback
import startup_log_runtime as log
import policy_startup as policy
import thread_inventory as thread
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

s, v, B = log.s, log.v, log.B
PE_PARENT = 'typed-policy-startup/publish-command-line.json.gz'
PARENT = 'typed-startup-callback/checkpoint.json.gz'
PE_NEXT, DT_READY = B+0x8702eb4, B+0x8702f60


def build(q, artifacts, kernel, out, source):
    _, _, image, _ = v.image_binding(kernel)
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n, ast.FunctionDef)],
                           type_ignores=[]), str(lift), 'exec'), ns)
    script = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(script)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translator = textwrap.dedent(ast.get_source_segment(script, loop))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
    data = bytes(image.raw_byte(PE_NEXT+j) for j in range(DT_READY-PE_NEXT))
    context = dict(globals(), ns=ns, raw=data, off=0, va=PE_NEXT,
                   decoded=list(cs.disasm(data, PE_NEXT)), cases=[], words=[], unsupported=[], calls=set(), emitted=set())
    exec(compile(translator, __file__+':R77', 'exec'), context)
    assert not context['unsupported'], context['unsupported']
    source = copy.deepcopy(source)
    source['functions'].append(dict(name='PE_pending_prefix_through_inlined_SecureDTInit',
        entry=hex(PE_NEXT), end=hex(DT_READY), words=context['words']))
    directory = out/'map'; directory.mkdir(exist_ok=True)
    inherited = q/'typed-startup-callback/map'
    lines = {}
    for line in (inherited/'lifted.inc').read_text().splitlines()+context['cases']:
        match = re.match(r'case (0x[0-9a-f]+)ULL:', line)
        assert match
        lines[int(match[1], 16)] = line
    for name in ('map.c', 'map.h'): (directory/name).write_bytes((inherited/name).read_bytes())
    (directory/'lifted.inc').write_text('\n'.join(lines[pc] for pc in sorted(lines))+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=source['functions']), indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'), str(directory/'map.c')], check=True)
    return source, directory


def run(q, kernel=v.DEFAULT_KERNEL):
    out = q/'typed-startup-dt-producer'; out.mkdir(exist_ok=True)
    assert not (out/'checks.json').exists(), 'saved PE continuation result already exists'
    artifacts = Path(__file__).resolve().parents[3]/'recovered-artifacts'
    saved, state, pending_callback, abi = callback.restore_checkpoint(q)
    source, directory = build(q, artifacts, kernel, out, state.source)
    state.source = source
    # This earlier Frame belongs to the same ancestor. Import no memory,
    # proofs, register bank, or architecture context from another lifecycle.
    original, old_state, pe = policy.restore(q/PE_PARENT, source, abi)
    assert pe.pc == PE_NEXT and not pe.error
    assert pending_callback.pc == B+0x8700a94 and pending_callback.error == 1
    stack_low = int(original['frame']['sp'], 16)&~0x7fff
    assert all(state.memory.get(a) == value for a, value in old_state.memory.items()
               if stack_low <= a < stack_low+0x8000), 'pending PE stack was overwritten'
    assert all(state.memory[B+0x7ad5568+j] == old_state.memory[B+0x7ad5568+j] for j in range(8))
    boot = pe.x[19]
    assert not any(boot+0x60+j in state.memory for j in range(8))
    initial = copy.deepcopy(state), abi.Frame.from_buffer_copy(bytes(pe))
    words = [w for function in source['functions'] for w in function['words']]
    code = {int(w[0], 16):bytes.fromhex(w[1]) for w in words}
    sites = {int(w[0], 16):(int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2]) for w in words
             if w[2] in ('pacibsp', 'autibsp', 'retab', 'pacia', 'blraa', 'mrs', 'msr')}
    keys = {k:tuple(int(x, 16) for x in pair) for k, pair in saved['software_LAB_keys'].items()}
    registers = {k:int(value, 16) for k, value in saved['registers'].items()}
    target_path = out/'native-pe-target.json.gz'
    if target_path.exists():
        executed, restored, pe = policy.restore(target_path, source, abi)
        state = log.State(memory=restored.memory, proofs=restored.proofs,
                          trace=restored.trace, source=source)
        state.output_extents = initial[0].output_extents
        assert executed['check']['status'] == 'TARGET_EXECUTED'
        required = executed['required']
    else:
        bus = s.Bus(state); arch = log.Architecture(state, sites, keys, registers)
        abi.Native(bus, arch, pe, directory/'map.so').run(DT_READY)
        required = bus.required or arch.required
    metadata = {k:value for k, value in saved.items() if k not in ('frame', 'memory', 'proofs', 'trace', 'check')}
    metadata.update(parent_checkpoint=PARENT, pending_DT_callback_frame=s.snapshot(pending_callback),
        pending_PE_ancestor=PE_PARENT, native_PE_returned=False, native_DT_initialized=False,
        firmware_template_or_other_Bus_RAM_admitted=False)
    if not target_path.exists():
        s.save(target_path, pe, state,
               dict(metadata, check=dict(status='TARGET_EXECUTED'), required=required))
    original_check = types.FunctionType(thread.original.__code__, dict(thread.original.__globals__,
        Architecture=lambda st, si, ke, regs:log.Architecture(st, si, ke, regs)))
    assert pe.pc == PE_NEXT and pe.error == 1 and pe.detail == boot+0x60
    assert required['address'] == boot+0x60 and required['width'] == 8 and required['pc'] == PE_NEXT
    # No instruction retires before this first missing read. Stop Unicorn at
    # that exact instruction boundary: raising from a Unicorn read hook may
    # still clobber its destination register with unmapped backing zero.
    boundary = abi.Frame.from_buffer_copy(bytes(pe)); boundary.error = 0
    retired, _, oracle_required = original_check(initial, code, sites, boundary, state, keys, registers, None)
    assert retired == 0 and oracle_required is None
    assert list(pe.x) == list(initial[1].x) and state.memory == initial[0].memory
    report = dict(status='PASS', new_original_instructions=retired, original_instruction_attempts=1,
        strict_missing_read_not_retired=True,
        actual_pending_PE_frame_resumed=True, full_Frame_RAM_ordered_accesses_equal=True,
        stop=hex(pe.pc), required=required, pending_DT_callback=hex(pending_callback.pc),
        BootArgs_pointer=hex(boot), missing_field='BootArgs.deviceTreeP',
        bound_PE_DT_prefix_words=(DT_READY-PE_NEXT)//4,
        native_DT_initialized=False, native_PE_returned=False,
        firmware_template_or_other_Bus_RAM_admitted=False,
        old_sort_log_callback_inputs_reexecuted=False)
    s.save(out/'checkpoint.json.gz', pe, state, dict(metadata, check=report))
    (out/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q', required=True, type=Path)
    parser.add_argument('--kernel', type=Path, default=v.DEFAULT_KERNEL)
    run(**vars(parser.parse_args()))
