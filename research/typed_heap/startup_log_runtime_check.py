"""Continue the first natural startup log, retaining a strict timer boundary."""
import argparse, copy, ctypes as C, json, re, subprocess, types
from pathlib import Path
import startup_log_runtime as log
import policy_startup as policy
import thread_inventory as thread

s, v, B = log.s, log.v, log.B
PARENT = 'typed-startup-cursor/checkpoint.json.gz'
AFTER_LOG, COUNTER = B+0x8730ce8, B+0x841b9ac


def combine(q, out, source):
    directories = [q/'typed-startup-cursor/map', out/'map']
    functions, cases = [], {}
    for directory in directories:
        functions += json.loads((directory/'source-receipt.json').read_text())['functions']
        for line in (directory/'lifted.inc').read_text().splitlines():
            match = re.match(r'case (0x[0-9a-f]+)ULL:', line)
            assert match, line[:120]
            cases[int(match[1], 16)] = line
    combined = out/'combined-map'; combined.mkdir(exist_ok=True)
    for name in ('map.c', 'map.h'): (combined/name).write_bytes((out/'map'/name).read_bytes())
    (combined/'lifted.inc').write_text('\n'.join(cases[pc] for pc in sorted(cases))+'\n')
    (combined/'source-receipt.json').write_text(json.dumps(dict(functions=functions), indent=2)+'\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(combined/'map.so'), str(combined/'map.c')], check=True)
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(out/'readable.so'), str(Path(log.__file__).with_suffix('.c'))], check=True)
    words = [w for function in functions for w in function['words']]
    code = {int(w[0], 16):bytes.fromhex(w[1]) for w in words}
    sites = {int(w[0], 16):(int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2]) for w in words
             if w[2] in ('pacibsp', 'autibsp', 'retab', 'pacia', 'blraa', 'mrs', 'msr')}
    return combined, code, sites


def run(q, software_counter=None):
    out = q/'typed-startup-log-runtime'
    source = json.loads((out/'source.json').read_text())
    artifacts = Path(__file__).resolve().parents[3]/'recovered-artifacts'
    abi = s.load_abi(artifacts)
    saved, restored, frame = policy.restore(q/PARENT, source, abi)
    lifecycle = saved['startup_cursor']['first_log_lifecycle']
    assert frame.pc == B+0x8053434 and frame.error == 1
    history_count = len(restored.trace)
    # Execution history remains in the immutable parent checkpoint; all new
    # checkpoints carry its reference and only append this continuation trace.
    saved['trace'] = []
    state = log.State(memory=restored.memory, proofs=restored.proofs, trace=[], source=source)
    state.output_extents = tuple((int(r['address'], 16), int(r['end'], 16)) for r in saved['output_extents'])
    keys = {k:tuple(int(x, 16) for x in pair) for k, pair in saved['software_LAB_keys'].items()}
    registers = {k:int(x, 16) for k, x in saved['registers'].items()}
    record = int(saved['frame']['x'][22], 16)
    first_subsystem = int.from_bytes(bytes(state.memory[record+j] for j in range(4)), 'little')
    assert first_subsystem == int(saved['frame']['x'][0], 16)
    saved['startup_cursor']['first_subsystem'] = first_subsystem
    log.admit_cold_first_log(state, source, lifecycle=lifecycle)
    combined, code, sites = combine(q, out, source)
    rows = []
    origin = dict(parent_checkpoint=PARENT, parent_trace_records=history_count,
                  startup_cursor=saved['startup_cursor'], paused_policy_frame=saved['paused_policy_frame'],
                  software_LAB_keys=saved['software_LAB_keys'], registers=saved['registers'],
                  publications=saved['publications'], first_log_lifecycle=lifecycle,
                  output_extents=[dict(address=hex(a), end=hex(z)) for a, z in state.output_extents])
    def restore(path):
        previous, st, f = policy.restore(path, source, abi)
        st = log.State(memory=st.memory, proofs=st.proofs, trace=st.trace, source=source)
        st.output_extents = state.output_extents
        return previous, st, f
    def phase(name, f, boundary, counters=()):
        nonlocal state
        path = out/(name+'.json.gz')
        if path.exists():
            previous, state, f = restore(path)
            assert previous['check']['status'] == 'PASS'
            rows.append(previous['check']); return f
        f.error = f.detail = 0
        initial = copy.deepcopy(state), abi.Frame.from_buffer_copy(bytes(f))
        bus = s.Bus(state); arch = log.Architecture(state, sites, keys, registers, counters)
        target_path = out/(name+'-target.json.gz')
        if target_path.exists():
            executed, state, f = restore(target_path)
            assert executed['check']['status'] == 'TARGET_EXECUTED'
            required = executed['required']
            arch.counter_reads = executed.get('counter_reads', [])
        else:
            abi.Native(bus, arch, f, combined/'map.so').run(boundary)
            required = bus.required or arch.required
            s.save(target_path, f, state, dict(check=dict(status='TARGET_EXECUTED'),
                   required=required, counter_reads=arch.counter_reads,
                   initial_frame=s.snapshot(initial[1]), **origin))
        extents = state.output_extents
        immutable = [(int(r['address'], 16), int(r['address'], 16)+len(bytes.fromhex(r['data'])))
                     for r in source['constant_ranges']]
        def uc_factory(*args, **kwargs):
            uc = thread.Uc(*args, **kwargs); native = uc.mem_map; mapped = set()
            def mmap(address, size, *a, **kw):
                pages = set(range(address, address+size, 4096))
                for low, high in list(extents)+immutable:
                    pages.update(range(low&~4095, ((high-1)&~4095)+4096, 4096))
                for page in pages:
                    if page not in mapped: native(page, 4096, *a, **kw); mapped.add(page)
            uc.mem_map = mmap; return uc
        original = types.FunctionType(thread.original.__code__, dict(thread.original.__globals__,
            Uc=uc_factory, Architecture=lambda st, si, ke, regs:log.Architecture(st, si, ke, regs, counters)))
        oracle_expected = abi.Frame.from_buffer_copy(bytes(f))
        if f.error == 2:
            # The saved native prefix stopped before a missing mapped callee.
            # Added code does not invalidate that prefix or retire its first
            # instruction: stop the independent oracle at the same boundary.
            assert f.detail == f.pc and required is None
            oracle_expected.error = 0
        count, oracle_arch, oracle_required = original(initial, code, sites, oracle_expected, state, keys, registers, required)
        assert oracle_required == required and oracle_arch.counter_reads == arch.counter_reads
        row = dict(name=name, status='PASS', new_original_instructions=count, stop=hex(f.pc),
                   error=int(f.error), required=required, full_Frame_RAM_ordered_bytes_equal=True,
                   counter_reads=arch.counter_reads, hardware_counter_native=False)
        rows.append(row)
        s.save(path, f, state, dict(check=row, initial_frame=s.snapshot(initial[1]), **origin))
        return f
    frame = phase('name-to-early-trace', frame, log.EARLY)
    if frame.error == 2:
        assert frame.pc == B+0x7fc6820
        frame = phase('checked-name-to-early-trace', frame, log.EARLY)
    assert not frame.error and frame.pc == log.EARLY
    arguments = list(frame.x[:5])
    subsystem = int.from_bytes(bytes(state.memory[log.LOGGED+j] for j in range(4)), 'little')
    assert subsystem == 0
    name = next(r for r in source['subsystem_names'] if r['index'] == saved['startup_cursor']['first_subsystem'])['text']
    lib = C.CDLL(str(out/'readable.so'))
    lib.startup_name_words.argtypes = [C.c_char_p, C.POINTER(s.U)]
    expected = (s.U*4)(); lib.startup_name_words(name.encode(), expected)
    assert arguments == [0x07020010, *list(expected)]
    initial = copy.deepcopy(state)
    frame = phase('early-trace-needs-counter', frame, AFTER_LOG)
    assert frame.error == 3 and frame.pc == COUNTER
    ref_arch = log.Architecture(initial, sites, keys, registers)
    result = log.readable_early(initial, ref_arch, arguments, out/'readable.so')
    assert result['status'] == 0 and result['required'] == rows[-1]['required']
    assert initial.memory == state.memory
    assert policy.check.ordered_bytes(initial.trace) == policy.check.ordered_bytes(state.trace)
    assert int.from_bytes(bytes(state.memory[log.INDEX+j] for j in range(4)), 'little') == 0
    assert int.from_bytes(bytes(state.memory[log.BUFFER+0x30+j] for j in range(4)), 'little') == arguments[0]
    assert not any(log.BUFFER+j in state.memory for j in range(8))
    if software_counter is not None:
        before = copy.deepcopy(state)
        context = (frame.x[9], frame.x[11], saved['startup_cursor']['first_subsystem'],
                   int.from_bytes(bytes(state.memory[frame.x[29]-0x18+j] for j in range(8)), 'little'))
        frame = phase('explicit-software-timer-log-return', frame, AFTER_LOG, [software_counter])
        ref_arch = log.Architecture(before, sites, keys, registers, [software_counter])
        result = log.readable_early(before, ref_arch, arguments, out/'readable.so', continuation=context)
        assert result['status'] == 1 and result['required'] is None
        assert before.memory == state.memory
        # Stack reads belong to target calling convention, while the readable
        # routine checks persistent trace and logged state accesses exactly.
        stack = int(saved['frame']['sp'], 16)&~0x7fff
        persistent = lambda st:[r for r in st.trace if not stack <= r['address'] < stack+0x8000]
        assert policy.check.ordered_bytes(persistent(before)) == policy.check.ordered_bytes(persistent(state))
        assert not frame.error and frame.pc == AFTER_LOG
        assert int.from_bytes(bytes(state.memory[log.INDEX+j] for j in range(4)), 'little') == 1
        assert int.from_bytes(bytes(state.memory[log.LOGGED+j] for j in range(4)), 'little') == context[2]
    report = dict(status='PASS', phases=rows, subsystem=name,
                  new_original_instructions=sum(r['new_original_instructions'] for r in rows),
                  C_name_words_and_early_trace_state_equal=True, old_sort_or_first_dispatch_reexecuted=False,
                  native_counter_known=False, software_counter=None if software_counter is None else hex(software_counter),
                  first_callback_invoked=False, cursor_advanced=False)
    (out/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q', required=True, type=Path)
    parser.add_argument('--software-counter', type=lambda x:int(x, 0))
    run(**vars(parser.parse_args()))
