"""Two new serial-order cases, reusing previous owner/callback source evidence."""
import argparse
import ast
import ctypes as C
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import traceback
if __package__:
    from . import adapter
else:
    import adapter


def publish_fragment(api, memory):
    """Existing R41a2 native MOV/LDSETL, then stop at the next required input.

    Entry x21 is explicit context from 8902c ADR's already bound address.
    The existing input already has bit8: the real TBNZ therefore takes the
    duplicate-publication diagnostic. No initializer prefix is executed.
    """
    B = api.B; U = C.c_uint64
    directory = api.monitors / 'sptm-init-r41-a2'
    selected = {}
    with (directory / 'lifted.inc').open() as source:
        for line in source:
            for offset in (0x89098, 0x8909c):
                if line.startswith('case ' + hex(B + offset) + 'ULL:'):
                    selected[hex(B + offset)] = line.strip()
            if len(selected) == 2:
                break
    assert 's->x[8]=(uint32_t)(0x100ULL)' in selected[hex(B + 0x89098)]
    assert 'atomic(s,a,b,0,8,2)' in selected[hex(B + 0x8909c)]
    Bus = C.CFUNCTYPE(C.c_int, C.c_void_p, U, C.c_void_p, C.c_uint)
    ReadArch = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint32, C.POINTER(U))
    Event = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_void_p)
    Atomic = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint)
    class Env(C.Structure):
        _fields_ = [('ctx', C.c_void_p), ('read', Bus), ('write', Bus),
                    ('arch', ReadArch), ('event', Event), ('atomic', Atomic)]
    class Req(C.Structure):
        _fields_ = [(name, U) for name in ('pc', 'word', 'target', 'modifier',
                                          'key_lo', 'key_hi', 'key_valid')]
    Arch = C.CFUNCTYPE(C.c_int, C.c_void_p, C.POINTER(Req), C.POINTER(U))
    class State(C.Structure):
        _fields_ = [('x', U * 31)] + [(n, U) for n in ('sp', 'pc', 'nzcv', 'error', 'detail')] + [
            ('q', (C.c_ubyte * 16) * 32), ('keylo', U * 2), ('keyhi', U * 2), ('keyvalid', U * 2)]
    assert C.sizeof(State) == 848 and C.sizeof(Env) == 48
    lib = C.CDLL(str(directory / 'map.so'))
    lib.reason3_run.argtypes = [C.POINTER(Env), Arch, C.POINTER(State)]
    lib.reason3_run.restype = C.c_int
    lib.r39_current_pc.restype = U
    state = State(); state.pc = B + 0x89098; state.x[21] = B + 0xa53f8
    boundary = []; publications = []; errors = []
    def allowed(address, width):
        pc = lib.r39_current_pc()
        if (pc, address, width) == (B + 0x8909c, B + 0xa53f8, 8):
            return pc
        boundary.append(dict(kind='required-next-bus-input', pc=hex(pc),
                             address=hex(address), width=width))
        return None
    @Bus
    def read(_, address, output, width):
        pc = allowed(address, width)
        if pc is None:
            return 0
        try:
            value = memory.read(pc, address, width)
            C.memmove(output, value, width)
            return 1
        except Exception as exc:
            errors.append(repr(exc)); return 0
    @Bus
    def write(_, address, value, width):
        pc = allowed(address, width)
        if pc is None:
            return 0
        try:
            memory.write(pc, address, C.string_at(value, width))
            return 1
        except Exception as exc:
            errors.append(repr(exc)); return 0
    @Event
    def event(_, pointer):
        values = list((U * 7).from_address(pointer))
        try:
            pc, kind, width, address, operand, desired, observed = values
            assert (pc, kind, width, address, operand, desired) == (
                B + 0x8909c, 1, 8, B + 0xa53f8, 0x100, 0)
            memory.domain.target_release(actor=memory.actor, pc=pc, address=address,
                                         width=width, source='R41a2 native LDSETL',
                                         operand=operand, observed=observed)
            publications.append(values)
            return 1
        except Exception as exc:
            errors.append(repr(exc)); return 0
    @Arch
    def arch(_, request, output):
        r = request.contents
        boundary.append(dict(kind='required-next-arch-input', pc=hex(r.pc), word=hex(r.word)))
        return 0
    env = Env(None, read, write, ReadArch(), event, Atomic())
    with memory.domain.serial_section():
        rc = lib.reason3_run(C.byref(env), arch, C.byref(state))
    assert not errors, errors
    assert rc == -1 and state.error in (1, 3, 10) and len(publications) == 1
    assert state.x[8] == publications[0][-1]  # RMW destination completed before stopping.
    return dict(entry_pc=hex(B + 0x89098), entry_x21=hex(B + 0xa53f8),
                entry_context='explicit address from target ADR 8902c; other publisher inputs absent',
                source=str(directory / 'map.so'), selected_emitted_cases=selected,
                native_rc=rc, boundary=boundary, publication=publications[0],
                final_frame=dict(x=list(state.x), sp=state.sp, pc=state.pc, nzcv=state.nzcv,
                                 q=[bytes(v).hex() for v in state.q], keylo=list(state.keylo),
                                 keyhi=list(state.keyhi), keyvalid=list(state.keyvalid),
                                 error=state.error, detail=state.detail))


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = api.B; Stop = api.base.base.base.Stop; ordered = api.ordered_memory
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    Memory, Arch, fixture = (ns[k] for k in ('Memory', 'Arch', 'fixture'))
    def setup(memory_class):
        backing, _, state, _ = fixture(memory_class)
        frame = backing.integer(B + 0x594e0)
        backing.seed(frame + 2, 0, 1)
        state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
        state['x'][30] = B + 0x60324; state['pc'] = B + 0x8f7a8
        domain = ordered.SerialOrderDomain(backing, name='explicit-test-serial-domain')
        memory = ordered.OrderedMemory(backing, domain, actor='owner')
        arch = Arch(); route = api.Route(memory, arch, state)
        assert route.m is memory and memory.backing is backing and route.s is state
        assert backing.integer(api.callbacks.SLOT) == api.callbacks.ENTRY
        return backing, state, frame, domain, memory, arch, route
    def owner(route):
        try:
            route.owner_8f7a8(); raise AssertionError('required architecture/input passed')
        except Stop as exc:
            route.s['pc'] = exc.pc
            return dict(pc=hex(exc.pc), reason=exc.why)
    records = []
    backing, state, frame, domain, memory, arch, route = setup(Memory)
    initial_word = backing.integer(B + 0xa53f8)
    publisher = ordered.OrderedMemory(backing, domain, actor='publisher')
    publication = publish_fragment(api, publisher)
    assert publication['publication'][-1] == initial_word == 0x100
    assert backing.integer(B + 0xa53f8) == initial_word  # The release OR retained existing bit8.
    out = owner(route)
    assert out == dict(pc=hex(B + 0x86b38), reason='NEED_ARCH_AUTHORITY barrier'), out
    acquire = [e for e in domain.events if e['kind'] == 'completed-acquire' and e['pc'] == B + 0x869fc]
    release = [e for e in domain.events if e['kind'] == 'target-release-publication']
    assert len(acquire) == len(release) == 1
    assert acquire[0]['observed'] == initial_word and release[0]['sequence'] < acquire[0]['sequence']
    assert backing.integer(frame + 4, 1) == 3
    assert any(e[0] == 'write' and e[1] == hex(B + 0x86b08) for e in backing.effects)
    assert any(t.get('kind') == 'owner-callback-local-call' for t in route.trace)
    records.append(dict(case='same-backing-publisher-owner-callback-metadata', out=out,
                        initial_shared_word=initial_word, publisher=publication,
                        backing_identity_preserved=True, owner_frame_identity_preserved=True,
                        ordered_events=domain.events, memory_effects=backing.effects,
                        architecture=arch.effects, trace=route.trace))
    class MissingValueMemory(Memory):
        def read(self, pc, address, width):
            if pc == B + 0x869fc:
                self.effects.append(['INJECTED_MISSING_VALUE', hex(pc), hex(address), width])
                return b''
            return super().read(pc, address, width)
    backing, state, frame, domain, memory, arch, route = setup(MissingValueMemory)
    out = owner(route)
    assert out == dict(pc=hex(B + 0x869fc),
                       reason='NEED_MEMORY_VALUE: exact-width backing bytes required'), out
    assert not any(e['kind'] == 'completed-acquire' for e in domain.events)
    fault = domain.events[-1]
    assert fault['kind'] == 'fault' and fault['pc'] == B + 0x869fc
    assert 'value' not in fault and 'observed' not in fault
    assert not any(e[0] == 'write' and e[1] == hex(B + 0x86b08) for e in backing.effects)
    records.append(dict(case='missing-current-backing-value', out=out,
                        ordered_events=domain.events, faults=memory.faults,
                        memory_effects=backing.effects, architecture=arch.effects, trace=route.trace))
    result = dict(result='PASS', new_cases=2, cases=records, uid=os.getuid(), gid=os.getgid(),
                  model='Explicit serial execution subset: ordered memory read plus RCpc event',
                  synthetic_inputs='live frame/flags, existing fixture CAS and PAC providers',
                  reused_evidence=['runs/sptm-callback/20261209T194426.496565Z/checks.json',
                                   'runs/sptm-authority/20261209T195450.292528Z/checks.json'])
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, stops=[r['out'] for r in records],
                          output=str(output), uid=os.getuid())))


def memoryview_width_case(api, output):
    """One regression: eight uint64 elements are 64 bytes, not an 8-byte read."""
    from array import array
    ordered = api.ordered_memory
    view = memoryview(array('Q', range(8)))
    assert len(view) == 8 and view.nbytes == 64
    pc, address, width = api.B + 0x869fc, api.B + 0xa53f8, 8
    class Backing:
        def read(self, actual_pc, actual_address, actual_width):
            assert (actual_pc, actual_address, actual_width) == (pc, address, width)
            return view
    backing = Backing()
    domain = ordered.SerialOrderDomain(backing, name='memoryview-byte-width-regression')
    memory = ordered.OrderedMemory(backing, domain, actor='reader')
    try:
        memory.acquire_read(pc, address, width)
        raise AssertionError('64-byte memoryview accepted as an 8-byte read')
    except ordered.OrderedMemoryError as exc:
        assert str(exc) == 'NEED_MEMORY_VALUE: exact-width backing bytes required'
    assert len(domain.events) == 1 and domain.events[0]['kind'] == 'fault'
    assert memory.faults == domain.events
    assert not any(e['kind'] == 'completed-acquire' for e in domain.events)
    assert 'value' not in domain.events[0] and 'observed' not in domain.events[0]
    result = dict(result='PASS', new_cases=1, case='memoryview-element-vs-byte-width',
                  requested_width=width, view_elements=len(view), view_nbytes=view.nbytes,
                  ordered_events=domain.events, uid=os.getuid(), gid=os.getgid())
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=1, case=result['case'],
                          output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--memoryview-width-only', action='store_true')
    args = parser.parse_args()
    try:
        api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-order' / stamp).resolve()
    if output.is_relative_to(api.artifact_root):
        parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try:
        if args.memoryview_width_only:
            memoryview_width_case(api, output)
        else:
            run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc())
        raise


if __name__ == '__main__':
    main()
