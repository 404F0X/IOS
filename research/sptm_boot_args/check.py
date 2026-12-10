"""One producer-input probe; do not recreate or rerun the old XNU startup case."""
import importlib.util
import json
import time
from inputs import P, OUT, B, R, read, cstring

spec = importlib.util.spec_from_file_location('sptm_args_join', R / 'adapter.py')
join = importlib.util.module_from_spec(spec)
spec.loader.exec_module(join)
abi = join.bootstrap.load_abi(str(P))


class UnprovidedBus:
    """Only source words are supplied; no runtime globals or object is mapped."""
    def __init__(self):
        self.code = {}; self.events = []; self.accesses = []

    def read(self, address, width):
        self.failed_beat = (address, width)
        self.accesses.append(dict(kind='read', pc=hex(self.pc), address=hex(address), width=width))
        raise KeyError(('unprovided_runtime_memory', hex(address), width))

    def write(self, address, data):
        self.failed_beat = (address, len(data))
        self.accesses.append(dict(kind='write', pc=hex(self.pc), address=hex(address), width=len(data)))
        raise KeyError(('unprovided_runtime_memory', hex(address), len(data)))

    def emit(self, event):
        self.events.append(event)
        return True

    def atomic_begin(self):
        pass

    def atomic_end(self):
        pass


class UnprovidedArchitecture:
    def operation(self, pc, word, a, b):
        raise KeyError(('unprovided_architecture', hex(pc), hex(word), hex(a), hex(b)))


receipt = json.loads((OUT / 'source-receipt.json').read_text())
aligned = 0
for fn in receipt['functions']:
    for pc, word, *_ in fn['words']:
        assert read(int(pc, 16), 4) == bytes.fromhex(word)
        aligned += 1
assert aligned == 274
bus = UnprovidedBus(); arch = UnprovidedArchitecture(); frame = abi.Frame()
# A deliberately input-independent basic-block entry: ADR/MOV/BL replace all
# registers they consume. SP and the previous LR are not used. This is a local
# producer-input probe, not a claimed continuation from the existing XNU PC.
frame.pc = B + 0x74fe8
started = time.monotonic()
result = join.run(bus, arch, frame, 0xfffffffffffffff0, artifact_root=P, run_root=OUT)
assert result['stop'] == ('unimplemented_local_pc', B + 0x72858), result
assert frame.pc == B + 0x72858 and frame.x[0] == B + 0x6a75
assert frame.x[1] == 1 and frame.x[30] == B + 0x74ff8
assert not bus.accesses and not bus.events
old_path = R.parents[1] / 'runs/xnu-sk-bootstrap/checks.json'
old = json.loads(old_path.read_text())
output = dict(
    original_words_aligned=aligned,
    case='actual argument-flag source reaches required CL4-entry lookup',
    result=result,
    pc=hex(frame.pc), x0=hex(frame.x[0]), x1=hex(frame.x[1]), lr=hex(frame.x[30]),
    property=cstring(frame.x[0] - B),
    precise_callee_abi='72858(X0=NUL property name, W1=required) -> X0=pointer to 16-byte base/extent property; reads node 586f8 and DT wrapper 589a0',
    memory_accesses=bus.accesses,
    runtime_inputs='none; no writable SPTM globals, SPTMArgs object, DT values, PAC, architectural bank or handoff result supplied',
    code_scope=dict(total_words=aligned, complete_constructor_words=(0x7615c - 0x75e14) // 4, custom_transition_implemented=False),
    prior_startup_result_reused=dict(path=str(old_path), completed_entries=old['completed_entries'], pc=old['pc'], detail=old['detail'], cursor=old['cursor'], action='read existing result only; no startup execution or pointer write'),
    elapsed_seconds=round(time.monotonic() - started, 3),
)
(OUT / 'checks.json').write_text(json.dumps(output, indent=2))
print(json.dumps(output, indent=2))
