"""Fresh H11ANEIn postallocation method ABI; original AP words, no old Bus RAM."""
import ast
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import sys
import textwrap

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'research/sep_ap'))
import constructor as inherited
import send as s
from research.recovery.rebind_21g93 import KC

B = 0xfffffe0000000000
ALLOC, CTOR, BASE, COUNTER, CONFIG = [B+x for x in
    (0x8ea22e8, 0x8ea2338, 0x86194c4, 0x857ee2c, 0x8eb1904)]
META, VTABLE, SIZE = B+0xacb9e08, B+0x7c26f60, 0xe380
OBJECT, STACK, STACK_SIZE, SP, RETURN = 0x490000, 0x740000, 0x8000, 0x747f00, 0x7fff8900
WINDOWS = [('H11ANEIn_alloc_wrapper', ALLOC, CTOR),
    ('H11ANEIn_full_postallocation_constructor', CTOR, B+0x8ea23f0),
    ('IOService_constructor', BASE, B+0x86194f0),
    ('OSMetaClass_instanceConstructed_complete', COUNTER, B+0x857ee4c),
    ('initializeANESoCConfig_to_required_provider', CONFIG, B+0x8eb1950)]
LAB = 'independent fresh H11ANEIn postallocation and metadata-counter software method ABI'


class State(s.State):
    """Raw storage is writable; it is not initialized provider state."""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.written=set()
        self.restore_written(None)

    def restore_written(self,ranges):
        """Import saved write provenance, or derive legacy provenance once."""
        if ranges is None:
            for row in self.trace:
                if row['op']=='store' and B<=row['pc']<B+0x10000000:
                    self.written.update(range(row['address'],row['address']+row['width']))
        else:
            for row in ranges:
                address=int(row['address'],16)
                self.written.update(range(address,address+row['width']))

    def snapshot_written(self):
        rows=[]
        for address in sorted(self.written):
            if rows and int(rows[-1]['address'],16)+rows[-1]['width']==address:
                rows[-1]['width']+=1
            else:rows.append(dict(address=hex(address),width=1))
        return rows

    def store(self,address,width,value,pc):
        super().store(address,width,value,pc)
        if B<=pc<B+0x10000000:self.written.update(range(address,address+width))

    def load(self, address, width, pc):
        if pc == B+0x8eb194c and address == OBJECT+0x1f0:
            # Preserve target-produced initialization across checkpoint/resume.
            # Presence of CC raw allocation bytes alone never publishes a field.
            if not all(byte in self.written for byte in range(address,address+width)):
                self.restore_written(None) # legacy checkpoints retain their store trace
            if not all(byte in self.written for byte in range(address,address+width)):
                raise s.NeedInput('uninitialized_native_field', pc=pc, address=address,
                    width=width, producer='H11ANEIn provider initialization before initializeANESoCConfig',
                    raw_storage_is_not_initialized_pointer=True)
        return super().load(address, width, pc)


class Architecture(inherited.Architecture):
    """Reuse independent APDA and APIB profiles; AUTIBSP uses APIB."""
    def operation(self, pc, word, pointer, modifier):
        if self.sites[pc][1] == 'autibsp':
            assert self.sites[pc][0] == word
            value, matched = s.authenticate48(pointer, modifier, *self.keys['IB'],
                algorithm='qarma5', version='base')
            assert matched
            self.events.append(dict(pc=hex(pc), operation='autibsp', key='IB',
                software_LAB=True, native_key=False))
            return value
        return super().operation(pc, word, pointer, modifier)


Bus = inherited.Bus


def build(kernel, artifacts, output):
    output.mkdir(parents=True, exist_ok=True)
    kc = KC(kernel)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
    translate = ns['translate']
    def instruction(i):
        if i.mnemonic == 'pacda':
            return ns['target'](i.reg_name(i.operands[0].reg),
                f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{ns["val"](i,i.operands[0])},{ns["val"](i,i.operands[1])})')
        if i.mnemonic == 'movi' and i.op_str.startswith('v0.2d, #'):
            return 'memset(s->q[0],0,16);'
        return translate(i)
    ns['translate'] = instruction
    original = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(original)) if isinstance(n, ast.For)
        and isinstance(n.target, ast.Name) and n.target.id == 'i'
        and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    generic = textwrap.dedent(ast.get_source_segment(original, loop)).replace(
        "if i.mnemonic in ('ldp','ldnp') and", "if False and i.mnemonic in ('ldp','ldnp') and", 1)
    cases, functions = [], []
    for name, start, end in WINDOWS:
        data = b''.join(kc.word(pc)[0] for pc in range(start, end, 4))
        context = dict(globals(), ns=ns, raw=data, off=0, va=start,
            decoded=list(cs.disasm(data, start)), cases=[], words=[], unsupported=[], calls=set(), emitted=set())
        exec(compile(generic, __file__+':R77-original-words', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        cases += context['cases']
        functions.append(dict(name=name, entry=hex(start), end=hex(end), words=context['words']))
    directory = output/'map'; directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in ('map.c', 'map.h'):
        (directory/name).write_bytes((r77/name).read_bytes())
    source = dict(kernel=str(kernel), fileset='com.apple.driver.AppleH16ANEInterface',
        functions=functions, bound_words=sum(len(f['words']) for f in functions),
        class_name='H11ANEIn', class_name_address=hex(B+0x731cb40),
        object_size=SIZE, metaclass=hex(META), actual_vtable=hex(VTABLE),
        allocator=dict(entry=hex(B+0x8581240), typed_view=hex(B+0x7c2c970), size=SIZE),
        counter=dict(entry=hex(COUNTER), count_offset='0x24', parent_offset='0x10',
            algorithm='atomic increment; when previous count is zero, repeat for nonnull parent'),
        native_metadata_dependency=dict(type_view_flags=hex(B+0x7ae47c8),
            OSMetaClass_constructor=hex(B+0x857d86c), constructed=False),
        functional_ABI=dict(raw_storage='fresh separate 0xe380 bytes, CC sentinel',
            counter='caller supplies one live existing-instance count=1 at actual META+0x24; exact LDADD produces 2',
            parent='never read on previous-count-nonzero branch; no fabricated hierarchy',
            PAuth='explicit software LAB APIB return key and separate APDA vptr key',
            order='fresh postallocation ctor, then actual init/provider/registry production, then config; direct config-prefix probe stops at uninitialized provider'),
        config_handoff=dict(entry=hex(CONFIG), x0='returned fresh object',
            first_missing_producer_field='object+0x1f0',
            prior_config_RAM_imported=False, runtime_hardware_inputs_produced=False))
    (output/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words'])+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,
        new_instructions=source['bound_words']), indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')], check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',
        str(output/'driver_constructor.so'),str(Path(__file__).with_suffix('.c'))], check=True)
    return source


def fixture(abi, source, entry=CTOR):
    state = State(source=source)
    state.memory.update((STACK+j, 0xcc) for j in range(STACK_SIZE))
    state.memory.update((OBJECT+j, 0xcc) for j in range(SIZE))
    frame = abi.Frame(); frame.x[:] = [0xabcd000000000000+j for j in range(31)]
    frame.pc, frame.x[0], frame.x[30], frame.sp, frame.nzcv = entry, OBJECT, RETURN, SP, 9
    C.memset(C.addressof(frame.q), 0xbc, C.sizeof(frame.q))
    return state, frame


def put(state, address, width, value):
    state.memory.update((address+j, byte) for j, byte in enumerate(value.to_bytes(width, 'little')))


def load_checkpoint(path, artifacts):
    """Recover this component's complete Frame and same Bus without RAM merge.

    `fresh-full-constructor-counter-ABI.json.gz` is the returned constructor
    checkpoint for the next actual initialization producer. The config-prefix
    checkpoint is a separate, deliberately premature dependency probe.
    """
    with gzip.open(path, 'rt') as stream:
        saved = json.load(stream)
    if saved.get('LAB') != LAB:
        raise ValueError('H11ANEIn constructor checkpoint required')
    source = json.loads((path.parent/'source.json').read_text())
    state = State(source=source, proofs=saved['proofs'])
    for block in saved['memory']:
        address = int(block['address'],16)
        for j,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+j in state.memory:
                raise ValueError('overlapping own checkpoint RAM')
            state.memory[address+j] = byte
    state.trace = list(saved['trace'])
    state.restore_written(saved.get('written_ranges'))
    abi = s.load_abi(artifacts); frame = abi.Frame(); old = saved['frame']
    frame.x[:] = [int(value,16) for value in old['x']]
    frame.sp,frame.pc,frame.nzcv = (int(old[key],16) for key in ('sp','pc','nzcv'))
    frame.error,frame.detail = int(old['error']),int(old['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    words = [w for fn in source['functions'] for w in fn['words']]
    sites = {int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words
        if w[2] in ('pacibsp','pacda','retab','autibsp')}
    keys = {key:tuple(int(value,16) for value in pair)
        for key,pair in saved['software_LAB_keys'].items()}
    bus,arch = Bus(state),Architecture(state,sites,keys)
    return saved,state,abi,frame,bus,arch


def readable(state, sites, entry, library):
    arch = Architecture(state, sites, inherited.LAB_KEYS)
    failures = []
    def guarded(fn, result=None):
        try:
            value = fn()
            if result is not None: result[0] = value
            return 1
        except s.NeedInput as exc:
            failures.append(exc.detail); return 0
    @s.READ
    def read(ctx, pc, address, width, result):
        return guarded(lambda:state.load(address,width,pc),result)
    @s.WRITE
    def write(ctx, pc, address, width, value):
        return guarded(lambda:state.store(address,width,value,pc))
    @inherited.PAC
    def pac(ctx, pc, pointer, modifier, result):
        return guarded(lambda:arch.operation(pc,sites[pc][0],pointer,modifier),result)
    env = inherited.Environment(None,read,write,pac)
    lib = C.CDLL(str(library)); lib.ane_driver_constructor.argtypes=[C.POINTER(inherited.Environment),s.U,s.U]
    result = lib.ane_driver_constructor(C.byref(env),entry,OBJECT)
    return dict(status=result, required=failures[0] if failures else None,
        architecture_events=arch.events)
