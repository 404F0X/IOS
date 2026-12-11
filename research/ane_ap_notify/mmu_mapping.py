"""Target mapping calls with strict native translation and a named local backing ABI.

The retained config/factory Bus is never imported. Only the accepted root
component's own checkpoint is continued. A native AT stop is saved before a
software table-backing projection is made available to this function component.
"""
from __future__ import annotations
import argparse, copy, ctypes as C, inspect, json, os, subprocess
from pathlib import Path
import mmu_root as root

pool, client, thread, factory = root.pool, root.client, root.thread, root.factory
ARENA, OFFSET = 0xF8000, 0
HELPER_STACK, HELPER_SP = 0x7D730000, 0x7D73FF00
EXTRA = ((0x94C24, 0x94CB4), (0x94CE0, 0x94D70),
         (0x95D68, 0x95EB4), (0x96188, 0x968A4))


def build(args):
    source = inspect.getsource(pool.build_map)
    extra = """elif instruction.mnemonic in ('at','mrs','dsb','isb','tlbi'):
                word=int.from_bytes(instruction.bytes,'little')
                if instruction.mnemonic=='mrs':
                    register=int(op.split(',')[0].strip()[1:])
                    body=f'c=archop(s,{word}U,0,0);if(!s->error)s->x[{register}]=c;break;'
                else:
                    operand=op.rsplit(',',1)[-1].strip()
                    value='s->x['+operand[1:]+']' if operand.startswith('x') and operand[1:].isdigit() else '0'
                    body=f'archop(s,{word}U,{value},0);break;'
            elif instruction.mnemonic == 'prfm':"""
    marker = '    bound={int(w[0],16)'
    source = source.replace(marker, "    source=source.replace(\"elif instruction.mnemonic == 'prfm':\"," + repr(extra) + ")\n" + marker, 1)
    namespace = dict(pool.__dict__)
    exec(compile(source, __file__ + ':pure-builder', 'exec'), namespace)
    windows = thread.merge(root.WINDOWS + EXTRA + thread.WINDOWS)
    windows = thread.merge(windows + factory.heap.shared_tail_windows(args.payload, windows))
    return namespace['build_map'](args.payload, args.artifact_root, args.base_map,
                                   args.output / 'map', windows)


class Architecture(thread.Architecture):
    def __init__(self, bus, sites):
        super().__init__()
        self.software_irq = True
        self.bus, self.mmu_sites, self.table_projection, self.par = bus, sites, False, None

    def operation(self, pc, word, a, b):
        if pc not in self.mmu_sites:
            return super().operation(pc, word, a, b)
        expected, kind, register = self.mmu_sites[pc]
        assert expected == word
        if kind in ('dsb', 'isb', 'tlbi'):
            value = 0
        elif kind == 'at':
            if not self.table_projection:
                raise KeyError(('native EL1 translation input missing', hex(a)))
            used = pool.value(self.bus, root.ALLOCATOR + 16)
            page = a & ~0x3fff
            if not ARENA <= page < ARENA + used * 0x4000:
                raise KeyError(('outside explicit table-backing projection', hex(a)))
            if not all(page + j in self.bus.bytes for j in range(0x4000)):
                raise KeyError(('table backing not initialized', hex(page)))
            # Explicit software profile: identity physical backing for table
            # pages only, with PAR non-address fields0. No native value inferred.
            self.par = (a + OFFSET) & ~0xfff
            value = 0
        elif pc == 0x967F0 and self.par is not None:
            value = self.par
        else:
            raise KeyError(('native system-register input missing', hex(pc), hex(word)))
        self.events.append(dict(pc=hex(pc), word=hex(word), kind=kind, operand=hex(a), result=hex(value)))
        return value


def original(bus, arch, initial, ram, final, expected, accesses, trace):
    hook = '''        if pc in arch.mmu_sites:
            word,kind,register=arch.mmu_sites[pc]
            operand=machine.reg_read(getattr(A,'UC_ARM64_REG_X'+str(register))) if kind=='at' or kind=='tlbi' and register is not None else 0
            value=arch.operation(pc,word,operand,0)
            if kind=='mrs':machine.reg_write(getattr(A,'UC_ARM64_REG_X'+str(register)),value)
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            return
'''
    source = inspect.getsource(thread.original)
    marker = '    source=inspect.getsource(pool.oracle)'
    assert marker in source
    source = source.replace(marker, '    dc_hook+=mmu_hook\n' + marker, 1)
    namespace = dict(thread.__dict__, mmu_hook=hook)
    exec(compile(source, __file__ + ':original-words', 'exec'), namespace)
    target_par, target_events = arch.par, list(arch.events)
    first = arch.stage_architecture
    arch.par, arch.events = first['par'], copy.deepcopy(first['events'])
    operation, observed = arch.operation, []
    def record_operation(*args):
        before = len(arch.events)
        value = operation(*args)
        observed.extend(copy.deepcopy(arch.events[before:]))
        return value
    arch.operation = record_operation
    try:
        result = namespace['original'](bus, arch, initial, ram, final, expected, accesses, trace)
    finally:
        arch.operation = operation
    # The reused original-word checker truncates oracle-added architecture
    # events on exit. Compare their separately recorded sequence instead.
    assert arch.par == target_par and observed == target_events[len(first['events']):], dict(
        target_par=target_par, actual_par=arch.par,
        target_events=target_events[len(first['events']):], actual_events=observed)
    arch.events = target_events
    result['architecture'] = 'explicit serial IRQ/barriers and optional local table-backing translation; original ordinary words'
    return result


class Mapping:
    def __init__(self, args):
        self.args, self.out, self.rows, self.inputs = args, args.output, [], []
        self.saved, self.bus, _, self.parent_frame, _ = root.restore_checkpoint(
            args.payload, args.artifact_root, args.parent)
        assert self.parent_frame.pc == 0x94CE0
        self.code, self.words, self.raw, self.image = build(args)
        assert all(self.code[p] == w for p, w in self.bus.code.items())
        self.bus.code = self.code
        self.abi = pool.load_abi(args.artifact_root)
        self.sites = {}
        for address, raw_word, mnemonic, operands in self.words:
            if mnemonic in ('at', 'mrs', 'dsb', 'isb', 'tlbi'):
                if mnemonic == 'mrs' and operands.endswith('daif'): continue
                operand = operands.split(',')[0].strip() if mnemonic == 'mrs' else operands.rsplit(',', 1)[-1].strip()
                register = int(operand[1:]) if operand.startswith('x') and operand[1:].isdigit() else None
                self.sites[int(address, 16)] = (int.from_bytes(bytes.fromhex(raw_word), 'little'), mnemonic, register)
        self.arch = Architecture(self.bus, self.sites)
        self.engine = self.abi.Native(self.bus, self.arch, self.parent_frame, self.out / 'map/map.so')
        self.retained, self.config_resumed = {}, False
        pool.write(self.out / 'source.json', dict(words=self.words, UUID=self.image['uuid'],
            allocator_producers='94c38 ADR arena=f8000;94c40 literal pages=d9918;94ca4/ca8/cac publish offset/base/capacity/used',
            caller_register_producers='94c24 X24=b4080;94c7c W21=page bytes;94c90 X23=50bf08',
            actual_calls='94d54 flags12d and94d68 flags11b ->95e20 ->964c8/96188 ->9633c/95dc4',
            native_boundaries='94cb0 SCTLR_EL1;967e8 AT S1E1R retained before local projection',
            parent='accepted actual40-bit root component; no config/factory Bus RAM'))

    def frame(self, pc, helper=False):
        f = pool.restore_frame(self.abi, pool.frame_json(self.parent_frame))
        f.pc, f.error, f.detail = pc, 0, 0
        if helper: f.sp, f.x[30] = HELPER_SP, root.RETURN
        return f

    def admit(self, address, data, role):
        assert all(address + j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address, data)
        self.inputs.append(dict(address=hex(address), size=len(data), role=role))

    def stage(self, name, frame, end):
        initial = pool.frame_json(frame)
        self.arch.stage_architecture = dict(par=self.arch.par, events=copy.deepcopy(self.arch.events))
        cached = self.out / (name + '.json.gz')
        if cached.exists():
            saved = pool.read(cached)
            assert saved['initial_frame'] == initial
            assert client.unpack(saved['initial_ram']) == self.bus.bytes
            self.bus.bytes = client.unpack(saved['ram_overlay'])
            self.arch.daif = int(saved['DAIF'], 16)
            self.arch.par = saved['mapping_architecture']['par']
            self.arch.events = saved['mapping_architecture']['events']
            self.rows.append(saved['check'])
            return pool.restore_frame(self.abi, saved['frame'], saved['error'], int(saved['detail'], 16))
        ram, daif = dict(self.bus.bytes), self.arch.daif
        target = self.out / (name + '-target.json.gz')
        if target.exists():
            saved = pool.read(target)
            assert saved['initial_frame'] == initial and client.unpack(saved['initial_ram']) == ram
            self.bus.bytes = client.unpack(saved['ram_overlay'])
            frame = pool.restore_frame(self.abi, saved['frame'], saved['error'], int(saved['detail'], 16))
            self.arch.daif = int(saved['DAIF'], 16)
            self.arch.par = saved['mapping_architecture']['par']
            self.arch.events = saved['mapping_architecture']['events']
            accesses = saved['accesses']
        else:
            self.bus.accesses = []
            frame.error = frame.detail = 0
            self.engine.frame = frame
            result = self.engine.run(end)
            accesses = list(self.bus.accesses)
            saved = dict(initial_frame=initial, initial_ram=pool.pack_overlay({}, ram),
                frame=pool.frame_json(frame), error=int(frame.error), detail=hex(frame.detail),
                ram_overlay=pool.pack_overlay({}, self.bus.bytes), accesses=accesses, result=result,
                DAIF=hex(self.arch.daif), mapping_architecture=dict(par=self.arch.par, events=list(self.arch.events)))
            pool.write(target, saved)
        assert frame.error or frame.pc == end
        final_daif = self.arch.daif
        self.arch.daif = daif
        check = original(self.bus, self.arch, initial, ram, pool.frame_json(frame),
                         dict(self.bus.bytes), accesses, self.out / (name + '-pcs.gz'))
        assert self.arch.daif == final_daif
        check.update(name=name, status='PASS_STRICT_BOUNDARY' if frame.error else 'PASS',
                     pc=hex(frame.pc), error=int(frame.error), detail=hex(frame.detail))
        saved['check'] = check
        pool.write(cached, saved)
        self.rows.append(check)
        print(name, check['instructions'], hex(frame.pc), int(frame.error), hex(frame.detail), flush=True)
        return frame

    def advance(self, name, frame, end):
        for index in range(16):
            f = self.stage(name + '-' + str(index), frame, end)
            if not f.error: return f
            if (f.error, f.pc, f.detail) == (1, 0x968B8, 0x50A548):
                self.admit(0x50A548, bytes(4), 'cold target S_ZEROFILL translation critical word, after strict read')
            elif (f.error, f.pc, f.detail) == (1, 0x94CF0, 0x50BF60):
                self.admit(0x50BF60, b'\xCC' * 16,
                           'raw secondary-address-space range output; actual94cf0 stores both fields')
            elif f.error == 1 and f.pc == 0x9637C:
                page = int(f.detail) & ~0x3fff
                used = pool.value(self.bus, root.ALLOCATOR + 16)
                assert ARENA <= page < ARENA + used * 0x4000
                self.admit(page, b'\xCC' * 0x4000,
                           'raw backing for an actual95dc4-allocated table; original9637c fills it')
            elif (f.error, f.pc) == (3, 0x967E8) and not self.arch.table_projection:
                self.retained['native_table_AT'] = dict(frame=pool.frame_json(f), error=int(f.error),
                    detail=hex(f.detail), ram_overlay=pool.pack_overlay({}, self.bus.bytes),
                    architecture=self.architecture_state())
                pool.write(self.out / 'native-table-AT.json.gz', self.retained['native_table_AT'])
                self.arch.table_projection = True
                self.inputs.append(dict(role='NEW_SOFTWARE_TABLE_BACKING_TRANSLATION_ABI', virtual_base=hex(ARENA),
                    physical_base=hex(ARENA + OFFSET), capacity_pages=240, initialized_allocated_pages_only=True,
                    PAR_non_address_bits=0, native_value=False))
            elif f.error == 1 and any(lo <= f.detail < hi for lo, hi in ((0xB4180, 0xB4190), (0xB41A0, 0xB41AC))):
                start, size = (0xB4180, 16) if f.detail < 0xB4190 else (0xB41A0, 12)
                self.admit(start, pool.read_va(self.raw, self.image['segments'], start, size), 'target immutable constant/jump table')
            else: return f
            frame = f
        raise RuntimeError('new-input boundary budget exhausted')

    def architecture_state(self):
        return dict(daif=self.arch.daif, par=self.arch.par,
                    projection=self.arch.table_projection, events=copy.deepcopy(self.arch.events))

    def save(self, frame, extra):
        check = dict(status='PASS' if not frame.error else 'PASS_STRICT_BOUNDARY',
            new_original_instructions=sum(r['instructions'] for r in self.rows), old_inputs_reexecuted=0,
            new_allocation_return_services=0, native_config_resumed=False,
            local_table_translation_ABI=self.arch.table_projection, native_MMU_boot_completed=False,
            pending=dict(pc=hex(frame.pc), error=int(frame.error), detail=hex(frame.detail)),
            inputs=self.inputs, stages=self.rows, **extra)
        pool.write(self.out / 'checkpoint.json.gz', dict(source_checkpoint=os.path.relpath(self.args.parent / 'checkpoint.json.gz', self.out),
            frame=pool.frame_json(frame), error=int(frame.error), detail=hex(frame.detail),
            ram_overlay=pool.pack_overlay({}, self.bus.bytes), check=check, retained=self.retained,
            architecture=self.architecture_state()))
        pool.write(self.out / 'checks.json', check)
        print(json.dumps({k: v for k, v in check.items() if k not in ('inputs', 'stages')}, indent=2))


class Reference(C.Structure):
    _fields_ = [('root', C.c_uint64 * 16), ('arena', C.c_uint64 * 4096), ('used', C.c_uint64)]


def restore_checkpoint(payload, artifact_root, directory, native_frame=None):
    """Restore the current component or a retained native epoch, guest execution0."""
    saved = pool.read(directory / 'checkpoint.json.gz')
    state = saved if native_frame is None else saved['retained'][native_frame]
    source = pool.read(directory / 'source.json')
    raw = payload.read_bytes()
    assert pool.macho(raw)['uuid'] == source['UUID']
    bus = pool.WorkerMemory(raw)
    bus.bytes = client.unpack(state['ram_overlay'])
    bus.code = {int(r[0], 16): bytes.fromhex(r[1]) for r in source['words']}
    bus.storage_admissions = []
    sites = {}
    for address, word, mnemonic, operands in source['words']:
        if mnemonic not in ('at', 'mrs', 'dsb', 'isb', 'tlbi'): continue
        if mnemonic == 'mrs' and operands.endswith('daif'): continue
        operand = operands.split(',')[0].strip() if mnemonic == 'mrs' else operands.rsplit(',', 1)[-1].strip()
        register = int(operand[1:]) if operand.startswith('x') and operand[1:].isdigit() else None
        sites[int(address, 16)] = (int.from_bytes(bytes.fromhex(word), 'little'), mnemonic, register)
    arch = Architecture(bus, sites)
    values = state['architecture']
    arch.daif, arch.par = values['daif'], values['par']
    arch.table_projection, arch.events = values['projection'], copy.deepcopy(values['events'])
    abi = pool.load_abi(artifact_root)
    frame = pool.restore_frame(abi, state['frame'], state['error'], int(state['detail'], 16))
    return saved, bus, arch, frame, abi.Native(bus, arch, frame, directory / 'map/map.so')


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    if (args.output / 'checks.json').exists():
        assert args.resume and pool.read(args.output / 'checks.json')['status'] == 'PASS_STRICT_BOUNDARY', 'completed new-input result exists'
    experiment = dict(
        hypothesis='actual boot mapper calls can allocate and fill the lower tables using the accepted root component; native AT/SCTLR remain saved and a separately declared local table-backing translation permits functional execution',
        expected='same allocator cursor, root and complete child tables as independent C; actual caller ranges/flags, strict native register Frames',
        forbidden='claim the cold-component path is live h16 MMU configuration, import config/factory RAM, silently infer physical identity, replace native AT Frame')
    if not (args.output / 'experiment.json').exists(): pool.write(args.output / 'experiment.json', experiment)
    n = Mapping(args)
    n.admit(HELPER_STACK, b'\xCC' * 0x10000, 'independent allocator-prefix helper stack')
    n.admit(root.ALLOCATOR, b'\xCC' * 24, 'raw global allocator descriptor output')
    n.admit(root.ALLOCATOR + 0x78, b'\xCC' * 8, 'raw address-offset output')
    for address, size in ((0xD9918, 8), (0xECA78, 8)):
        n.admit(address, pool.read_va(n.raw, n.image['segments'], address, size),
                'explicit target file-backed startup default; device runtime value unobserved')
    old_stack = bytes(n.bus.bytes[root.STACK + j] for j in range(0x10000))
    prefix = n.frame(0x94C24, helper=True)
    prefix.x[21], prefix.x[22] = 0, OFFSET
    prefix = n.stage('actual-default-table-arena-producer', prefix, 0x94CB0)
    if prefix.error: n.save(prefix, {}); return
    assert pool.value(n.bus, root.ALLOCATOR) == ARENA
    assert pool.value(n.bus, root.ALLOCATOR + 8) == 240
    assert pool.value(n.bus, root.ALLOCATOR + 16) == 0
    assert bytes(n.bus.bytes[root.STACK + j] for j in range(0x10000)) == old_stack
    strict = n.stage('native-runtime-SCTLR-input', prefix, 0x94CE0)
    assert (strict.error, strict.pc) == (3, 0x94CB0)
    n.retained['native_SCTLR'] = dict(frame=pool.frame_json(strict), error=int(strict.error),
        detail=hex(strict.detail), ram_overlay=pool.pack_overlay({}, n.bus.bytes),
        architecture=n.architecture_state())
    pool.write(n.out / 'native-SCTLR.json.gz', n.retained['native_SCTLR'])
    # New caller-segment ABI: outer register producers executed above; the
    # original native SCTLR/branch is retained and is not said to have returned.
    frame = n.frame(0x94CE0)
    frame.x[21], frame.x[23], frame.x[24] = strict.x[21], strict.x[23], strict.x[24]
    n.inputs.append(dict(role='NEW_BOOT_MAPPING_CALLER_SEGMENT_ABI', pc='94ce0',
        required_outer_registers='X21/X23/X24 from same-Bus actual94c24..94ca0 producers',
        MMU_branch='native94cb0 not consumed; previously completed root function component reused'))
    shared = n.out / 'reference.so'
    subprocess.run(['gcc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(shared), str(Path(__file__).with_suffix('.c'))], check=True)
    library = C.CDLL(str(shared.resolve()))
    library.ane_mapping_init.argtypes = [C.c_void_p, C.c_void_p]
    library.ane_mapping_range.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_uint32, C.c_uint64, C.c_uint64]
    library.ane_mapping_range.restype = C.c_uint32
    library.ane_mapping_pages.argtypes = [C.c_uint64, C.c_uint64]
    library.ane_mapping_pages.restype = C.c_uint64
    model = Reference()
    roots = (C.c_uint64 * 16)(*[pool.value(n.bus, root.STATIC_ROOT + j * 8) for j in range(16)])
    library.ane_mapping_init(C.byref(model), roots)
    ranges = []
    for index, begin, end, flags, returned in ((0, 0, 0xD1D68, 0x12D, 0x94D58),
                                               (1, 0xD4000, 0x50C0D0, 0x11B, 0x94D6C)):
        frame = n.advance('actual-map-' + str(index) + '-caller', frame, 0x95E20)
        if frame.error: n.save(frame, dict(completed_ranges=ranges)); return
        count = library.ane_mapping_pages(begin, end)
        assert list(frame.x[:4]) == [begin >> 14, begin >> 14, count, flags]
        assert library.ane_mapping_range(C.byref(model), begin >> 14, begin >> 14, count, flags, ARENA, OFFSET) == 0
        frame = n.advance('actual-map-' + str(index) + '-tables', frame, returned)
        if frame.error: n.save(frame, dict(completed_ranges=ranges)); return
        assert bytes(model.root) == bytes(n.bus.bytes[root.STATIC_ROOT + j] for j in range(128))
        assert bytes(model.arena) == bytes(n.bus.bytes[ARENA + j] for j in range(C.sizeof(model.arena)))
        assert pool.value(n.bus, root.ALLOCATOR + 16) == model.used == 2
        assert pool.value(n.bus, 0x50A548, 4) == 0 and n.arch.daif == 0x80
        assert frame.x[0] == 0
        ranges.append(dict(begin=hex(begin), end=hex(end), pages=count, flags=hex(flags),
                           whole_root_and_child_tables_C=True, actual_caller_return=hex(returned)))
    n.save(frame, dict(completed_ranges=ranges, allocated_table_pages=2,
        descriptors_checked=16 + 4096, real_mapping_callers_complete=True,
        native_TTBR_installation='94d70 pending; active TCR and earlier boot backing remain inputs'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name, default in [('payload', '../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                          ('artifact-root', '../recovered-artifacts'), ('base-map', '../../ane-target-task/dma-map'),
                          ('parent', '../../ane-mmu-root/real40-bit-root-caller'), ('output', '../../ane-mmu-mapping')]:
        parser.add_argument('--' + name, type=Path, default=Path(default))
    parser.add_argument('--resume', action='store_true')
    run(parser.parse_args())
