"""Resume the saved ANE Bus OSSymbol metaclass constructor, with bounded ABIs.

Native allocator/lock stops remain preserved. No completed class, sStalled
context, zone, flags or RAM from another Bus is imported.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

import matching_service as core
from matching_service_unified import unified_ap_profile, frame_from_ane

B = core.B
META, NAME, SUPER = (B + n for n in (0xABA1968, 0x70A6AEF, 0xABA1990))
STALLED, ACCOUNT, ZONE = (B + n for n in (0xABF75B0, 0xABA38B8, 0x7A92A78))
CONTEXT, CLASSES, EXPANSION = 0xC00000, 0xC00100, 0xC00200
STACK, STACK_END, RETURN = 0xC10000, 0xC12000, 0x7FFF9E00
FRAME_PATH = 'initializer.registry_pool.allocator_bootstrap.constructor_frame'


def save(path, obj):
    data = json.dumps(obj, separators=(',', ':')).encode()
    if path.suffix == '.gz':
        with gzip.open(path, 'wb') as stream:
            stream.write(data)
    else:
        path.write_bytes(data + b'\n')


def read(path):
    if path.suffix == '.gz':
        with gzip.open(path, 'rt') as stream:
            return json.load(stream)
    return json.loads(path.read_text())


def overlay(before, after):
    rows, start, previous, data = [], None, None, bytearray()
    for address in sorted(after):
        if before.get(address) == after[address]:
            continue
        if previous is not None and address != previous + 1:
            rows.append(dict(address=hex(start), data=data.hex())); data = bytearray()
        if not data:
            start = address
        data.append(after[address]); previous = address
    if data:
        rows.append(dict(address=hex(start), data=data.hex()))
    return rows


def apply(memory, rows):
    for row in rows:
        memory.update({int(row['address'], 16)+j: v for j, v in enumerate(bytes.fromhex(row['data']))})


def body(memory, address, size):
    return bytes(memory[address+j] for j in range(size))


def prepare_symbol_metaclass(kernel, results_root, memory, output, memory_snapshot=None):
    """Produce the derived metaclass vptr in exactly caller-owned ``memory``.

    Requires the same ANE lifecycle's saved constructor stack. A serialized
    class-load critical section, bounded zero allocations and new detached
    accounting are explicit non-native service ABIs. The static constructor
    remains paused at its real OSSymbol_zone read.
    """
    q, out = Path(results_root), Path(output)
    out.mkdir(parents=True, exist_ok=True)
    source_path = q/'ane-program-load/checkpoint.json'
    source = read(source_path)
    constructor = frame_from_ane(source['initializer']['registry_pool']['allocator_bootstrap']['constructor_frame'])
    assert constructor['pc'] == B+0x802711C
    initial = dict(memory)
    profile = unified_ap_profile()
    native_frames = dict(original_constructor=copy.deepcopy(constructor),
        original_bootstrap=copy.deepcopy(source['frame']),
        bootstrap_context=copy.deepcopy(source['initializer']['registry_pool']['allocator_bootstrap']),
        source=str(source_path), source_field=FRAME_PATH, source_RAM_imported=False)
    checkpoint = out/'checkpoint.json.gz'
    s = core.State(memory, b'', pac_profile=profile, alias_memory=True,
        extra_write_ranges=[(STACK, STACK_END), (CONTEXT, EXPANSION+24),
            (constructor['sp'], constructor['sp']+0x100), (META, META+40),
            (STALLED, STALLED+8), (ACCOUNT, ACCOUNT+8)],
        memory_snapshot=lambda m: dict(kind='delta', ram_overlay=overlay(initial, m)))
    assert s.memory is memory
    if checkpoint.exists():
        cached = read(checkpoint)
        assert cached['source_constructor_frame'] == constructor and cached['profile'] == profile
        for address, value in cached['entry_requirements']:
            assert memory.get(address) == value, ('cached input differs', hex(address))
        apply(memory, cached['ram_overlay'])
        return dict(state=s, frame=cached['frame'], stop=cached['checks']['strict_stop'], native_frames=cached['native_frames'],
            checks=cached['checks'], cached=True)
    save(out/'experiment.json', dict(
        hypothesis='actual preModLoad produces sStalled, then the preserved base constructor returns to its original derived vptr store on this same Bus',
        expected='actual allocator stack unwind; one derived vptr store; strict zone read at85c03e4',
        reject='replacement vptr/context fields, copied source RAM, cold runtime flags, completed static constructor',
        inputs='preserved same-Bus constructor Frame/stack; explicit serialized critical-section and zero allocation-return ABIs'))
    assert body(memory, META, 8) == constructor['x'][16].to_bytes(8, 'little')
    assert all(STALLED+j not in memory for j in range(8)), 'preModLoad context already exists'
    assert all(ZONE+j not in memory for j in range(8)), 'zone input already exists'
    im = core.Image(kernel); rows, code = {}, {}
    for lo, hi in [(0x857E6B4, 0x857E788), (0x857D86C, 0x857D9E8),
            (0x85C0394, 0x85C04EC), (0x80275FC, 0x802764C),
            (0x8026C54, 0x8026E40), (0x8027108, 0x8027198)]:
        for row in im.window(lo, hi):
            rows[row['pc']] = row; code[row['pc']] = bytes.fromhex(row['bytes'])
    for lo, hi in s.extra_write_ranges:
        for page in range(lo & ~0xfff, (hi+0xfff) & ~0xfff, 0x1000):
            code.setdefault(page, b'')
    admissions, stages, all_accesses = [], [], []

    def admit_zero(address, size, role):
        assert all(address+j not in memory for j in range(size)), (role, hex(address))
        memory.update({address+j: 0 for j in range(size)})
        admissions.append(dict(role=role, address=address, size=size, bytes='zero',
            provenance='explicit software function ABI; non-native allocator result'))

    def call(name, frame, boundary=RETURN):
        path=out/(name+'.json.gz')
        result=None
        if path.exists():
            cached=read(path);written=set();same=cached['incoming_frame']==frame
            for e in cached['accesses']:
                if e['op']=='store':
                    written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='load':
                    values=e['value'].to_bytes(e['width'],'little')
                    same &= all(a in written or memory.get(a)==v for a,v in
                        zip(range(e['address'],e['address']+e['width']),values))
            stop=cached['stop']
            same &= stop['kind']!='memory' or stop['first_missing'] not in memory
            same &= all(code.get(t['pc'],b'').hex()==t['bytes'] for t in cached['trace'])
            if same and stop['kind']!='unicorn_error':
                for e in cached['accesses']:
                    if e['op']=='store':core.put(s,e['address'],e['value'],e['width'])
                result=cached
        if result is None:
            s.trace = []
            result = core.raw_target(code, copy.deepcopy(frame), s, boundary=boundary)
            result.update(incoming_frame=copy.deepcopy(frame), memory_identity_preserved=s.memory is memory)
            # Save target before any independent C comparison or follow-up mutation.
            save(path, result)
        stages.append(dict(name=name, stop=result['stop'], instructions=result['retired_instructions']))
        all_accesses.extend(result['accesses'])
        return result

    def step(result, pc, x0=None):
        f = copy.deepcopy(result['frame']); f['pc'] = B+pc
        if x0 is not None:
            f['x'][0] = x0
        return f

    def missing(result, pc, address):
        assert result['stop']['kind'] == 'memory' and result['frame']['pc'] == B+pc, result['stop']
        assert result['stop']['address'] == address, result['stop']

    # Distinct producer stack leaves the pending constructor's stack untouched.
    saved_stack = body(memory, constructor['sp'], 0x80)
    admit_zero(STACK, STACK_END-STACK, 'independent preModLoad function stack')
    f = dict(pc=B+0x857E6B4, sp=STACK_END-0x100, x=[0]*31, q=[0]*32,
        nzcv=0, fpcr=0, fpsr=0)
    f['x'][0], f['x'][30] = NAME, RETURN
    lock = call('01-native-premodload-lock-stop', f)
    missing(lock, 0x857E6D0, B+0xABA1678)
    native_frames['preModLoad_lock'] = copy.deepcopy(lock['frame'])
    admissions.append(dict(role='serialized class-load critical-section return ABI',
        native_stop=lock['stop'], resume_pc=B+0x857E6EC,
        provenance='independent serialized class-load function; no native IOLock constructed',
        kextIdentifier=NAME, identifier='existing target OSSymbol class-name literal used as explicit finite module label'))
    ctx_native = call('02-native-stalled-allocation-stop', step(lock, 0x857E6EC))
    missing(ctx_native, 0x802760C, B+0x7AE4820)
    native_frames['StalledData_allocator'] = copy.deepcopy(ctx_native['frame'])
    admit_zero(CONTEXT, 32, 'fresh zero StalledData allocation-return')
    ctx = call('03-publish-stalled-and-native-classes-allocation', step(ctx_native, 0x8027644, CONTEXT))
    missing(ctx, 0x8026C88, B+0x7AEF2C8)
    assert core.number(s, STALLED, 8) == CONTEXT
    native_frames['classes_allocator'] = copy.deepcopy(ctx['frame'])
    admit_zero(CLASSES, 80, 'fresh zero ten-entry class-array allocation-return')
    # Real immutable initializer packs {result=0, capacity=10} in one D store.
    literal=im.read(B+0x700E598,8)
    for j,v in enumerate(literal):
        assert memory.get(B+0x700E598+j,v)==v, 'immutable constant conflict'
        memory[B+0x700E598+j]=v
    admissions.append(dict(role='target immutable preModLoad packed initializer',
        address=B+0x700E598,size=8,bytes=literal.hex(),provenance='target file-backed constant'))
    pre = call('04-publish-class-array-and-accounting-stop', step(ctx, 0x8026E0C, CLASSES))
    missing(pre, 0x857E744, ACCOUNT)
    # A distinct finite class-load accounting lifecycle, explicitly absent in
    # this Bus; original native counter stop is retained before establishing it.
    native_frames['accounting'] = copy.deepcopy(pre['frame'])
    admit_zero(ACCOUNT, 8, 'new finite class-load accounting initial0')
    pre = call('05-premodload-return', pre['frame'])
    assert pre['stop'] == dict(kind='returned', pc=RETURN)
    assert pre['frame']['sp'] == f['sp'] and pre['frame']['x'][0] == CONTEXT
    assert body(memory, constructor['sp'], 0x80) == saved_stack
    # The original allocator remains paused. This branch supplies its bounded
    # result at the real epilogue, so both saved SP and signed LR unwind.
    initial_meta = bytes(initial.get(META+j, 0xcc) for j in range(40))
    admit_zero(EXPANSION, 24, 'fresh zero ExpansionData allocation-return')
    unwind = call('06-original-allocator-real-epilogue',
        dict(step(dict(frame=constructor), 0x8027164, EXPANSION)), boundary=B+0x857D8D4)
    assert unwind['stop'] == dict(kind='returned', pc=B+0x857D8D4)
    assert unwind['frame']['sp'] == constructor['sp']+16
    derived = call('07-base-return-and-derived-vptr-zone-stop', unwind['frame'])
    missing(derived, 0x85C03E4, ZONE)
    # Preserve completed new target output before building/checking source C.
    save(out/'target-complete-before-checks.json.gz', dict(frame=derived['frame'],
        ram_overlay=overlay(initial, memory), native_frames=native_frames,
        stages=stages, admissions=admissions, profile=profile))
    signed_vptr = core.sign(B+0x7A92BB8, core.blend(META, 0xCDA1), s.pac_keys['DA'])
    assert core.number(s, META, 8) == signed_vptr
    vptr_stores = [r for r in all_accesses if r['op']=='store' and r['address']==META]
    assert len(vptr_stores)==1 and vptr_stores[0]['pc']==B+0x85C03DC
    assert derived['frame']['sp'] == constructor['sp']+0x60
    assert all(ZONE+j not in memory for j in range(8))
    shared = out/'metaclass_continuation.so'
    subprocess.run(['gcc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
        str(Path(__file__).with_suffix('.c')), '-o', str(shared)], check=True)
    model = C.CDLL(str(shared.resolve())).metaclass_model
    ptr, u64 = C.c_void_p, C.c_uint64
    model.argtypes = [ptr]*4 + [u64]*6 + [C.POINTER(u64), u64, C.POINTER(u64)]
    model.restype = None
    meta_c=C.create_string_buffer(initial_meta,40); context_c=C.create_string_buffer(32)
    classes_c=C.create_string_buffer(80); expansion_c=C.create_string_buffer(24)
    accounting_c=u64(0); stack_c=(u64*2)()
    model(meta_c,context_c,classes_c,expansion_c,META,CLASSES,EXPANSION,NAME,NAME,
        signed_vptr,C.byref(accounting_c),constructor['sp'],stack_c)
    for actual, expected in [(body(memory,META,40),meta_c.raw),
            (body(memory,CONTEXT,32),context_c.raw),(body(memory,CLASSES,80),classes_c.raw),
            (body(memory,EXPANSION,24),expansion_c.raw)]:
        assert actual == expected, (actual.hex(), expected.hex())
    assert accounting_c.value == core.number(s,ACCOUNT,8) == 112
    assert tuple(stack_c) == (unwind['frame']['sp'], derived['frame']['sp'])
    checks = dict(status='PASS', new_retired_instructions=sum(r['instructions'] for r in stages),
        same_memory_identity=s.memory is memory, source_RAM_imported=False,
        actual_derived_vptr_store=B+0x85C03DC, derived_vptr_stores=1,
        signed_derived_vptr=signed_vptr, context=CONTEXT, classes=CLASSES, expansion=EXPANSION,
        class_count=1, class_capacity=10, accounting=112,
        constructor_stack_untouched_during_preModLoad=True,
        allocator_unwind_sp=unwind['frame']['sp'], base_return_sp=derived['frame']['sp'],
        independent_C='complete40B metaclass,32B context,80B class array,24B expansion,accounting and both SP results',
        raw_target='original target words executed by Unicorn under existing unified AP LAB keys',
        strict_stop=derived['stop'], static_constructor_complete=False, native_zone_known=False,
        native_allocators_complete=False, old_cases_reexecuted=0, stages=stages)
    # Cache input bytes for every consumed or overwritten location, including
    # absent fields established by explicit ABI; extras elsewhere are ignored.
    used=set()
    for e in all_accesses:
        if 'address' in e:
            used.update(range(e['address'],e['address']+e['width']))
    for e in admissions:
        if 'address' in e:
            used.update(range(e['address'],e['address']+e['size']))
    used.update(range(ZONE,ZONE+8))
    final = dict(frame=derived['frame'], source_constructor_frame=constructor,
        ram_overlay=overlay(initial,memory), entry_requirements=[[a,initial.get(a)]for a in sorted(used)],
        native_frames=native_frames, checks=checks, profile=profile, admissions=admissions,
        parent_checkpoint='../ane-config-matching/initial-bus.json.gz')
    if memory_snapshot is not None:
        final['caller_memory_snapshot']=memory_snapshot(memory)
    save(out/'target-bindings.json',dict(new_words=list(rows.values()),
        source='XNU10063.141.1 OSMetaClass.cpp:608-638,780-803; OSSymbol.cpp:382-404',
        source_frame=str(source_path),source_field=FRAME_PATH))
    save(checkpoint,final); save(out/'checks.json',checks)
    return dict(state=s,frame=derived['frame'],stop=derived['stop'],native_frames=native_frames,checks=checks,cached=False)


def run(kernel, results_root, output, initial_bus=None):
    q=Path(results_root)
    initial_bus=q/'ane-config-matching/initial-bus.json.gz' if initial_bus is None else Path(initial_bus)
    saved=read(initial_bus); memory={};apply(memory,saved['ram_overlay'])
    result=prepare_symbol_metaclass(kernel,q,memory,output)
    assert result['state'].memory is memory
    print(json.dumps(dict(result['checks'],cached=result['cached']),indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','results-root','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--initial-bus',type=Path)
    run(**vars(parser.parse_args()))
