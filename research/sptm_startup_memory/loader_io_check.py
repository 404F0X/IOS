"""One new read-only loader-I/O admission check; zero target instructions."""
import argparse
import ast
import copy
import ctypes as C
from datetime import datetime, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm_startup_memory import loader_io as io
from research.sptm_startup_memory.caller_prefix_check import restore
from research.sptm_startup_memory.device_tree import project_template


def selected_ast(path, names):
    tree = ast.parse(path.read_text())
    nodes = [node for node in tree.body
             if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names
             or isinstance(node, ast.Assign) and any(
                 isinstance(t, ast.Name) and t.id in names for t in node.targets)]
    found = {node.name if isinstance(node, (ast.ClassDef, ast.FunctionDef))
             else node.targets[0].id for node in nodes}
    if found != set(names):
        raise ValueError(('missing pinned source definitions', path, names, found))
    return ast.Module(body=nodes, type_ignores=[])


def pinned_parser(adt, utils):
    import construct
    namespace = dict(vars(construct), itertools=itertools)
    exec(compile(selected_ast(utils, {'FourCC', 'SafeGreedyRange'}), str(utils), 'exec'), namespace)
    exec(compile(selected_ast(adt, {'PMAPIORanges'}), str(adt), 'exec'), namespace)
    return namespace['PMAPIORanges']


def actual_prepare_without_runtime(hv):
    tree = ast.parse(hv.read_text())
    owner = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'HV')
    method = copy.deepcopy(next(n for n in owner.body if isinstance(n, ast.FunctionDef) and n.name == '_prepare_load'))
    namespace = {}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(hv), 'exec'), namespace)
    class RuntimeInputs:
        def __getattr__(self, name):
            raise io.MissingRuntimeMemory(['m1n1-host.u.'+name])
    context = SimpleNamespace(u=RuntimeInputs())
    try:
        namespace['_prepare_load'](context)
    except io.MissingRuntimeMemory as exc:
        assert exc.missing == ('m1n1-host.u.heap_top',)
        assert set(vars(context)) == {'u'}
        return dict(source_line=method.lineno, missing=list(exc.missing),
                    source_assignments_completed=0, exception=str(exc))
    raise AssertionError('absent runtime memory context must stop')


def run(args):
    out = args.out or args.artifact_root/'runs'/('sptm-loader-io-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
    out.mkdir(parents=True, exist_ok=False)
    p, arch, saved = restore(args, expected_pc=io.B+0x947d4)
    frame_before = copy.deepcopy(p.state)
    physical_before = bytes(p.backing.data)
    stack_before = bytes(p.backing.storages[0]['data'])
    events_before = len(p.domain.events)
    raw = (args.artifact_root/'firmware/DeviceTree.j717ap.im4p.payload').read_bytes()
    _, length_projection, nodes = project_template(raw)
    runtime_path = (args.checkpoint.parent/saved['loader_layout']['runtime_dt']).resolve()
    _, _, runtime = project_template(runtime_path.read_bytes())
    blob = nodes['/device-tree/defaults']['pmap-io-ranges']
    assert blob == runtime['/device-tree/defaults']['pmap-io-ranges']
    rows = io.decode_ranges(blob)
    assert len(rows) == 88 and io.encode_ranges(rows) == blob
    parser = pinned_parser(args.adt_source, args.utils_source)
    source_rows = parser.parse(blob)
    assert [(r.address, r.length, r.flags, r.name) for r in rows] == [
        (r.addr, r.size, r.flags, r.name) for r in source_rows]
    assert parser.build(source_rows) == blob

    # Independent readable C checks both 32-bit lanes against the primary parser.
    so = out/'loader_io.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(so), str(Path(__file__).with_suffix('.c').with_name('loader_io.c'))],
                   check=True, env=dict(os.environ, TMPDIR=str(out)))
    c = C.CDLL(str(so))
    c.loader_io_decode.argtypes = [C.c_void_p, C.c_size_t, C.POINTER(C.c_uint64)]
    decoded = (C.c_uint64*(4*len(rows)))()
    assert c.loader_io_decode(blob, len(blob), decoded) == 0
    assert list(decoded) == [v for r in rows for v in (r.address, r.length, r.flags, r.signature)]

    mcc = nodes['/device-tree/arm-io/mcc']
    aperture = tuple(struct.unpack('<Q', mcc[key])[0] for key in ('dram-base', 'dram-limit'))
    memory_reg = nodes['/device-tree/memory']['reg']
    managed_base = p.backing.integer(io.B+0x5bb40)
    managed_end = p.backing.integer(io.B+0x5bb48)
    admission = io.admit(rows, managed_base, managed_end, aperture)
    assert not admission['accepted'] and not admission['inside_mcc_dram_aperture']
    conflict = admission['target_rejection']
    assert conflict['index'] == 1 and conflict['name'] == 'PCIe' and conflict['flags'] == 0x27
    arm_ranges = list(struct.iter_unpack('<QQQ', nodes['/device-tree/arm-io']['ranges']))
    corresponding_bus_rows = [dict(child=child, parent=parent, length=count)
                              for child, parent, count in arm_ranges
                              if parent == conflict['address'] and count == conflict['length']]
    assert corresponding_bus_rows
    with (args.artifact_root/'vm-vfs-upl/evidence/target/BuildManifest.plist').open('rb') as f:
        manifest = plistlib.load(f)
    identity = next(i for i in manifest['BuildIdentities'] if i['Info'].get('DeviceClass') == 'j717ap'
                    and i['Info'].get('RestoreBehavior') == 'Erase')
    identity_fields = {name: identity.get(name) for name in
                       ('Ap,ProductType', 'ApChipID', 'ApBoardID', 'ApSecurityDomain')}
    identity_fields.update(version=manifest['ProductVersion'], build=manifest['ProductBuildVersion'],
                           dt=identity['Manifest']['DeviceTree']['Info']['Path'])
    upstream_stop = actual_prepare_without_runtime(args.hv_source)
    try:
        io.prepare_load(io.HostMemory())
    except io.MissingRuntimeMemory as exc:
        required = list(exc.missing)
    else:
        raise AssertionError('native host input must not default to numeric values')
    # The candidate ABI is rejected without modifying its target diagnostic state.
    assert p.state == frame_before and bytes(p.backing.data) == physical_before
    assert bytes(p.backing.storages[0]['data']) == stack_before
    assert len(p.domain.events) == events_before
    receipt = dict(result='PASS', disposition='REJECTED_INCOMPATIBLE_LAB_MANAGED_MEMORY',
        source_checkpoint=os.path.relpath(args.checkpoint.resolve(), out.resolve()),
        source_checkpoint_format='checkpoint-relative-v1', stop_pc=hex(p.state['pc']),
        target_instructions_executed=0, old_integrated_check_repeated=False,
        original_boot_boundary='890b0; loader/TTBR block unexecuted',
        original_rows=len(rows), row_width=24, field_widths=[64,64,32,32],
        fourcc_encoding='little-endian uint32 -> big-endian four character spelling',
        runtime_property_identical_to_template=True, template_length_bit31_count=len(length_projection),
        property_sha256=hashlib.sha256(blob).hexdigest(),
        independent_pinned_m1n1_parse_build='PASS', independent_readable_c_decoder='PASS',
        managed_bounds=dict(base=hex(managed_base), end=hex(managed_end),
                            source='explicit original boot_layout_check LAB BootArgs ->887ec/887f8 writers'),
        admission=admission, corresponding_arm_io_ranges=corresponding_bus_rows,
        mcc_dram_aperture=[hex(v) for v in aperture],
        memory_reg=memory_reg.hex(), memory_reg_meaning='zero template placeholder; no runtime capacity',
        identity=identity_fields, m1n1_pin=io.PIN, actual_upstream_execution=upstream_stop,
        required_runtime_fields=required,
        runtime_memory_source='HV.init host BootArgs + ProxyUtils heap_top + mcc_get_carveouts',
        pmap_io_property_edit='none in pinned loader; ADT source parse/build preserves all 88 rows',
        physical_payload_copies=0, frame_physical_stack_unchanged=True,
        next_boundary='host m1n1 heap_top/BootArgs/captured carveouts; static aperture is not populated RAM extent')
    (out/'checks.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print(json.dumps(dict(result='PASS', output=str(out), disposition=receipt['disposition'],
                         conflict=conflict, dram_aperture=receipt['mcc_dram_aperture'],
                         upstream_stop=upstream_stop, target_words=0)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--artifact-root', required=True, type=Path)
    parser.add_argument('--checkpoint', required=True, type=Path)
    parser.add_argument('--hv-source', required=True, type=Path)
    parser.add_argument('--adt-source', required=True, type=Path)
    parser.add_argument('--utils-source', required=True, type=Path)
    parser.add_argument('--out', type=Path)
    run(parser.parse_args())
