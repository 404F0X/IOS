"""SPTM debug publication -> actual Args copy -> AP image offsets on one Bus.

The actors have separate explicit function Frames. They share raw DT bytes and
software PA/VA rows, not a native loader, MMU, CPU bank or installed DRAM.
"""
from __future__ import annotations
import argparse, copy, ctypes as C, struct, subprocess
from pathlib import Path
import arm_vm_offsets_check as offsets
import arm_vm_offsets_composed_check as prior
import arm_vm_protection_check as prot
import arm_vm_layout_check as layout
import arm_vm_handoff_check as handoff
import kernel_collection_check as kc
import pe_bootstrap_check as pe
import bootkc_ranges_check as boot
import secure_dt_check as dt
import sptm_debug_header_check as monitor
import sptm_shared_args_check as shared
import libsptm_initialize_check as library
import pmap_initialize_check as pmap
from vnode_reference_check import B, KC, U, Bus, Invoke, load, save, compressed, memory, put
from early_map_inventory_check import replay_read_proof
from zone_submap_producer_check import blocks
HERE = Path(__file__).resolve().parent


def shared_tree():
    props = {'name': b'memory-map\0',
             'TrustCache': struct.pack('<QQ', handoff.PHYS + 0x180000, 0x4000),
             'AuxKC': bytes(16), 'AuxKC-mach_header': bytes(16)}
    for name, off, size in [('ro', 0x400000, 0x8000), ('rx', 0x408000, 0x4000),
                            ('bx', 0x40c000, 0x4000), ('rw', 0x410000, 0x8000),
                            ('le', 0x418000, 0x4000)]:
        props['BootKC-' + name] = struct.pack('<QQ', handoff.PHYS + off, size)
    props['SPTM-ro'] = struct.pack('<QQ', handoff.PHYS + 0x800000, 0x10000)
    props['TXM-ro'] = struct.pack('<QQ', handoff.PHYS + 0xc00000, 0x10000)
    node = dt.encode_node(props)
    root = {'name': b'device-tree\0'}
    chosen = {'name': b'chosen\0'}
    # Only raw serialization geometry is calculated here. Both actors traverse
    # the same node themselves; no host-side property-query result is supplied.
    offset = len(dt.encode_node(root, [b''])) + len(dt.encode_node(chosen, [b'']))
    tree = dt.encode_node(root, [dt.encode_node(chosen, [node])])
    assert tree[offset:] == node
    return tree, node, offset


def prepare(k, a):
    c = load(a.q / 'arm-vm-offsets-composed/missing-debug/producer-input.json.gz')
    cells = memory(c['blocks'])
    address, old_size = c['tree_address'], c['tree_size']
    old_tree, _ = prot.tree_input(k, argparse.Namespace(dt='software'))
    assert bytes(cells[address+j] for j in range(old_size)) == old_tree
    tree, node, offset = shared_tree()
    for addr in range(address, address + old_size):
        del cells[addr]
    assert not any(address+j in cells for j in range(len(tree)))
    cells.update(enumerate(tree, address))
    c['blocks'] = blocks(cells)
    c.update(tree_size=len(tree), stages=['regions', 'publish'],
             native_boot_admission=False, physical_backing_installed=False)
    put(c, handoff.BOOT + 0x68, len(tree), 4)
    rows = [(handoff.PHYS + 0x800000, monitor.SPTM_HEADER, 4),
            (handoff.PHYS + 0x400000, monitor.KC_HEADER, 2),
            (handoff.PHYS + 0xc00000, monitor.TXM_HEADER, 4)]
    if a.pmap_shared:
        # A disjoint software row supplies the low physical bootstrap area.
        # It is not the excluded LAB and installs no native physical backing.
        rows.append((handoff.PHYS, B+0x40000000, 0x100))
    monitor.declare_inputs(k, c, node=node, node_address=address+offset,
                          args=handoff.SPTM, rows=rows)
    if a.pmap_shared:
        pmap.declare_inputs(k, c)
        values = dict(physical_start=handoff.PHYS, physical_end=handoff.PHYS+0x20000000,
                      virtual_start=B+0x40000000, virtual_end=B+0x42000000,
                      root_pa=handoff.ROOT, dense_table=0, sparse_count=0,
                      sparse_table=0, io_ranges=0, io_count=0)
        shared.declare_inputs(k, c, args=handoff.SPTM, values=values)
        # Replace the old software fixture's pre-published ready/row pointers
        # with unconstrained output storage before any producer runs. The real
        # AP initializer below must publish them from the SPTM-produced Args.
        cells = memory(c['blocks'])
        for lo, n in [(B+0x7ad6468, 1), (B+0x7ad6470, 0x10)]:
            for addr in range(lo, lo+n):
                del cells[addr]
        c['blocks'] = blocks(cells)
        library.declare_inputs(k, c)
        c['shared_global_inputs'] = dict(values=values, native_origin=False,
            IO='explicit empty software IO inventory; original8A064 producer remains a dependency',
            AP_ready_and_translation_pointers='raw output backing; only actual87268B0 publishes')
    cells = memory(c['blocks'])
    assert bytes(cells[address+offset+j] for j in range(len(node))) == node
    c['shared_actor_inputs'] = dict(
        DT_address=address, memory_map_address=address+offset, rows=rows,
        meaning='explicit software physical ranges and translation rows; no installed physical backing',
        handoff='actual SPTM Args+60 writer followed by actual AP COPY',
        missing_native_producers=['SPTM DT root discovery/publication',
                                  'monitor translation inventory', 'native BootArgs/loader'])
    compressed(a.output / 'producer-input.json.gz', c)
    return c


def frame_abi(c, frame, stop_pc):
    p = copy.deepcopy(c)
    p.update(entry=frame['pc'], registers=frame['x'], sp=frame['sp'],
             initial_q=frame['q'], initial_nzcv=frame['nzcv'] << 28,
             stop_pc=stop_pc)
    return p


def same_entry(p, t):
    f = t['initial_frame']
    return (p['entry'] == f['pc'] and p['registers'] == f['x'] and
            p['sp'] == f['sp'] and p['initial_q'] == f['q'] and
            p['initial_nzcv'] >> 28 == f['nzcv'])


def targets(k, a, c, *, through_offsets=False):
    work = copy.deepcopy(c)
    manifest, result = [], []

    def stage(name, p, binder, symbol, old=None):
        p = copy.deepcopy(p)
        p.update(blocks=work['blocks'], architecture=c['architecture'],
                 private_ranges=c['private_ranges'], unicorn_cpu_model=3)
        ip, tp = a.output/(name+'-input.json.gz'), a.output/(name+'-target.json.gz')
        if not ip.exists():
            compressed(ip, p)
        p = load(ip)
        if not tp.exists():
            if a.reuse_from and (a.reuse_from/(name+'-target.json.gz')).exists():
                old = load(a.reuse_from/(name+'-target.json.gz'))
            reused = False
            if old is not None and same_entry(p, old):
                candidate = copy.deepcopy(p)
                try:
                    proof = replay_read_proof(candidate, old['accesses'])
                except AssertionError:
                    pass  # This changed input must execute its affected scope.
                else:
                    t = copy.deepcopy(old)
                    t.update(blocks=candidate['blocks'], reused_original=True)
                    save(a.output/(name+'-read-proof.json'), dict(
                        full_entry_CPU_equal=True, all_ordered_reads_equal=True,
                        accesses=len(proof), original_words_reexecuted=0))
                    reused = True
            if not reused:
                w, d, source = binder(k)
                if not (a.output/(name+'-source.json')).exists():
                    save(a.output/(name+'-source.json'), source)
                t = layout.original(p, w, d)
                t['reused_original'] = False
            compressed(tp, t)
        t = load(tp)
        work['blocks'] = t['blocks']
        manifest.append(dict(name=name, symbol=symbol, instructions=t['instructions'],
                             reused=t['reused_original'], stop=t['stop'], strict=t['strict']))
        result.append((p, t))
        return t

    for name, entry in [('sptm-regions', monitor.REGIONS), ('sptm-publish', monitor.PUBLISH)]:
        p = dict(c, **monitor.abi(c, entry))
        t = stage(name, p, monitor.bind, 'sptm_debug_header')
        assert not t['status'], (name, t['strict'])
    if a.pmap_shared:
        stage('sptm-shared', dict(c, **shared.abi(c)), shared.bind, 'sptm_shared_args')
        stage('pmap-pointer-fixup', pmap.fixup_abi(c), pmap.bind, 'bootkc_ranges')
    old = prior.prefixes(a.q)
    stage('pointer-fixup', dict(c, **boot.abi(c, boot.FIXUP)), boot.bind, 'bootkc_ranges', old[0])
    contract = dict(c, geometry=c['kc_geometry'])
    for i, (name, entry) in enumerate([('kc-setter', kc.SET), ('kc-adjust', kc.ADJUST)], 1):
        stage(name, dict(c, **kc.abi(contract, entry)), kc.bind, 'kernel_collection', old[i])
    stage('args-copy', dict(c, **handoff.abi(c, handoff.COPY)), handoff.bind, 'arm_vm_handoff', old[3])
    if a.pmap_shared:
        stage('ap-libsptm', dict(c, **library.abi(c, args=handoff.SPTM_COPY+0xd0)),
              library.bind, 'libsptm_initialize')
    vm = stage('physical-prefix', dict(c, **handoff.abi(c, handoff.VM)), handoff.bind, 'arm_vm_handoff', old[4])
    lay = stage('kernel-layout', frame_abi(c, vm['frame'], old[5]['stop']),
                layout.bind, 'arm_vm_layout', old[5])
    p = dict(c, **pe.abi(c, boot_args=handoff.BOOT_COPY, sp=pe.SP))
    p['stop_pc'] = dt.PUBLISHED
    stage('pe-dt', p, pe.bind, 'pe_bootstrap', old[6])
    protection = stage('vm-protection', frame_abi(c, lay['frame'], boot.ENTRY),
                       prot.bind, 'arm_vm_protection', old[7])
    ranges = stage('bootkc-ranges', frame_abi(c, protection['frame'], offsets.ENTRY),
                   boot.bind, 'bootkc_ranges', old[8])
    images = stage('vm-offsets', frame_abi(c, ranges['frame'], offsets.AFTER), offsets.bind, 'arm_vm_offsets')
    if a.pmap_shared and not through_offsets:
        assert images['stop'] == pmap.ENTRY and images['frame']['x'][30] == offsets.AFTER
        stage('pmap-initialize', frame_abi(c, images['frame'], offsets.AFTER), pmap.bind, 'pmap_initialize')
    save(a.output/'stages.json', manifest)
    return manifest, result


def reference(lib, c, manifest, stages):
    work = copy.deepcopy(c)
    accesses, events, results = [], [], []
    physical_end, dynamic_begin = None, None
    for info, (p, target) in zip(manifest, stages):
        own = copy.deepcopy(p)
        own['blocks'] = work['blocks']
        name = info['symbol']
        if info['name'] == 'kernel-layout':
            own['registers'][23] = physical_end
        elif info['name'] == 'vm-offsets':
            own['registers'][21] = B+0x700c000
            own['registers'][23] = B+0x79d9000
        elif info['name'] == 'pmap-initialize':
            # Consume the independently computed C caller argument rather than
            # the original CPU's completed image-offset result.
            own['registers'][0] = dynamic_begin
        typ = dict(sptm_debug_header=monitor.Result, bootkc_ranges=boot.Result,
                   kernel_collection=kc.Result, arm_vm_handoff=handoff.Result,
                   arm_vm_layout=layout.Result, pe_bootstrap=pe.Result,
                   arm_vm_protection=prot.Result, arm_vm_offsets=offsets.Result,
                   pmap_initialize=pmap.Result, sptm_shared_args=shared.Result,
                   libsptm_initialize=library.Result)[name]
        g = prot.protection_reference(lib, own, 'vm_'+name+'_reference', typ)
        if info['name'] == 'kernel-layout' and target['status'] == 0:
            # A fresh original scope stops just after the real BL at its
            # explicit callee-entry boundary. The C fragment exports that
            # same call as pending; the actual callee is composed below.
            pending = g['result']['pending']
            assert target['stop'] == prot.ENTRY and target['frame']['x'][30] == boot.ENTRY
            assert g['strict'] == [[4, prot.ENTRY, prot.ENTRY, 0]]
            assert (pending['pc'], pending['target'], pending['return_pc']) == (B+0x8150e00, prot.ENTRY, boot.ENTRY)
        else:
            assert (g['status'], g['stop'], g['strict']) == (target['status'], target['stop'], target['strict']), info
        if info['name'] == 'physical-prefix':
            physical_end = g['result']['physmap_end']
        elif info['name'] == 'vm-offsets':
            dynamic_begin = g['result']['dynamic_memory_begin']
        work['blocks'] = g['blocks']
        accesses += g['accesses']
        events += g['architecture_events']
        results.append(g['result'])
    g.update(accesses=accesses, architecture_events=events, stage_results=results)
    return g


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path)
    ap.add_argument('--kernel', type=Path, default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    ap.add_argument('--targets-only', action='store_true')
    ap.add_argument('--reference-name', default='C')
    ap.add_argument('--pmap-shared', action='store_true')
    ap.add_argument('--reuse-from', type=Path)
    a = ap.parse_args()
    if a.output is None:
        a.output = Path('../../arm-vm-pmap-composed' if a.pmap_shared else '../../arm-vm-sptm-composed')
    a.q = a.output.parent
    a.output.mkdir(parents=True, exist_ok=True)
    k = KC(a.kernel)
    cp = a.output/'producer-input.json.gz'
    c = load(cp) if cp.exists() else prepare(k, a)
    manifest, stages = targets(k, a, c)
    if a.targets_only:
        print(manifest)
        return
    co = a.output/a.reference_name
    co.mkdir(exist_ok=True)
    units = ['sptm_debug_header.c', 'arm_vm_offsets.c', 'arm_vm_protection.c',
             'arm_vm_layout.c', 'arm_vm_handoff.c', 'kernel_collection.c',
             'macho_query.c', 'secure_dt.c', 'pe_bootstrap.c', 'bootkc_ranges.c']
    if a.pmap_shared:
        units += ['sptm_shared_args.c', 'libsptm_initialize.c', 'pmap_initialize.c', 'pmap_boot_data.c']
    so = co/'reference.so'
    build = subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-shared', '-fPIC', *[str(HERE/n) for n in units],
                            '-o', str(so)], capture_output=True, text=True)
    (co/'build.log').write_text(build.stdout+build.stderr)
    assert not build.returncode, build.stderr
    lib = C.CDLL(str(so.resolve()))
    for name, typ in [('sptm_debug_header', monitor.Result), ('arm_vm_offsets', offsets.Result),
                      ('arm_vm_protection', prot.Result), ('arm_vm_layout', layout.Result),
                      ('arm_vm_handoff', handoff.Result), ('kernel_collection', kc.Result),
                      ('secure_dt', dt.Result), ('pe_bootstrap', pe.Result), ('bootkc_ranges', boot.Result)]:
        getattr(lib, 'vm_'+name+'_reference').argtypes = [C.POINTER(Bus), U, C.POINTER(U), U, U, C.c_uint, Invoke, C.c_void_p, C.POINTER(typ)]
    if a.pmap_shared:
        for name, typ in [('sptm_shared_args', shared.Result), ('libsptm_initialize', library.Result), ('pmap_initialize', pmap.Result)]:
            getattr(lib, 'vm_'+name+'_reference').argtypes = [C.POINTER(Bus), U, C.POINTER(U), U, U, C.c_uint, Invoke, C.c_void_p, C.POINTER(typ)]
    gp = co/'C-target.json.gz'
    if not gp.exists():
        compressed(gp, reference(lib, c, manifest, stages))
    g, t = load(gp), stages[-1][1]
    checks = compare_prefix(c, manifest, stages, g, co, pmap_entry=a.pmap_shared)
    save(a.output/'checks.json', checks)
    compressed(a.output/'checkpoint.json.gz', dict(frame=t['strict_before_frame'] if t['status'] in (1, 2, 3) else t['frame'], blocks=t['blocks'],
                                                  architecture=c['architecture'], native_boot_admission=False))
    print(checks)


def compare_prefix(c, manifest, stages, g, co, *, pmap_entry):
    t = stages[-1][1]
    ap_sp = stages[-1][0]['sp']
    query_slots = [(ap_sp-0x124, ap_sp-0x110)] if pmap_entry else []
    private = lambda addr: any(lo <= addr < hi for lo, hi in c['private_ranges']) and not any(lo <= addr < hi for lo, hi in query_slots)
    escaped = [(ap_sp+0x38, ap_sp+0x60), (ap_sp-0xb0+0x28, ap_sp-0xb0+0x50)]
    def public(pc, addr):
        if not private(addr):
            return True
        if pc in (B+0x814ffb4, B+0x8150550):
            return ap_sp+0x38 <= addr < ap_sp+0x48
        return (B+0x8150e04 <= pc < B+0x8151a08 or B+0x8700000 <= pc < B+0x8702000) and any(lo <= addr < hi for lo, hi in escaped)
    def beats(rows):
        return [[mode, pc, addr+j, min(8, n-j), data[j*2:(j+min(8, n-j))*2]]
                for mode, pc, addr, n, data in rows if public(pc, addr) for j in range(0, n, 8)]
    ta = beats([row for _, s in stages for row in s['accesses']])
    ga = beats(g['accesses'])
    diff = {}
    if ta != ga:
        j = next((j for j, (x, y) in enumerate(zip(ta, ga)) if x != y), min(len(ta), len(ga)))
        diff = dict(index=j, original=ta[max(0, j-2):j+6], C=ga[max(0, j-2):j+6], counts=[len(ta), len(ga)])
    gm, tm = memory(g['blocks']), memory(t['blocks'])
    ram = [hex(addr) for addr in tm if not private(addr) and gm[addr] != tm[addr]]
    save(co/'difference.json', dict(accesses=diff, RAM=ram[:24], C=g['result'], strict=t['strict']))
    assert not diff and not ram, (diff, ram[:24])
    assert g['architecture_events'] == [e for _, s in stages for e in s['architecture_events']]
    # Public cross-actor backing has a single writer at the owning stage.
    for info, (_, s) in zip(manifest, stages):
        for mode, pc, addr, n, data in s['accesses']:
            if mode != 'w' or private(addr):
                continue
            if info['name'].startswith('sptm-'):
                assert (monitor.DEBUG+8 <= addr and addr+n <= monitor.DEBUG+0x30 or
                        addr == handoff.SPTM+0x60 and n == 8 or
                        info['name'] == 'sptm-shared' and handoff.SPTM+0xd0 <= addr and addr+n <= handoff.SPTM+0x15c)
            else:
                assert not (monitor.DEBUG <= addr < monitor.DEBUG+0x30)
                assert not (c['tree_address'] <= addr < c['tree_address']+c['tree_size'])
    images = next(i for i, row in enumerate(manifest) if row['name'] == 'vm-offsets')
    image_result = g['stage_results'][images]
    call, raw = image_result['pending'], stages[images][1]['pending'][0]
    assert all(call[key] == raw[key] for key in ('pc', 'target', 'return_pc'))
    assert call['arguments'][0] == raw['arguments'][0] == image_result['dynamic_memory_begin']
    if pmap_entry:
        assert stages[-1][0]['registers'][0] == image_result['dynamic_memory_begin']
        assert (g['status'], g['stop'], g['strict']) == (t['status'], t['stop'], t['strict'])
    return dict(status='PASS_REAL_SPTM_SHARED_ARGS_TO_PMAP' if pmap_entry else 'PASS_REAL_SPTM_ARGS_TO_AP_IMAGE_OFFSETS',
                  new_original_words=sum(s['instructions'] for s in manifest if not s['reused']),
                  reused_original_words=sum(s['instructions'] for s in manifest if s['reused']),
                  composed_words=sum(s['instructions'] for s in manifest),
                  ordered_public_accesses=len(ta), applicable_RAM_bytes=sum(not private(a) for a in tm),
                  sptm_image=image_result['sptm_base'], txm_image=image_result['txm_base'],
                  strict=t['strict'], successful_callee_services=0, native_boot_admission=False)


if __name__ == '__main__':
    main()
