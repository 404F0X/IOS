"""Resolve the narrowest archived source of IOPlatformMapperPresent.

Read only saved J717AP firmware, KC bindings and the existing 21G93 registry
capture. An absent firmware-DT key does not select platform policy. The real
capture's AppleARMPE selected-property response is a separate observation;
project its covered key membership into the existing post-getProperty caller
component and preserve that component's first native dependency. Boot-time
equivalence and the platform's actual gSystem publication remain unresolved.
"""
import argparse
import ast
from pathlib import Path
import re
import struct

import apfs_nx_mapper_check as prior
from apfs_nx_mapper_check import (ACTORS, B, KC, LIVE, MAPPER_LOCK, SYSTEM,
    add_words, compressed, load, memory, parent, save, select, stop, value)

HERE = Path(__file__).resolve().parent
KEY = 'IOPlatformMapperPresent'
CALLER, AFTER_POLICY = B+0x866e920, B+0x866e92c


def firmware_tree(path):
    raw = path.read_bytes()
    selected, exact, iommu, boot_args = [], [], [], []
    counts = dict(nodes=0, properties=0)

    def node(offset, parent_path):
        assert offset+8 <= len(raw)
        start = offset
        count, children = struct.unpack_from('<II', raw, offset)
        offset += 8
        props = {}
        for _ in range(count):
            assert offset+36 <= len(raw)
            key = raw[offset:offset+32].split(b'\0')[0].decode('ascii')
            encoded = struct.unpack_from('<I', raw, offset+32)[0]
            size = encoded & 0x7fffffff
            assert offset+36+size <= len(raw) and key not in props
            props[key] = raw[offset+36:offset+36+size]
            offset = (offset+36+size+3) & ~3
        label = props.get('name', b'?').rstrip(b'\0').decode('ascii')
        path = parent_path+'/'+label
        counts['nodes'] += 1
        counts['properties'] += count
        if KEY in props:
            exact.append(dict(path=path, value_hex=props[KEY].hex()))
        if 'iommu-present' in props:
            iommu.append(dict(path=path, value_hex=props['iommu-present'].hex()))
        if path in ('/device-tree', '/device-tree/arm-io'):
            selected.append(dict(path=path, offset=start,
                compatible=props.get('compatible', b'').rstrip(b'\0').decode('ascii').split('\0'),
                exact_key_present=KEY in props, iommu_present='iommu-present' in props))
        for key in ('boot-args', 'bootargs'):
            if key in props:
                text = props[key].decode('ascii', 'replace')
                boot_args.append(dict(path=path, key=key, bytes=len(props[key]),
                    relevant_tokens=re.findall(r'(?:^|\s)(dart(?:=\S*)?|-x)(?=\s|$)', text)))
        for _ in range(children):
            offset = node(offset, path)
        return offset

    end = node(0, '')
    assert end == len(raw)
    return dict(file=str(path), parsed_bytes=end, **counts, exact_property_occurrences=exact,
        iommu_present_occurrences=iommu, selected_nodes=selected,
        firmware_boot_argument_properties=boot_args,
        inference='firmware DT membership only; no platform-local property lookup or runtime boot-argument value')


def registry_capture(root):
    receipt = load(root/'capture.json')
    identity = receipt['identity']
    assert (identity['ProductType'], identity['BuildVersion'], identity['HardwareModel']) == ('iPad16,3', '21G93', 'J717AP')
    # Read the offline capture producer as text; never import its USB code.
    producer = HERE.parent/'device_snapshot/capture.py'
    tree = ast.parse(producer.read_text(encoding='utf-8'))
    allowed = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == 'PROPERTY_KEYS' for t in n.targets))
    assert KEY in allowed
    rows = load(root/'ioregistry.json')
    wanted = ('AppleARMPE', 'IOPlatformExpertDevice', 'IOMapper')
    selected = [r for r in rows if r.get('query', {}).get('ioclass') in wanted]
    platform = next(r for r in selected if r['query']['ioclass'] == 'AppleARMPE')
    assert platform['available'] and isinstance(platform['properties'], dict)
    # The policy checks presence, including a zero-length OSData property;
    # truth-testing the serialized property's value would be incorrect.
    present = KEY in platform['properties']
    projection = 1 if present else 0
    return dict(source=str(root/'ioregistry.json'), capture_receipt=str(root/'capture.json'),
        captured_utc=receipt['captured_utc'], identity=identity,
        producer=str(producer), producer_original_commit='bf1ce0b', key_in_capture_allowlist=True,
        producer_semantics='capture.py:107-109 filters the returned property dictionary by PROPERTY_KEYS; this exact key is covered',
        selected_responses=selected, platform_response_has_key=present,
        platform_response_key_value=platform['properties'].get(KEY),
        observed_platform_memory_ranges='Platform Memory Ranges' in platform['properties'],
        post_query_membership_projection=projection,
        observation_scope='selected property response for captured AppleARMPE instance at capture time',
        boot_time_getProperty_return='not recorded',
        captured_native_bootargs_available=receipt['native_bootargs_available'],
        native_gSystem_value='not captured',
        mapper_query_scope='IOMapper query finds an IODARTMapper service; that alone does not identify IOMapper::gSystem')


def target_bindings(k, args):
    old = load(args.bindings)
    comparison = load(args.comparison)
    dt = comparison['components']['DeviceTree']
    assert dt['manifest_digest_equal'] and dt['zip_identity_equal']
    assert dt['action'] == 'reuse-retained-21G101'
    refs = [r for r in old['name_references'] if r['name'] == KEY]
    assert [r['pc'] for r in refs] == [hex(B+0x866e8d8), hex(B+0x866e908)]
    personality = old['platform_personalities']['com.apple.driver.AppleARMPlatform']['AppleARMPE']
    assert KEY not in personality and not old['prelink_property_occurrences']
    decoder = parent.Cs(parent.CS_ARCH_ARM64, parent.CS_MODE_ARM)
    words = []
    for pc in range(B+0x866e848, B+0x866e92c, 4):
        raw = k.word(pc)[0]
        i = next(decoder.disasm(raw, pc))
        words.append([hex(pc), raw.hex(), i.mnemonic, i.op_str])
    return dict(kernel=str(args.kernel), existing_discovery=str(args.bindings),
        shared_DT_evidence=dict(file=str(args.comparison), builds=['21G101', '21G93'],
            manifest_digest_equal=True, zip_identity_equal=True, action=dt['action'],
            member=dt['old']['member'], payload_bytes=dt['retained_restore_record']['payload_bytes']),
        AppleARMPE_personality=personality, prelink_exact_key_occurrences=old['prelink_property_occurrences'],
        bounded_literal_materializations=refs, format8_literal_pointer_references=old['file_pointer_references'],
        target_platform_start=old['AppleARMPE'], base_start_prefix=words,
        direct_property_getter=old['lifecycle']['char_getter'],
        property_table_location=old['lifecycle']['registry_property_table'],
        public_source=dict(file='../recovered-artifacts/sources/xnu-xnu-10063.141.1/iokit/Kernel/IOPlatformExpert.cpp',
            lines='143-157', semantic='dart=0 override may remove the existing key; start then queries this platform instance and passes presence to setMapperRequired'),
        source_of_key='platform instance local IORegistryEntry property dictionary; provider DT and arm-io are distinct entries',
        creation_evidence='no literal setter or static entry in the existing bounded materialization/fixup/prelink scan',
        runtime_generation='no positive producer found in saved evidence; unresolved',
        root_DT_absence_determines_policy=False)


def policy_control(root, args, k, words, runtime):
    cases = {actor: load(args.parent/root.name/f'{actor}.json.gz') for actor in ACTORS}
    for c in cases.values():
        assert c['entry'] == B+0x86642f8 and SYSTEM not in memory(c['blocks'])
        # Independent component ABI after the real platform-local property
        # getter. The archive gives table membership, not a boot-time Frame.
        c.update(entry=CALLER)
        c['registers'][0] = runtime['post_query_membership_projection']
        c['platform_property_control'] = dict(source=runtime['source'], key=KEY,
            projection=c['registers'][0], capture_time=runtime['captured_utc'],
            ABI='post-getProperty membership projection; other actor state retained',
            boot_time_equivalence=False, native_gSystem_publication=False)
    rows = stop(root, 'snapshot-query-policy', cases, words, k, AFTER_POLICY,
        [1, B+0x8658984, MAPPER_LOCK, 8])
    for actor, c in cases.items():
        assert SYSTEM not in memory(c['blocks'])
        compressed(root/f'{actor}.json.gz', c)
    return dict(rows=rows, snapshot_query_projection=runtime['post_query_membership_projection'],
        assumed_boot_time_equivalence=False, gSystem_published=False,
        actual_stop=hex(B+0x8658984), missing=dict(address=hex(MAPPER_LOCK), bytes=8,
            role='actual sMapperLock pointer before the protected no-mapper publication'),
        component='actual 866e920 CMP/CSET/BL -> setMapperRequired(false), KC/C equal')


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    dt = firmware_tree(args.device_tree)
    runtime = registry_capture(args.capture)
    k = KC(args.kernel)
    target = target_bindings(k, args)
    save(args.output/'firmware.json', dt)
    save(args.output/'runtime.json', runtime)
    save(args.output/'source.json', target)
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='separate firmware absence, actual selected registry response and unresolved boot-time publication',
        failure='using arm-io iommu-present or a missing DT key as the platform decision'))
    reports = {}
    if not runtime['platform_response_has_key']:
        words = add_words(k, prior.image(k), [(0x866e920, 0x866e92c)])
        for name in ('vm', '8g'):
            reports[name] = policy_control(args.output/name, args, k, words, runtime)
    result = dict(status='PASS_APFS_NX_MAPPER_PLATFORM_EVIDENCE', reports=reports,
        firmware_exact_key_occurrences=len(dt['exact_property_occurrences']),
        firmware_tree_shared_by_21G101_21G93=True,
        captured_21G93_AppleARMPE_response_has_key=runtime['platform_response_has_key'],
        captured_21G93_membership_projection=runtime['post_query_membership_projection'],
        runtime_key_generation='not established', native_boot_time_policy='unknown',
        native_gSystem_value='not captured; not inferred from DT or later property response',
        mapping_status='snapshot-based null-query component stops before missing mapper lock; existing no-system-mapper continuation remains conditional',
        required_next='actual platform start query/publication frame, or mapper-lock/platform lifecycle connecting this retained registry response to that publication',
        evidence_files=['firmware.json', 'runtime.json', 'source.json'],
        hardware_input=False, network_input=False, actual_mapper_or_mapping_supplied=False)
    save(args.output/'compact.json', result)
    print('DT nodes', dt['nodes'], 'properties', dt['properties'], 'exact key hits', result['firmware_exact_key_occurrences'], flush=True)
    print('21G93 AppleARMPE captured key present', runtime['platform_response_has_key'],
        'boot-time policy', result['native_boot_time_policy'], flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--device-tree', type=Path, default=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload'))
    p.add_argument('--capture', type=Path, default=LIVE.parent/'device-readonly-21G93-20261210T213116Z')
    p.add_argument('--bindings', type=Path, default=LIVE.parent/'avd-mapper-platform/source.json')
    p.add_argument('--comparison', type=Path, default=LIVE.parent/'build-21G93-comparison/comparison.json')
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-descriptor')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-mapper-platform')
    run(p.parse_args())
