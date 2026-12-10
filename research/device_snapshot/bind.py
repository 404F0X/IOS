"""Offline bind selected USB evidence to the existing Apple archive artifacts.

No device API, target instruction, physical-RAM inference, or BootArgs reader
is used. Kernel fileset UUID and enclosing kernelcache UUID are kept separate.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.ane_ap_notify.t8132 import device_resources


def macho(data, offset=0):
    if struct.unpack_from('<I', data, offset)[0] != 0xfeedfacf:
        raise ValueError('expected little-endian Mach-O64')
    ncmds, sizeofcmds = struct.unpack_from('<II', data, offset+16)
    cursor, end = offset+32, offset+32+sizeofcmds
    if end > len(data):
        raise ValueError('load commands outside file')
    result = dict(header_file_offset=hex(offset), uuids=[], segments=[], members=[])
    for _ in range(ncmds):
        if cursor+8 > end:
            raise ValueError('truncated load command')
        cmd, size = struct.unpack_from('<II', data, cursor)
        if size < 8 or cursor+size > end:
            raise ValueError('invalid load command size')
        if cmd == 0x1b:
            if size != 24:
                raise ValueError('invalid LC_UUID')
            result['uuids'].append(str(uuid.UUID(bytes=data[cursor+8:cursor+24])).upper())
        elif cmd == 0x19:
            if size < 72:
                raise ValueError('invalid LC_SEGMENT_64')
            name, address, length, fileoff, filesize = struct.unpack_from('<16sQQQQ', data, cursor+8)
            result['segments'].append(dict(name=name.split(b'\0',1)[0].decode(),
                address=hex(address), size=hex(length), file_offset=hex(fileoff), file_size=hex(filesize)))
        elif cmd == 0x80000035:
            if size < 32:
                raise ValueError('invalid LC_FILESET_ENTRY')
            address, fileoff, stringoff = struct.unpack_from('<QQI', data, cursor+8)
            if not 32 <= stringoff < size:
                raise ValueError('invalid fileset entry name offset')
            encoded = data[cursor+stringoff:cursor+size]
            if b'\0' not in encoded:
                raise ValueError('unterminated fileset entry name')
            result['members'].append(dict(id=encoded.split(b'\0',1)[0].decode(),
                address=hex(address), file_offset=hex(fileoff)))
        cursor += size
    if cursor != end or len(result['uuids']) != 1:
        raise ValueError('expected one UUID and exact command count')
    return result


def json_file(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def encoded_data(value):
    data = bytes.fromhex(value['data_hex'])
    if len(data) != value['bytes']:
        raise ValueError('captured binary property length differs')
    return data


def tuples(data, width):
    if len(data) % (width*8):
        raise ValueError('incomplete little-endian 64-bit DT tuple')
    return list(struct.iter_unpack('<'+'Q'*width, data))


def translated_resources(reg, ranges):
    buses = tuples(ranges, 3)
    resources = []
    for index, (child, size) in enumerate(tuples(reg, 2)):
        matches = [(a,p,n) for a,p,n in buses if a <= child and child+size <= a+n]
        if len(matches) != 1:
            raise ValueError('ambiguous or absent arm-io address range')
        a, parent, span = matches[0]
        resources.append(dict(index=index, child=hex(child), address=hex(parent+child-a),
                              length=hex(size), range_child=hex(a), range_parent=hex(parent),
                              range_length=hex(span)))
    return resources


def io_memory(value):
    rows = []
    def visit(item):
        if isinstance(item, list):
            for child in item:
                visit(child)
        elif isinstance(item, dict) and set(item) == {'address','length'}:
            rows.append((item['address'], item['length']))
        else:
            raise ValueError('unexpected captured IODeviceMemory shape')
    visit(value)
    return rows


def raw_dt_nodes(path):
    # Reuse the exact existing pure parser, without importing its runtime Bus.
    source = ROOT/'research/sptm_startup_memory/device_tree.py'
    function = next(n for n in ast.parse(source.read_text()).body
                    if isinstance(n,ast.FunctionDef) and n.name == 'project_template')
    namespace = {'struct':struct}
    exec(compile(ast.Module(body=[function],type_ignores=[]),str(source),'exec'),namespace)
    return namespace['project_template'](path.read_bytes())[2]


def panic_fields(report):
    fields = {}
    for line in report['kernel_lines']:
        key, separator, value = line.partition(':')
        if separator and key in ('OS version','Kernel version','Kernel UUID','iBoot version',
            'TXM load address','TXM UUID','SPTM load address','SPTM UUID','KernelCache slide',
            'KernelCache base','Kernel slide','Kernel text base','KernelCache UUID',
            'Fileset Kernelcache UUID'):
            value = value.strip()
            if key in fields and fields[key] != value:
                raise ValueError('conflicting field in '+report['source_file'])
            fields[key] = value
    return fields


def bind(source_dir, artifact_root, output, comparison_report=None, device_kernel=None):
    if comparison_report is not None or device_kernel is not None:
        return bind_device_kernel(source_dir,artifact_root,output,comparison_report,device_kernel)
    source_dir, artifact_root, output = map(Path, (source_dir,artifact_root,output))
    identity = json_file(source_dir/'identity.json')
    registry = json_file(source_dir/'ioregistry.json')
    reports = json_file(source_dir/'kernel-memory-reports.json')
    topology = json_file(source_dir/'device-tree-topology.json')
    checks, differences = [], []
    def check(name, actual, expected, source):
        passed = actual == expected
        checks.append(dict(name=name, passed=passed, actual=actual, expected=expected, source=source))
        return passed
    def query(**selector):
        matches = [r for r in registry if r['query'] == selector and r.get('available')]
        if len(matches) != 1:
            raise ValueError('missing or ambiguous capture query '+str(selector))
        return matches[0]['properties']
    target = artifact_root/'vm-vfs-upl/evidence/target'
    firmware = artifact_root/'firmware'
    manifest_path = target/'BuildManifest.plist'
    manifest = plistlib.loads(manifest_path.read_bytes())
    receipt = json_file(firmware/'restore-21G101.json')
    check('archive build receipt', receipt['build'], manifest['ProductBuildVersion'],
          'firmware/restore-21G101.json and target/BuildManifest.plist')
    check('device supported by archive',identity['ProductType'] in manifest['SupportedProductTypes'], True,
          'identity.json and BuildManifest.SupportedProductTypes')
    check('device product version',identity['ProductVersion'],manifest['ProductVersion'],
          'identity.json and BuildManifest.ProductVersion')
    check('device hardware platform',identity['HardwarePlatform'],'t8132','identity.json')
    check('device model',identity['HardwareModel'].lower(),'j717ap','identity.json')
    if identity['BuildVersion'] != manifest['ProductBuildVersion']:
        differences.append(dict(field='OS build',device=identity['BuildVersion'],
            artifact_archive=manifest['ProductBuildVersion'],
            component_identity='individual UUID/version/resource comparisons below'))
    identities = [i for i in manifest['BuildIdentities']
                  if i['Info']['DeviceClass'] == identity['HardwareModel'].lower()]
    selected = next((i for i in identities if i['Info'].get('RestoreBehavior')=='Erase'),identities[0])
    for component in ('kernel','sptm','txm','dt'):
        row = receipt['selected'][component]
        check(component+' archive member',selected['Manifest'][row['manifest_key']]['Info']['Path'],
              row['member'],'BuildManifest selected j717ap identity and restore-21G101.json')
    kernel_path = target/'kernelcache.macho'
    kernel = kernel_path.read_bytes()
    outer = macho(kernel)
    member = next(e for e in outer['members'] if e['id']=='com.apple.kernel')
    inner = macho(kernel,int(member['file_offset'],16))
    versions = sorted(set(v.decode() for v in re.findall(rb'Darwin Kernel Version[^\0\n]{1,512}',kernel)))
    if len(versions) != 1:
        raise ValueError('ambiguous target Darwin version string')
    target_version = versions[0]
    components = dict(kernel_fileset=dict(path='vm-vfs-upl/evidence/target/kernelcache.macho',
        member='com.apple.kernel',header_file_offset=member['file_offset'],uuid=inner['uuids'][0],
        version=target_version),kernelcache_container=dict(path='vm-vfs-upl/evidence/target/kernelcache.macho',
        header_file_offset='0x0',uuid=outer['uuids'][0],concept='enclosing fileset container, not panic Kernel UUID'))
    for component, filename in (('sptm','sptm.t8132.release.im4p.payload'),
                                ('txm','txm.iphoneos.release.im4p.payload')):
        parsed = macho((firmware/filename).read_bytes())
        components[component] = dict(path='firmware/'+filename,uuid=parsed['uuids'][0])
    outer_text = int(next(s['address']for s in outer['segments']if s['name']=='__TEXT'),16)
    inner_text = int(next(s['address']for s in inner['segments']if s['name']=='__TEXT'),16)
    panics = []
    for report in reports:
        fields = panic_fields(report)
        if not fields:
            continue
        origin = 'kernel-memory-reports.json:'+report['source_file']
        for key, component in (('Kernel UUID','kernel_fileset'),('SPTM UUID','sptm'),('TXM UUID','txm')):
            check(key+' '+report['source_file'],fields[key].upper(),components[component]['uuid'],origin)
        check('Kernel version '+report['source_file'],fields['Kernel version'],target_version,origin)
        check('panic OS build '+report['source_file'],fields['OS version'],identity['BuildVersion'],origin)
        a = {key:int(fields[key],16)for key in ('SPTM load address','TXM load address',
             'KernelCache slide','KernelCache base','Kernel slide','Kernel text base')}
        relationships = {
            'KernelCache base minus SPTM load':a['KernelCache base']-a['SPTM load address'],
            'KernelCache base minus TXM load':a['KernelCache base']-a['TXM load address'],
            'TXM load minus SPTM load':a['TXM load address']-a['SPTM load address'],
            'KernelCache base minus its slide':a['KernelCache base']-a['KernelCache slide'],
            'Kernel text base minus Kernel slide':a['Kernel text base']-a['Kernel slide'],
            'Kernel text base minus KernelCache slide':a['Kernel text base']-a['KernelCache slide'],
            'Kernel text minus KernelCache base':a['Kernel text base']-a['KernelCache base'],
            'Kernel slide minus KernelCache slide':a['Kernel slide']-a['KernelCache slide'],
        }
        expected = {'KernelCache base minus SPTM load':0x20000000,
            'KernelCache base minus TXM load':0x10000000,'TXM load minus SPTM load':0x10000000,
            'KernelCache base minus its slide':outer_text,
            'Kernel text base minus Kernel slide':outer_text,
            'Kernel text base minus KernelCache slide':inner_text,
            'Kernel text minus KernelCache base':inner_text-outer_text,
            'Kernel slide minus KernelCache slide':inner_text-outer_text}
        for name,value in relationships.items():
            check(name+' '+report['source_file'],hex(value),hex(expected[name]),origin)
        panics.append(dict(source_file=report['source_file'],source_bytes=report['source_bytes'],
            fields=fields,virtual_address_relationships={k:hex(v)for k,v in relationships.items()},
            slide_scope='this panic only; independent boot samples; no physical or BootArgs derivation'))
    check('panic sample count',len(panics),4,'kernel-memory-reports.json')
    supplement = None
    supplement_path = source_dir/'kernel-zone-supplement.json'
    if supplement_path.exists():
        extra = json_file(supplement_path)
        extra_fields = panic_fields(extra)
        matching = [row for row in panics if row['source_file']==extra['source_file']]
        if len(matching)!=1:
            raise ValueError('zone supplement must identify one retained panic')
        for key,value in matching[0]['fields'].items():
            check('supplement '+key,extra_fields.get(key),value,
                  'kernel-zone-supplement.json:'+extra['source_file'])
        panic_identifier = extra_fields.get('Fileset Kernelcache UUID')
        normalized_identifier = str(uuid.UUID(panic_identifier)).upper() if panic_identifier else None
        zones = []
        pattern = re.compile(r'^\s*(Zone map|Metadata|\.\s*(?:VM|RO|GEN\d+|DATA))\s*:\s*'
                             r'(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s*$')
        for line in extra['kernel_lines']:
            match = pattern.match(line)
            if not match:
                continue
            name,start,end = match.groups()
            a,z = int(start,16),int(end,16)
            if z<a:
                raise ValueError('reversed zone interval')
            zones.append(dict(name=' '.join(name.replace('.','').split()),
                              start=hex(a),end=hex(z),virtual_bytes=z-a))
        zone_map = next(row for row in zones if row['name']=='Zone map')
        submaps = [row for row in zones if row['name'] not in ('Zone map','Metadata')]
        check('zone submaps within virtual Zone map',all(int(zone_map['start'],16)<=int(row['start'],16)
              <=int(row['end'],16)<=int(zone_map['end'],16)for row in submaps),True,
              'kernel-zone-supplement.json:'+extra['source_file'])
        check('zone submaps ordered without overlap',all(int(a['end'],16)<=int(z['start'],16)
              for a,z in zip(submaps,submaps[1:])),True,'kernel-zone-supplement.json')
        supplement = dict(source_file=extra['source_file'],source_bytes=extra['source_bytes'],
            Fileset_Kernelcache_UUID=dict(raw=panic_identifier,normalized=normalized_identifier,
                MachO_outer_LC_UUID=outer['uuids'][0],equals_MachO_outer_LC_UUID=normalized_identifier==outer['uuids'][0],
                role='separate panic label; identifier derivation unestablished; equality not required'),
            zones=zones,zone_span_role='virtual allocation range; no BootArgs.memSize or physical RAM inference')
    arm = query(name='arm-io')
    live_ranges = encoded_data(arm['ranges'])
    dt_path = firmware/'DeviceTree.j717ap.im4p.payload'
    nodes = raw_dt_nodes(dt_path)
    raw_arm = nodes['/device-tree/arm-io']
    check('live arm-io ranges equal archive DT',live_ranges.hex(),raw_arm['ranges'].hex(),
          'ioregistry.json query{name:arm-io}.ranges and raw j717ap DT')
    for key in ('#address-cells','#size-cells'):
        check('arm-io '+key,int.from_bytes(encoded_data(arm[key]),'little'),2,
              'ioregistry.json query{name:arm-io}')
    resources = {}
    for name in ('ane','mcc'):
        live = query(name=name);raw = nodes['/device-tree/arm-io/'+name]
        encoded_reg = encoded_data(live['reg'])
        check(name+' raw reg',encoded_reg.hex(),raw['reg'].hex(),
              'ioregistry.json query{name:'+name+'}.reg and raw j717ap DT')
        check(name+' compatible',encoded_data(live['compatible']).hex(),raw['compatible'].hex(),
              'ioregistry.json and raw j717ap DT')
        translated = translated_resources(encoded_reg,live_ranges)
        actual = io_memory(live['IODeviceMemory'])
        computed = [(int(r['address'],16),int(r['length'],16))for r in translated]
        check(name+' IODeviceMemory translation',[[hex(a),hex(n)]for a,n in actual],
              [[hex(a),hex(n)]for a,n in computed],'live arm-io.ranges + '+name+'.reg -> IODeviceMemory')
        resources[name] = dict(node='/device-tree/arm-io/'+name,resources=translated,
            IODeviceMemory=[dict(address=hex(a),length=hex(n))for a,n in actual])
    live_ane=query(name='ane')
    existing = device_resources(dt_path)
    check('ANE type',int.from_bytes(encoded_data(live_ane['ane-type']),'little'),existing['ane_type'],
          'live ane-type and existing t8132.device_resources(raw archive DT)')
    check('existing ANE resource translator',[(r['address'],r['length'])for r in resources['ane']['resources']],
          [(r['physical'],r['size'])for r in existing['resources']],
          'research/ane_ap_notify/t8132.py:device_resources')
    notification=0x501660000
    containing=[r for r in resources['ane']['resources']if int(r['address'],16)<=notification
                and notification+8<=int(r['address'],16)+int(r['length'],16)]
    check('notification ANE resource index',[r['index']for r in containing],[0],
          'existing target-produced notify address0x501660000 and live resources')
    platform = query(ioclass='AppleARMPE')['Platform Memory Ranges']
    paths = {r['path']for r in topology}
    check('ANE live topology node','/Root/device-tree/arm-io/ane'in paths,True,'device-tree-topology.json')
    check('MCC live topology node','/Root/device-tree/arm-io/mcc'in paths,True,'device-tree-topology.json')
    passed = all(r['passed']for r in checks)
    result = dict(status=('PASS_COMPONENT_BINDINGS_WITH_OS_BUILD_DIFFERENCE'if differences else 'PASS')if passed else 'FAIL_BINDING',
        offline_only=True,target_instructions_executed=0,device_identity=identity,
        archive=dict(build=manifest['ProductBuildVersion'],version=manifest['ProductVersion'],
            url=receipt['url'],device_class=selected['Info']['DeviceClass'],
            manifest='vm-vfs-upl/evidence/target/BuildManifest.plist'),
        differences=differences,components=components,panics=panics,zone_supplement=supplement,
        MMIO_resources=resources,notification=dict(address=hex(notification),resource_index=0,
            offset=hex(notification-int(containing[0]['address'],16)))if containing else None,
        platform_memory_ranges=dict(value=platform,classification='platform property; not a physical RAM inventory',
                                    used_as_RAM=False),
        checks=checks,passed_checks=sum(r['passed']for r in checks),check_count=len(checks),
        evidence=[dict(file=name,sha256=hashlib.sha256((source_dir/name).read_bytes()).hexdigest())
                  for name in ('identity.json','ioregistry.json','kernel-memory-reports.json','device-tree-topology.json',
                               'kernel-zone-supplement.json')if (source_dir/name).exists()],
        command='python -B research/device_snapshot/bind.py --source-dir SOURCE --artifact-root P --output OUT')
    output.mkdir(parents=True,exist_ok=False)
    (output/'binding.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(status=result['status'],passed_checks=result['passed_checks'],check_count=len(checks),
        differences=differences,uuids={k:v['uuid']for k,v in components.items()},
        notification=result['notification'],panic_samples=len(panics),
        failures=[r for r in checks if not r['passed']]),ensure_ascii=False))
    return result


def bind_device_kernel(source_dir,artifact_root,output,comparison_report=None,device_kernel=None):
    """Append only the new device-build outer-KC identity binding.

    The existing 90 checks stay retained rather than being executed again.
    The source report, when selected, supplies Apple release provenance and
    an independently acquired payload digest, not an inferred UUID algorithm.
    """
    source_dir,artifact_root,output=map(Path,(source_dir,artifact_root,output))
    previous_path=output/'binding.json'
    previous=json_file(previous_path)
    if not previous['status'].startswith('PASS'):
        raise ValueError('a retained passing baseline binding is required')
    identity=json_file(source_dir/'identity.json')
    extra=json_file(source_dir/'kernel-zone-supplement.json')
    fields=panic_fields(extra)
    panic_uuid=str(uuid.UUID(fields['Fileset Kernelcache UUID'])).upper()
    comparison=json_file(Path(comparison_report)) if comparison_report else None
    if device_kernel is None:
        recorded=comparison['components']['KernelCache']['payload']
        candidate=Path(recorded)
        if not candidate.is_file():
            # Existing acquisition receipts may have been written on Windows
            # and later consumed in WSL or under a relocated artifact root.
            normalized=recorded.replace('\\','/')
            old_root=comparison['new_component_root'].replace('\\','/').rstrip('/')
            if not normalized.startswith(old_root+'/'):
                raise ValueError('payload path is outside acquired component root')
            relative=normalized[len(old_root)+1:]
            candidate=artifact_root/'firmware'/('build-'+comparison['release']['buildid'])/relative
        device_kernel=candidate
    device_kernel=Path(device_kernel)
    raw=device_kernel.read_bytes()
    actual=macho(raw)['uuids'][0]
    sha256=hashlib.sha256(raw).hexdigest()
    checks=[]
    def check(name,actual_value,expected,source):
        checks.append(dict(name=name,passed=actual_value==expected,
                           actual=actual_value,expected=expected,source=source))
    check('device-build outer LC_UUID equals panic Fileset Kernelcache UUID',actual,panic_uuid,
          'actual selected device KC header and kernel-zone-supplement.json:'+extra['source_file'])
    archive_uuid=previous['components']['kernelcache_container']['uuid']
    check('device-build outer UUID differs from retained 21G101 outer UUID',actual!=archive_uuid,True,
          'new device-build KC header versus retained binding.json components.kernelcache_container')
    provenance=None
    if comparison:
        acquired=comparison['components']['KernelCache']['actual_comparison']['payload']['new']
        check('selected KC matches acquired Apple payload digest',sha256,acquired['sha256'],
              'comparison-report components.KernelCache.actual_comparison.payload.new')
        check('selected KC outer UUID matches acquired source record',[actual],
              [value.upper()for value in acquired['macho_uuids']],
              'comparison-report components.KernelCache.actual_comparison.payload.new')
        check('acquired release matches captured OS build',comparison['release']['buildid'],identity['BuildVersion'],
              'comparison-report.release and source identity.json')
        check('acquired release matches captured product',comparison['device'],identity['ProductType'],
              'comparison-report.device and source identity.json')
        provenance=dict(report=str(comparison_report),report_sha256=hashlib.sha256(Path(comparison_report).read_bytes()).hexdigest(),
            release_build=comparison['release']['buildid'],url=comparison['release']['url'],
            archive_member=comparison['components']['KernelCache']['new']['member'],
            source_result=comparison['result'])
    result=dict(status='PASS'if all(row['passed']for row in checks)else 'FAIL_BINDING',
        scope='new device-build outer KC UUID/source-role binding only',
        target_instructions_executed=0,old_checks_reexecuted=0,
        retained_baseline=dict(file='binding.json',status=previous['status'],passed_checks=previous['passed_checks']),
        new_check_count=len(checks),passed_new_checks=sum(row['passed']for row in checks),checks=checks,
        source_panic=dict(file=extra['source_file'],field='Fileset Kernelcache UUID',
                          raw=fields['Fileset Kernelcache UUID'],normalized=panic_uuid),
        device_kernel=dict(path=str(device_kernel),bytes=len(raw),sha256=sha256,outer_LC_UUID=actual),
        retained_21G101_outer_LC_UUID=archive_uuid,
        role_resolution='panic Fileset Kernelcache UUID matches the actual 21G93 enclosing KC LC_UUID; '
                        'panic Kernel UUID is the separate inner com.apple.kernel LC_UUID already bound in binding.json',
        replaces_previous_unknown_role='binding.json zone_supplement.Fileset_Kernelcache_UUID.role',
        provenance=provenance,
        command='python -B research/device_snapshot/bind.py --source-dir SOURCE --artifact-root P '
                '--output EXISTING_BINDING_DIR --comparison-report COMPARISON_JSON')
    destination=output/'binding-supplement.json'
    if destination.exists():
        raise FileExistsError('preserving existing supplement: '+str(destination))
    destination.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(status=result['status'],new_check_count=result['new_check_count'],
        passed_new_checks=result['passed_new_checks'],old_checks_reexecuted=0,
        device_build=identity['BuildVersion'],panic_Fileset_UUID=panic_uuid,
        actual_outer_UUID=actual,retained_21G101_outer_UUID=archive_uuid),ensure_ascii=False))
    return result


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source-dir','artifact-root','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--comparison-report',type=Path,
                        help='append new device-build KC identity checks to an existing binding directory')
    parser.add_argument('--device-kernel',type=Path,
                        help='explicit acquired device-build KC payload; comparison report is optional')
    args=parser.parse_args()
    result=bind(**vars(args))
    if result['status']=='FAIL_BINDING':
        raise SystemExit(1)
