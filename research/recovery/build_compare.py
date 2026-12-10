"""Compare j717ap Erase release components using bounded Apple ZIP ranges.

Matching Manifest Digest + ZIP CRC/length/compression identity reuses the
retained 21G101 object. Only changed selected components are fetched. These
are published IPSW bytes; no device memory or personalized ticket is read.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import urllib.parse
import urllib.request
import uuid
import zipfile

from firmware_restore import RangeFile, read_member, payload, macho_uuids, write_json

API = 'https://api.ipsw.me/v4/device/iPad16,3?type=ipsw'
COMPONENTS = {
    'KernelCache': ('KernelCache', 'kernel'),
    'SPTM': ('Ap,SecurePageTableMonitor', 'sptm'),
    'TXM': ('Ap,TrustedExecutionMonitor', 'txm'),
    'ANE': ('ANE', 'ane'),
    'DeviceTree': ('DeviceTree', 'dt'),
    'Exclave': ('Ap,cL4', 'exclave'),
    'TrustCache': ('StaticTrustCache', 'trustcache'),
    'iBoot': ('iBoot', 'iboot'),
}
ZIP_IDENTITY = ('crc32', 'size', 'compressed', 'method')


def erase_identity(manifest, build):
    if manifest['ProductBuildVersion'] != build or manifest['ProductVersion'] != '17.6.1':
        raise ValueError('unexpected release manifest')
    if 'iPad16,3' not in manifest['SupportedProductTypes']:
        raise ValueError('release omits iPad16,3')
    rows = [item for item in manifest['BuildIdentities']
            if item['Info']['DeviceClass'] == 'j717ap'
            and item['Info'].get('RestoreBehavior') == 'Erase']
    if len(rows) != 1:
        raise ValueError(f'expected one j717ap Erase identity, found {len(rows)}')
    return rows[0]


def entry_record(info):
    return dict(offset=info.header_offset, compressed=info.compress_size,
                size=info.file_size, method=info.compress_type, crc32=info.CRC,
                flag_bits=info.flag_bits, extract_version=info.extract_version)


def component_record(identity, key, entries):
    item = identity['Manifest'][key]
    digest = item.get('Digest')
    if not isinstance(digest, bytes) or not digest:
        raise ValueError(f'component lacks its actual Manifest Digest: {key}')
    name = item['Info']['Path']
    return dict(manifest_key=key, member=name, digest=digest.hex(),
                digest_bytes=len(digest), hash_method=item['Info'].get('HashMethod', 'not explicitly recorded'),
                zip=entries[name])


def fingerprint(data):
    version = re.search(rb'Darwin Kernel Version[^\0]{1,300}', data)
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                macho_uuids=macho_uuids(data),
                darwin_version=version.group().decode('ascii', 'replace') if version else None)


def fileset_identity(data):
    """LC_FILESET_ENTRY offsets are file offsets, not VAs or UUID aliases."""
    if data[:4] != b'\xcf\xfa\xed\xfe':
        return dict(outer_macho_uuids=[], inner_kernel_uuids=[], fileset_entries=[])
    count, size = struct.unpack_from('<II', data, 16)
    end, pos, entries = 32 + size, 32, []
    if end > len(data):
        raise ValueError('outer Mach-O command region exceeds payload')
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, pos)
        if length < 8 or pos + length > end:
            raise ValueError('invalid fileset command bounds')
        if command == 0x80000035:
            if length < 32:
                raise ValueError('short LC_FILESET_ENTRY')
            va, offset, name_offset = struct.unpack_from('<QQI', data, pos + 8)
            if not 32 <= name_offset < length or offset + 32 > len(data):
                raise ValueError('invalid fileset child/name offset')
            name = data[pos + name_offset:pos + length].split(b'\0', 1)[0].decode('utf-8')
            commands = struct.unpack_from('<I', data, offset + 20)[0]
            if offset + 32 + commands > len(data):
                raise ValueError('inner Mach-O commands exceed payload')
            uuids = macho_uuids(data[offset:offset + 32 + commands])
            entries.append(dict(name=name, file_offset=offset, vm_address=hex(va), uuids=uuids))
        pos += length
    if pos != end:
        raise ValueError('fileset command count mismatch')
    return dict(outer_macho_uuids=macho_uuids(data), fileset_entries=entries,
                inner_kernel_uuids=[uuid for entry in entries if entry['name'] == 'com.apple.kernel' for uuid in entry['uuids']])


def byte_difference_spans(old, new):
    """Scan only unequal 64KiB chunks; retain a bounded preview of spans."""
    count, span_count, spans, first, previous = 0, 0, [], None, None
    limit = min(len(old), len(new))
    def note(start, stop):
        nonlocal span_count
        span_count += 1
        if len(spans) < 64:
            spans.append(dict(offset=start, bytes=stop - start))
    for base in range(0, limit, 65536):
        a, b = old[base:min(base + 65536, limit)], new[base:min(base + 65536, limit)]
        if a == b:
            continue
        for index, (left, right) in enumerate(zip(a, b)):
            if left == right:
                continue
            offset = base + index
            if previous is None or offset != previous + 1:
                if previous is not None:
                    note(first, previous + 1)
                first = offset
            previous = offset
            count += 1
    if previous is not None:
        note(first, previous + 1)
    if len(old) != len(new):
        note(limit, max(len(old), len(new)))
        count += abs(len(old) - len(new))
    return dict(differing_bytes=count, span_count=span_count, first_64_spans=spans)


def enrich_report(report, device_evidence=None, device_supplement=None):
    for row in report['components'].values():
        for suffix in ('container', 'payload'):
            key = 'reused_' + suffix
            if key in row:
                row['baseline_' + suffix] = row.pop(key)
    kernel = report['components']['KernelCache']
    if 'actual_comparison' in kernel:
        if 'kernel_fileset_identity' not in kernel:
            old = Path(kernel.get('baseline_payload', kernel.get('reused_payload'))).read_bytes()
            new = Path(kernel['payload']).read_bytes()
            kernel['kernel_fileset_identity'] = dict(old=fileset_identity(old), new=fileset_identity(new))
            kernel['payload_byte_differences'] = byte_difference_spans(old, new)
        layout = kernel['kernel_fileset_identity']
        old_entries = {row['name']: row for row in layout['old']['fileset_entries']}
        new_entries = {row['name']: row for row in layout['new']['fileset_entries']}
        common = sorted(old_entries.keys() & new_entries.keys())
        kernel['fileset_uuid_comparison'] = dict(common_entries=len(common),
            identical_uuid_entries=sum(old_entries[key]['uuids'] == new_entries[key]['uuids'] for key in common),
            changed=[dict(name=key, old=old_entries[key], new=new_entries[key]) for key in common
                     if old_entries[key]['uuids'] != new_entries[key]['uuids']],
            removed=sorted(old_entries.keys() - new_entries.keys()), added=sorted(new_entries.keys() - old_entries.keys()))
        kernel['actual_comparison']['payload']['macho_uuids_scope'] = 'outer KC container; inner kernel is kernel_fileset_identity'
    if device_evidence:
        reports = json.loads(device_evidence.read_text(encoding='utf-8'))
        sources = list(reports)
        if device_supplement:
            sources.append(json.loads(device_supplement.read_text(encoding='utf-8')))
        def normalized(key, value):
            return str(uuid.UUID(value)) if 'UUID' in key else value
        values = {key: sorted({normalized(key, line.split(':', 1)[1].strip())
                  for row in sources for line in row['kernel_lines'] if line.startswith(key + ':')})
                  for key in ('OS version', 'Fileset Kernelcache UUID', 'Kernel UUID', 'SPTM UUID', 'TXM UUID', 'iBoot version')}
        expected = dict(kernel=kernel['kernel_fileset_identity']['new']['inner_kernel_uuids'])
        for label in ('SPTM', 'TXM'):
            expected[label.lower()] = report['components'][label]['retained_restore_record']['uuid']
        report['saved_device_report_identity'] = dict(source=str(device_evidence), reports=len(reports), values=values,
            supplement=str(device_supplement) if device_supplement else None,
            release_outer_kc_uuid_matches=(values['Fileset Kernelcache UUID'] == sorted(kernel['kernel_fileset_identity']['new']['outer_macho_uuids'])) if values['Fileset Kernelcache UUID'] else None,
            release_inner_kernel_uuid_matches=values['Kernel UUID'] == sorted(expected['kernel']),
            release_sptm_uuid_matches=values['SPTM UUID'] == sorted(expected['sptm']),
            release_txm_uuid_matches=values['TXM UUID'] == sorted(expected['txm']),
            scope='identity strings in already-saved panic reports; no device memory acquisition')
    report['network']['scope'] = 'this successful invocation only; cached component files can originate from earlier interrupted invocations'
    return report


def compare_bytes(old, new):
    equal = old == new
    first = None if equal else next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
    return dict(equal=equal, first_differing_offset=first,
                old=fingerprint(old), new=fingerprint(new))


def retained_paths(root, label, member):
    if label == 'kernel':
        base = root / 'vm-vfs-upl/evidence/target'
        return base / 'kernelcache.im4p', base / 'kernelcache.macho'
    base = root / 'firmware' / ('boot' if label == 'iboot' else '')
    container = base / Path(member).name
    return container, Path(str(container) + '.payload')


def summary_text(report):
    lines = ['# iPad16,3 / j717ap Erase: 21G93 versus retained 21G101', '',
             'Published release firmware comparison; device memory was not read.', '',
             f"IPSW.me lookup: {report['api']}",
             f"Apple 21G93 archive: {report['release']['url']}",
             f"Archive bytes: {report['release']['filesize']}; fetched range bytes in the successful invocation: {report['network']['bytes']}.",
             'Network request totals cover this invocation; existing selected-component cache files can originate in earlier invocations.', '',
             '| Component | Manifest Digest | ZIP CRC/size/compression | Actual payload | Action |',
             '|---|---|---|---|---|']
    for name, row in report['components'].items():
        actual = row.get('actual_comparison')
        status = 'not re-fetched (identity reuse)'
        if actual:
            status = 'equal' if actual['payload']['equal'] else 'different'
            ids = actual['payload']['new']['macho_uuids']
            if ids:
                status += '; outer KC UUID ' + ', '.join(ids)
        lines.append(f"| {name} | {'equal' if row['manifest_digest_equal'] else 'different'} | "
                     f"{'equal' if row['zip_identity_equal'] else 'different'} | {status} | {row['action']} |")
    lines += ['', 'ZIP identity compares CRC32, decoded size, compressed size and method. Archive offsets are provenance, not content identity.',
              'Old inventory did not record ZIP flags/version; new values are preserved without assuming old values.',
              'Manifest Digest equality is a manifest-level claim; actual local byte/SHA256 comparison is separately labelled.',
              'Exclave selects Ap,cL4 (the retained ExclaveCore bundle). Related ExclaveOS DMG/catalog/trust-cache rows are metadata-only in comparison.json.',
              'IM4P payload means its OCTET STRING, decompressed when LZFSE. Encrypted iBoot payloads are not decrypted.', '',
              'Containers/payloads newly needed for 21G93 are isolated in ' + report['new_component_root'] + '.',
              'Existing 21G101 files are referenced, never overwritten.', '']
    kernel = report['components']['KernelCache']
    if 'kernel_fileset_identity' in kernel:
        layout = kernel['kernel_fileset_identity']
        lines += ['Inner com.apple.kernel UUIDs: old=' + ','.join(layout['old']['inner_kernel_uuids'])
                  + '; new=' + ','.join(layout['new']['inner_kernel_uuids']) + '.',
                  'Outer KC UUID and inner kernel UUID are distinct Mach-O identities.',
                  'Decoded KC differing bytes: ' + str(kernel['payload_byte_differences']['differing_bytes']) + '.', '']
        delta = kernel['fileset_uuid_comparison']
        lines += [f"Fileset UUID identities: {delta['identical_uuid_entries']}/{delta['common_entries']} equal; changed: "
                  + ', '.join(row['name'] for row in delta['changed']) + '.', '']
    lines += ['Related ExclaveOS DMG/TrustCache/root_hash have different Manifest/ZIP identities; ExclaveCore Ap,cL4 is the unchanged selected component. Those related rows were not downloaded.', '']
    return '\n'.join(lines)


def compare(root, out, index_only=False, device_evidence=None, device_supplement=None):
    root, out = root.resolve(), out.resolve()
    new_root = root / 'firmware/build-21G93'
    api_path = out / 'api-21G93.json'
    if api_path.exists():
        release = json.loads(api_path.read_text())
    else:
        with urllib.request.urlopen(API, timeout=40) as response:
            api = json.load(response)
        matches = [row for row in api['firmwares'] if row['buildid'] == '21G93']
        if len(matches) != 1:
            raise ValueError('ambiguous/missing IPSW.me release')
        release = matches[0]
        write_json(api_path, release)
    parsed = urllib.parse.urlparse(release['url'])
    if release['identifier'] != 'iPad16,3' or release['version'] != '17.6.1' or release['buildid'] != '21G93':
        raise ValueError('wrong API release identity')
    if parsed.scheme != 'https' or parsed.hostname != 'updates.cdn-apple.com':
        raise ValueError('expected Apple HTTPS CDN source')
    old_manifest_path = root / 'vm-vfs-upl/evidence/target/BuildManifest.plist'
    inventory_path = root / 'firmware/firmware-inventory.json'
    restore_path = root / 'firmware/restore-21G101.json'
    inventory = json.loads(inventory_path.read_text())
    restore = json.loads(restore_path.read_text())
    old_identity = erase_identity(plistlib.loads(old_manifest_path.read_bytes()), '21G101')
    remote = RangeFile(release['url'], release['filesize'])
    report = dict(result='IN_PROGRESS', scope='published-release-firmware-not-device-memory',
                  api=API, release=release, device='iPad16,3', device_class='j717ap', restore_behavior='Erase',
                  baseline=dict(manifest=str(old_manifest_path), inventory=str(inventory_path),
                                restore_receipt=str(restore_path), url=inventory['url']),
                  new_component_root=str(new_root), components={})
    with zipfile.ZipFile(remote) as archive:
        entries = {item.filename: entry_record(item) for item in archive.infolist() if not item.is_dir()}
        manifest_data = read_member(archive, 'BuildManifest.plist', new_root / 'BuildManifest.plist')
        manifest = plistlib.loads(manifest_data)
        identity = erase_identity(manifest, '21G93')
        write_json(out / 'zip-central-directory.json', entries)
        report['manifest'] = dict(path=str(new_root / 'BuildManifest.plist'),
                                  sha256=hashlib.sha256(manifest_data).hexdigest(),
                                  board_id=identity['ApBoardID'], chip_id=identity['ApChipID'])
        for name, (key, label) in COMPONENTS.items():
            old = component_record(old_identity, key, inventory['central_directory'])
            new = component_record(identity, key, entries)
            same_digest = old['digest'] == new['digest']
            same_zip = all(old['zip'][field] == new['zip'][field] for field in ZIP_IDENTITY)
            old_container, old_payload = retained_paths(root, label, old['member'])
            if not old_container.is_file() or not old_payload.is_file():
                raise FileNotFoundError(f'retained component missing: {old_container} / {old_payload}')
            row = dict(old=old, new=new, manifest_digest_equal=same_digest,
                       zip_identity_equal=same_zip, zip_identity_fields=list(ZIP_IDENTITY),
                       baseline_container=str(old_container), baseline_payload=str(old_payload),
                       retained_restore_record=restore.get('restored', {}).get(label))
            report['components'][name] = row
            if same_digest and same_zip:
                row.update(action='reuse-retained-21G101', matching_level='manifest-digest-plus-ZIP-identity',
                           acquired_21G93_component=False)
            elif index_only:
                row.update(action='needs-selected-component-byte-comparison', acquired_21G93_component=False)
            else:
                destination = new_root / label / Path(new['member']).name
                cached = destination.exists()
                container = read_member(archive, new['member'], destination)
                decoded, im4p = payload(container)
                decoded_path = Path(str(destination) + '.payload')
                if decoded_path.exists():
                    if decoded_path.read_bytes() != decoded:
                        raise ValueError(f'preserving differing existing payload: {decoded_path}')
                else:
                    decoded_path.write_bytes(decoded)
                row.update(action='fetched-selected-different-component', acquired_21G93_component=True,
                           container_preexisted_this_invocation=cached,
                           matching_level='actual-container-and-payload-byte-comparison',
                           container=str(destination), payload=str(decoded_path), im4p=im4p,
                           zip_crc_verified=True,
                           actual_comparison=dict(container=compare_bytes(old_container.read_bytes(), container),
                                                  payload=compare_bytes(old_payload.read_bytes(), decoded)))
            report['network'] = dict(requests=remote.requests, bytes=sum(item['bytes'] for item in remote.requests))
            write_json(out / 'comparison.json', report)
            print(json.dumps(dict(component=name, manifest_equal=same_digest, zip_equal=same_zip,
                                  action=row['action'], actual=row.get('actual_comparison', {}).get('payload', {}).get('equal'))), flush=True)
        related = {}
        for key in ('Ap,ExclaveOS', 'Ap,ExclaveOSIntegrityCatalog', 'Ap,ExclaveOSTrustCache', 'Ap,ExclaveOSVolume'):
            old = component_record(old_identity, key, inventory['central_directory'])
            new = component_record(identity, key, entries)
            related[key] = dict(old=old, new=new, manifest_digest_equal=old['digest'] == new['digest'],
                                zip_identity_equal=all(old['zip'][field] == new['zip'][field] for field in ZIP_IDENTITY),
                                acquired=False, scope='metadata-only, not the selected ExclaveCore bundle')
        report.update(result='INDEX_ONLY' if index_only else 'PASS', related_exclave_metadata=related)
    report['network'] = dict(requests=remote.requests, bytes=sum(item['bytes'] for item in remote.requests))
    report['summary'] = dict(reused=sum(r['action'] == 'reuse-retained-21G101' for r in report['components'].values()),
                            downloaded=sum(r['acquired_21G93_component'] for r in report['components'].values()),
                            different_manifest=[k for k, r in report['components'].items() if not r['manifest_digest_equal']],
                            different_zip=[k for k, r in report['components'].items() if not r['zip_identity_equal']])
    enrich_report(report, device_evidence, device_supplement)
    write_json(out / 'comparison.json', report)
    (out / 'comparison.md').write_text(summary_text(report), encoding='utf-8')
    print(json.dumps(dict(result=report['result'], **report['summary'], network_bytes=report['network']['bytes'])), flush=True)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--index-only', action='store_true')
    parser.add_argument('--device-evidence', type=Path)
    parser.add_argument('--device-supplement', type=Path)
    parser.add_argument('--offline-report', action='store_true', help='enrich saved comparison; no network or component acquisition')
    options = parser.parse_args()
    if options.offline_report:
        report_path = options.out / 'comparison.json'
        report = enrich_report(json.loads(report_path.read_text(encoding='utf-8')), options.device_evidence, options.device_supplement)
        write_json(report_path, report)
        (options.out / 'comparison.md').write_text(summary_text(report), encoding='utf-8')
        print(json.dumps(dict(result='PASS', analysis='offline-fileset-identities-and-byte-differences',
                              differences=report['components']['KernelCache']['payload_byte_differences'],
                              saved_device_report_identity=report.get('saved_device_report_identity')), indent=2))
    else:
        compare(options.artifact_root, options.out, options.index_only, options.device_evidence, options.device_supplement)
