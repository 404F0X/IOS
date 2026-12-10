"""Acquire the selected j717ap boot image from the pinned 21G101 ZIP.

The container and decoded payload remain external inputs. A payload extraction
does not assert that the result is executable plaintext or a runtime BootArgs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'recovery'))
from firmware_restore import RangeFile, read_member, payload, tlv, write_json


def container_fields(container):
    """Identify the IM4P KBAG structure without exporting wrapped key bytes.

    The retained The Apple Wiki IMG4 snapshot specifies integer kind followed
    by 16-byte IV and 32-byte wrapped key: kind1 production, kind2 development.
    """
    tag, pos, end = tlv(container, 0, len(container))
    if tag != 0x30 or end != len(container):
        raise ValueError('expected complete IM4P')
    fields, values = [], []
    while pos < end:
        tag, start, pos = tlv(container, pos, end)
        fields.append(dict(tag=tag, size=pos-start))
        values.append((tag, start, pos))
    bags = []
    if len(values) > 4 and values[4][0] == 4:
        _, a, b = values[4]
        tag, cursor, limit = tlv(container, a, b)
        if tag != 0x30 or limit != b:
            raise ValueError('invalid KBAG sequence')
        while cursor < limit:
            tag, part, cursor = tlv(container, cursor, limit)
            if tag != 0x30:
                raise ValueError('invalid KBAG row')
            row = []
            while part < cursor:
                tag, start, part = tlv(container, part, cursor)
                row.append((tag, start, part))
            if [v[0] for v in row] != [2, 4, 4] or [v[2]-v[1] for v in row] != [1, 16, 32]:
                raise ValueError('unsupported KBAG layout')
            kind = int.from_bytes(container[row[0][1]:row[0][2]], 'big')
            bags.append(dict(kind=kind, scope={1:'production',2:'development'}.get(kind,'unknown'),
                iv_bytes=16, wrapped_key_bytes=32))
    return dict(der_fields=fields, keybags=bags,
        analysis_admission='NEEDS_DECRYPTED_BOOT_IMAGE' if bags else 'NEEDS_PLAINTEXT_CODE_BINDING',
        keybag_format_source='https://theapplewiki.com/wiki/IMG4_File_Format',
        keybag_format_snapshot='notes/community-snapshots/theapplewiki-img4-file-format-api.json')


def acquire(artifact_root: Path, output: Path, component='iBoot'):
    manifest = plistlib.loads((artifact_root /
        'vm-vfs-upl/evidence/target/BuildManifest.plist').read_bytes())
    if (manifest['ProductBuildVersion'], manifest['ProductVersion']) != ('21G101', '17.6.1'):
        raise ValueError('the saved manifest is not the target 21G101 release')
    identity = next(i for i in manifest['BuildIdentities']
        if i['Info']['DeviceClass'] == 'j717ap'
        and i['Info'].get('RestoreBehavior') == 'Erase')
    name = identity['Manifest'][component]['Info']['Path']
    if component not in ('iBoot', 'LLB', 'iBootData', 'iBEC', 'iBSS'):
        raise ValueError('unsupported boot component')
    remote = RangeFile()
    destination = output / Path(name).name
    with zipfile.ZipFile(remote) as archive:
        container = read_member(archive, name, destination)
        entry = archive.getinfo(name)
        zip_source = dict(offset=entry.header_offset, compressed=entry.compress_size,
            size=entry.file_size, crc32=entry.CRC)
    decoded, info = payload(container)
    decoded_path = destination.with_suffix(destination.suffix + '.payload')
    if decoded_path.exists() and decoded_path.read_bytes() != decoded:
        raise ValueError('preserving a different existing payload')
    if not decoded_path.exists():
        decoded_path.write_bytes(decoded)
    strings = []
    for marker in (b'iBoot-', b'boot-args', b'phys-base', b'mem-size', b'memory-map'):
        start = 0
        while (found := decoded.find(marker, start)) >= 0:
            stop = decoded.find(b'\0', found, min(found+180, len(decoded)))
            if stop < 0:
                stop = min(found+len(marker), len(decoded))
            strings.append(dict(offset=found, text=decoded[found:stop].decode('ascii', 'replace')))
            start = found+len(marker)
    report = dict(target=dict(build='21G101', version='17.6.1', device_class='j717ap'),
        component=component, member=name, zip=zip_source, container=str(destination),
        container_bytes=len(container), payload=str(decoded_path), payload_bytes=len(decoded),
        im4p=info, **container_fields(container), first_32_bytes=decoded[:32].hex(),
        selected_strings=strings, requests=remote.requests,
        runtime_bootargs_produced=False)
    write_json(output / f'{component}-source.json', report)
    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--artifact-root', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--component', choices=['iBoot', 'LLB', 'iBootData', 'iBEC', 'iBSS'], default='iBoot')
    args = ap.parse_args()
    print(json.dumps(acquire(args.artifact_root, args.output, args.component), indent=2))
