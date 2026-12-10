"""Restore selected 21G101 inputs from Apple CDN ZIP ranges, never the full IPSW."""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import plistlib
import struct
import urllib.request
import uuid
import zipfile
import zlib


URL = ('https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-69581/'
       'A7B9190D-37BE-4446-AF79-0C5C576CFADD/iPad_Pro_M4_17.6.1_21G101_Restore.ipsw')
ARCHIVE_SIZE = 8169762856
MAX_MEMBER = 256 * 1024 * 1024
EXPECTED_UUIDS = {
    'kernel': 'db1cf903-19a2-4b68-6ce7-ce4e1131bfa1',
    'sptm': 'd7b130b0-aa5f-3650-9f39-44c9a423826e',
    'txm': 'fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34',
    'ane': 'ccdf9835-1b7b-3e14-b2f9-a57ed24f0167',
}


class RangeFile(io.RawIOBase):
    def __init__(self, url=URL, size=ARCHIVE_SIZE):
        self.url, self.size, self.pos = url, size, 0
        self.requests = []

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        pos = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset if whence == 2 else -1
        if not 0 <= pos <= self.size:
            raise ValueError('ZIP seek outside archive')
        self.pos = pos
        return pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = min(n, self.size - self.pos)
        if n > MAX_MEMBER:
            raise ValueError('unbounded archive read refused')
        parts = []
        while n:
            count = min(n, 4 * 1024 * 1024)
            start = self.pos
            expected = f'bytes {start}-{start + count - 1}/{self.size}'
            req = urllib.request.Request(self.url, headers={
                'Range': f'bytes={start}-{start + count - 1}', 'Accept-Encoding': 'identity'})
            with urllib.request.urlopen(req, timeout=40) as response:
                if response.status != 206 or response.headers.get('Content-Range') != expected:
                    raise ValueError(f'bounded range rejected: {response.status}, {response.headers.get("Content-Range")}')
                part = response.read(count + 1)
            if len(part) != count:
                raise ValueError('short ZIP range response')
            self.requests.append({'offset': start, 'bytes': count})
            parts.append(part)
            self.pos += count
            n -= count
        return b''.join(parts)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def read_member(archive, name, destination):
    entry = archive.getinfo(name)
    if entry.flag_bits & 1 or entry.compress_type not in (0, 8):
        raise ValueError('unsupported ZIP member encoding')
    if not 0 < entry.file_size <= MAX_MEMBER or not 0 < entry.compress_size <= MAX_MEMBER:
        raise ValueError(f'member exceeds acquisition cap: {name}')
    if destination.exists():
        data = destination.read_bytes()
        if len(data) != entry.file_size or zlib.crc32(data) & 0xffffffff != entry.CRC:
            raise ValueError(f'existing member differs; preserving it: {destination}')
        return data
    data = archive.read(name)  # ZipExtFile checks the complete ZIP CRC.
    if len(data) != entry.file_size:
        raise ValueError('decoded ZIP length mismatch')
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    return data


def tlv(data, offset, end):
    if offset + 2 > end:
        raise ValueError('short DER header')
    tag, length = data[offset:offset + 2]
    cursor = offset + 2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 8 or cursor + count > end:
            raise ValueError('invalid DER length')
        length = int.from_bytes(data[cursor:cursor + count], 'big')
        cursor += count
    if cursor + length > end:
        raise ValueError('DER value exceeds input')
    return tag, cursor, cursor + length


def payload(data):
    tag, pos, end = tlv(data, 0, len(data))
    if tag != 0x30 or end != len(data):
        raise ValueError('expected a complete IM4P sequence')
    fields = []
    while pos < end:
        tag, start, pos = tlv(data, pos, end)
        fields.append((tag, start, pos))
    if [x[0] for x in fields[:4]] != [0x16, 0x16, 0x16, 0x04]:
        raise ValueError('unexpected IM4P field types')
    strings = [data[a:b].decode('ascii') for _, a, b in fields[:3]]
    if strings[0] != 'IM4P':
        raise ValueError('wrong Image4 payload marker')
    _, a, b = fields[3]
    raw, encoding = data[a:b], 'none'
    if raw[:4] in (b'bvx2', b'bvxn', b'bvx-'):
        import lzfse
        raw, encoding = lzfse.decompress(raw), 'lzfse'
    if len(raw) > MAX_MEMBER:
        raise ValueError('payload exceeds decoded size cap')
    return raw, {'im4p_type': strings[1], 'description': strings[2], 'compression': encoding}


def macho_uuids(data):
    if len(data) < 32 or data[:4] != b'\xcf\xfa\xed\xfe':
        return []
    count, size = struct.unpack_from('<II', data, 16)
    end, pos, result = 32 + size, 32, []
    if end > len(data):
        raise ValueError('Mach-O commands exceed image')
    for _ in range(count):
        if pos + 8 > end:
            raise ValueError('short Mach-O command')
        cmd, length = struct.unpack_from('<II', data, pos)
        if length < 8 or pos + length > end:
            raise ValueError('invalid Mach-O command size')
        if cmd == 0x1b:
            if length != 24:
                raise ValueError('invalid UUID command')
            result.append(str(uuid.UUID(bytes=data[pos + 8:pos + 24])))
        pos += length
    if pos != end:
        raise ValueError('Mach-O command count mismatch')
    return result


def restore(root, index_only=False, components=None):
    root = Path(root).resolve()
    target = root / 'vm-vfs-upl/evidence/target'
    firmware = root / 'firmware'
    remote = RangeFile()
    with zipfile.ZipFile(remote) as archive:
        entries = {i.filename: {'offset': i.header_offset, 'compressed': i.compress_size,
                   'size': i.file_size, 'method': i.compress_type, 'crc32': i.CRC}
                   for i in archive.infolist() if not i.is_dir()}
        manifest_raw = read_member(archive, 'BuildManifest.plist', target / 'BuildManifest.plist')
        manifest = plistlib.loads(manifest_raw)
        if manifest['ProductBuildVersion'] != '21G101' or manifest['ProductVersion'] != '17.6.1':
            raise ValueError('wrong target firmware version')
        if 'iPad16,3' not in manifest['SupportedProductTypes']:
            raise ValueError('M4 iPad product absent')
        identities = [i for i in manifest['BuildIdentities'] if i['Info']['DeviceClass'] == 'j717ap']
        identity = next((i for i in identities if i['Info'].get('RestoreBehavior') == 'Erase'), identities[0])
        paths = {k: v['Info']['Path'] for k, v in identity['Manifest'].items() if 'Path' in v.get('Info', {})}
        selected = {}
        for key, name in paths.items():
            base = Path(name).name
            label = ('kernel' if key == 'KernelCache' else
                     'sptm' if base == 'sptm.t8132.release.im4p' else
                     'txm' if base == 'txm.iphoneos.release.im4p' else
                     'exclave' if base == 'exclavecore_bundle.t8132.RELEASE.im4p' else
                     'ane' if base == 'h16_ane_fw_leto_j7x.im4p' else
                     'dt' if key == 'DeviceTree' else
                     'trustcache' if key == 'StaticTrustCache' else None)
            if label:
                selected[label] = {'manifest_key': key, 'member': name, **entries[name]}
        write_json(firmware / 'firmware-inventory.json', {'url': URL, 'archive_size': ARCHIVE_SIZE,
                   'version': '17.6.1', 'build': '21G101', 'device': 'iPad16,3',
                   'central_directory': entries})
        write_json(target / 'entries.json', entries)
        write_json(target / 'metadata.json', {'url': URL, 'size': ARCHIVE_SIZE, 'version': '17.6.1',
                   'buildid': '21G101', 'device': 'iPad16,3', 'device_class': 'j717ap'})
        report = {'url': URL, 'build': '21G101', 'device_class': 'j717ap',
                  'products': manifest['SupportedProductTypes'], 'selected': selected, 'restored': {}}
        print(json.dumps({'build': '21G101', 'selected': selected}, indent=2), flush=True)
        if not index_only:
            wanted = components or ['kernel', 'sptm', 'txm', 'ane', 'exclave', 'dt', 'trustcache']
            for label in wanted:
                if label not in selected:
                    raise ValueError(f'required component absent from target identity: {label}')
                name = selected[label]['member']
                destination = target / 'kernelcache.im4p' if label == 'kernel' else firmware / Path(name).name
                raw = read_member(archive, name, destination)
                decoded, info = payload(raw)
                uuids = macho_uuids(decoded)
                if label in EXPECTED_UUIDS and EXPECTED_UUIDS[label] not in uuids:
                    raise ValueError(f'target {label} UUID differs: {uuids}')
                if label == 'kernel' and (not uuids or b'10063.142.1~1' not in decoded):
                    raise ValueError('target kernel identity mismatch')
                out = target / 'kernelcache.macho' if label == 'kernel' else Path(str(destination) + '.payload')
                if out.exists():
                    if out.read_bytes() != decoded:
                        raise ValueError(f'existing decoded bytes differ; preserving: {out}')
                else:
                    out.write_bytes(decoded)
                report['restored'][label] = {**info, 'member': name, 'container_bytes': len(raw),
                    'payload_bytes': len(decoded), 'uuid': uuids, 'payload': str(out), 'zip_crc_verified': True}
                write_json(firmware / 'restore-21G101.json', {**report, 'requests': remote.requests})
                print(json.dumps({'restored': label, **report['restored'][label]}), flush=True)
        report['requests'] = remote.requests
        write_json(firmware / 'restore-21G101.json', report)
        return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--index-only', action='store_true')
    parser.add_argument('--components', nargs='+')
    args = parser.parse_args()
    restore(args.artifact_root, args.index_only, args.components)
