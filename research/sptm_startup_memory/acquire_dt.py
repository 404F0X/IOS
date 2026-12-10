"""Read the one target DT member using the already archived ZIP directory."""
import argparse
import json
from pathlib import Path
import struct
import urllib.request
import zlib


def payload(data):
    def tlv(offset, limit):
        tag, length = data[offset:offset+2]
        start = offset+2
        if length & 128:
            count = length & 127
            length = int.from_bytes(data[start:start+count], 'big')
            start += count
        end = start+length
        if end > limit:
            raise ValueError('IM4P field exceeds enclosing bytes')
        return tag, start, end
    tag, start, end = tlv(0, len(data))
    if tag != 0x30 or end != len(data):
        raise ValueError('expected complete IM4P sequence')
    fields = []
    while start < end:
        tag, value, start = tlv(start, end)
        fields.append((tag, data[value:start]))
    if fields[0] != (0x16, b'IM4P') or fields[1] != (0x16, b'dtre'):
        raise ValueError('target member is not a dtre IM4P')
    return next(value for tag, value in fields if tag == 4)


def acquire(artifact_root, out):
    inventory = json.loads((artifact_root/'firmware/firmware-inventory.json').read_text())
    member = 'Firmware/all_flash/DeviceTree.j717ap.im4p'
    entry = inventory['central_directory'][member]
    requests = []
    def get(offset, size):
        request = urllib.request.Request(inventory['url'], headers={
            'Range': f'bytes={offset}-{offset+size-1}'})
        with urllib.request.urlopen(request, timeout=40) as response:
            content_range = response.headers.get('Content-Range', '')
            if response.status != 206 or not content_range.startswith(f'bytes {offset}-{offset+size-1}/'):
                raise ValueError('CDN did not honor exact member range')
            data = response.read(size+1)
        if len(data) != size:
            raise ValueError('short/oversize member range')
        requests.append(dict(offset=offset, size=size, content_range=content_range))
        return data
    header = get(entry['offset'], 30)
    if header[:4] != b'PK\x03\x04':
        raise ValueError('missing ZIP local header')
    name_size, extra_size = struct.unpack_from('<HH', header, 26)
    compressed = get(entry['offset']+30+name_size+extra_size, entry['compressed'])
    data = zlib.decompress(compressed, -15) if entry['method'] == 8 else compressed
    if len(data) != entry['size'] or zlib.crc32(data) & 0xffffffff != entry['crc32']:
        raise ValueError('member length or archived ZIP CRC differs')
    out.mkdir(parents=True, exist_ok=True)
    (out/'DeviceTree.j717ap.im4p').write_bytes(data)
    body = payload(data)
    (out/'DeviceTree.j717ap.payload').write_bytes(body)
    decoded = body
    if body[:4] in (b'bvx2', b'bvxn', b'bvx-'):
        import lzfse
        decoded = lzfse.decompress(body)
    (out/'DeviceTree.j717ap.template.dtb').write_bytes(decoded)
    record = dict(url=inventory['url'], member=member, requests=requests,
                  member_bytes=len(data), payload_bytes=len(body),
                  payload_magic=body[:16].hex(), template_bytes=len(decoded),
                  zip_crc_verified=True)
    (out/'dt-source.json').write_text(json.dumps(record, indent=2)+'\n')
    return record


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(acquire(args.artifact_root.resolve(), args.out.resolve())))
