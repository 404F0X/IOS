"""Target kernelcache format8 membership and explicit byte image.

Migrated from the project's R58 format8 parser and R77 StrictImage. Fileset
segment offsets remain absolute in the enclosing file. The caller provides
raw bytes, raw VA reads and any required authenticated-fixup signer.

This module provides image initial bytes, not a live kernel memory snapshot.
Runtime consumers decide which image sections/fields are valid at their phase.
Unsupported multi-start pages/cache levels retain the established strict stop.
"""
import struct

def format8_members(source, *, cache_base=0xfffffe0007004000):
    d = source.data
    off = 32
    blob = None
    for _ in range(struct.unpack_from('<I', d, 16)[0]):
        cmd, size = struct.unpack_from('<II', d, off)
        if cmd == 2147483700:
            blob = struct.unpack_from('<II', d, off + 8)[0]
        off += size
    assert blob is not None
    starts = blob + struct.unpack_from('<I', d, blob + 4)[0]
    count = struct.unpack_from('<I', d, starts)[0]
    found = {}
    for seg in range(count):
        rel = struct.unpack_from('<I', d, starts + 4 + seg * 4)[0]
        if not rel:
            continue
        info = starts + rel
        size, page, fmt, segoff, maxptr, n = struct.unpack_from('<IHHQIH', d, info)
        if fmt != 8:
            continue
        for p in range(n):
            first = struct.unpack_from('<H', d, info + 22 + p * 2)[0]
            if first == 65535:
                continue
            assert not first & 32768, 'multi-start page requires explicit implementation'
            va = cache_base + segoff + p * page + first
            while True:
                word = int.from_bytes(source.read(va, 8), 'little')
                assert word >> 30 & 3 == 0
                found[va] = {'raw': word, 'target': cache_base + (word & 1073741823), 'auth': word >> 63, 'key': word >> 49 & 3, 'diversity': word >> 32 & 65535, 'addrdiv': word >> 48 & 1}
                nxt = word >> 51 & 4095
                if not nxt:
                    break
                va += nxt * 4
    return found

class StrictImage:

    def __init__(self, raw, header_offset, fixups, pac):
        self.raw = raw
        self.fixups = fixups
        self.pac = pac
        self.segments = []
        self.overlay = {}
        self.fixup_bytes = {a + j: a for a in fixups for j in range(8)}
        assert struct.unpack_from('<I', raw, header_offset)[0] == 4277009103
        pos = header_offset + 32
        for _ in range(struct.unpack_from('<I', raw, header_offset + 16)[0]):
            command, size = struct.unpack_from('<II', raw, pos)
            assert size >= 8
            if command == 25:
                name, va, vm, file, filesize = struct.unpack_from('<16sQQQQ', raw, pos + 8)
                assert filesize <= vm and file + filesize <= len(raw)
                self.segments.append((va, vm, file, filesize, name))
            pos += size

    def raw_byte(self, address):
        matches = [s for s in self.segments if s[0] <= address < s[0] + s[1]]
        if len(matches) != 1:
            raise KeyError(('segment', hex(address)))
        va, vm, file, filesize, name = matches[0]
        offset = address - va
        return self.raw[file + offset] if offset < filesize else 0

    def read(self, address, width):
        result = bytearray((self.overlay.get(a, self.raw_byte(a)) for a in range(address, address + width)))
        for field in {self.fixup_bytes[a] for a in range(address, address + width) if a in self.fixup_bytes}:
            record = self.fixups[field]
            if field < address + width and address < field + 8:
                original = bytes((self.raw_byte(a) for a in range(field, field + 8)))
                assert int.from_bytes(original, 'little') == record['raw']
                target = record['target']
                if record['auth']:
                    modifier = field & 281474976710655 | record['diversity'] << 48 if record['addrdiv'] else record['diversity']
                    target = self.pac.sign(target, modifier, ('ia', 'ib', 'da', 'db')[record['key']])
                encoded = target.to_bytes(8, 'little')
                for a in range(max(field, address), min(field + 8, address + width)):
                    if a not in self.overlay:
                        result[a - address] = encoded[a - field]
        return bytes(result)

    def write(self, address, data):
        for a in range(address, address + len(data)):
            self.raw_byte(a)
        self.overlay.update(zip(range(address, address + len(data)), data))
