"""Bounded source/call-site evidence for UPL completion production."""
import json
import pathlib
import struct
import sys
import tarfile
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'vm_upl_target'))
from inputs import B, OUT, raw, segments, bounds, read
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

archive = OUT / 'xnu-10063.141.1.tar.gz'
matches = []
with tarfile.open(archive) as tar:
    for member in tar:
        if not member.isfile() or not member.name.endswith(('.c', '.cpp', '.h')):
            continue
        data = tar.extractfile(member).read()
        if b'upl_set_iodone' in data or b'upl_io_completion' in data or b'swp_upl_ctx' in data:
            path = pathlib.Path(*pathlib.PurePosixPath(member.name).parts[1:])
            output = OUT / 'public' / path
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)
            for line, text in enumerate(data.decode(errors='replace').splitlines(), 1):
                if 'upl_set_iodone' in text or 'upl_io_completion' in text or 'swp_upl_ctx' in text:
                    matches.append(dict(path=str(path), line=line, text=text))
(OUT / 'public-matches.json').write_text(json.dumps(matches, indent=2))
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
literal = b'vm_map_create_upl failed with %d'
string_offset = raw.index(literal)
string_va = next(va + string_offset - off for _, va, vm, off, size in segments
                 if off <= string_offset < off + size)
string_xrefs = []
targets = {B + 0x8729b98: [], B + 0x80f9834: [], B + 0x8500bd0: []}
for name, va, vm, off, size in segments:
    if name.rstrip(b'\0') not in (b'__TEXT_EXEC', b'__PRELINK_TEXT'):
        continue
    for index, (word,) in enumerate(struct.iter_unpack('<I', raw[off:off + size - size % 4])):
        pc = va + index * 4
        if word & 0x9f000000 == 0x90000000:
            imm = ((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3)
            if imm & 0x100000:
                imm -= 0x200000
            if (pc & ~4095) + (imm << 12) == string_va & ~4095:
                string_xrefs.append(pc)
        if word >> 26 not in (0x25, 0x05):
            continue
        imm = word & 0x3ffffff
        if imm & 0x2000000:
            imm -= 0x4000000
        destination = pc + imm * 4
        if destination in targets:
            targets[destination].append(hex(pc))
spans = {bounds(B + 0x8729b98), bounds(B + 0x80f9834)}
spans.update(bounds(pc) for pc in string_xrefs)
for target,calls in targets.items():
    for call in calls:
        spans.add((int(call,16)-40,int(call,16)+16) if target==B+0x8500bd0 else bounds(int(call, 16)))
records = []
for lo, hi in sorted(spans):
    records.append(dict(entry=hex(lo), end=hex(hi), words=[
        [hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
        for i in cs.disasm(read(lo, hi-lo), lo)]))
(OUT/'producer-evidence.json').write_text(json.dumps(dict(literal=literal.decode(), string=hex(string_va), string_page_xrefs=[hex(p) for p in string_xrefs], calls={hex(k): v for k,v in targets.items()}, functions=records), indent=2))
(OUT/'producer-evidence.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in records))
print(json.dumps(dict(public_matches=len(matches), calls={hex(k): v for k,v in targets.items()}, evidence_spans=len(records)), indent=2))
