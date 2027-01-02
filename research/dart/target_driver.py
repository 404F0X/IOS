"""21G93 AppleT8110DART target-word discovery and explicit method ABI."""
import argparse
import bisect
import json
from pathlib import Path
import struct
import sys

RESEARCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RESEARCH/'avd'))
from locate import macho, map_va


def save(path, value):
    path.write_text(json.dumps(value, indent=2)+'\n')


def view(kernel, name='com.apple.driver.AppleT8110DART'):
    raw = Path(kernel).read_bytes()
    outer = macho(raw)
    member = next(e for e in outer['entries'] if e['id'] == name)
    parsed = macho(raw, member['file_offset'])
    position = member['file_offset']+32
    fs = None
    for _ in range(struct.unpack_from('<I',raw,member['file_offset']+16)[0]):
        command, size = struct.unpack_from('<II',raw,position)
        if command == 0x26:
            fs = struct.unpack_from('<II',raw,position+8)
        if command == 0x1b:
            import uuid
            parsed['uuid'] = str(uuid.UUID(bytes=raw[position+8:position+24]))
        position += size
    starts = []
    if fs:
        cursor = member['va']
        value = shift = 0
        for byte in raw[fs[0]:sum(fs)]:
            value |= (byte&127)<<shift
            if byte&128:
                shift += 7
                continue
            if not value:
                break
            cursor += value
            starts.append(cursor)
            value = shift = 0
    else:
        # These two stripped filesets omit LC_FUNCTION_STARTS. These are
        # discovery windows only; a selected method needs its own entry proof.
        candidates = set()
        from capstone import Cs, CS_ARCH_ARM64
        decoder = Cs(CS_ARCH_ARM64,0)
        executable = [s for s in parsed['segments'] if s['protection']&4 and s['file_size']]
        for segment in executable:
            candidates.add(segment['va'])
            words = decoder.disasm(raw[segment['file_offset']:segment['file_offset']+segment['file_size']],segment['va'])
            for word in words:
                if word.mnemonic in ('pacibsp','paciasp'):
                    candidates.add(word.address)
                if word.mnemonic == 'bl':
                    target = int(word.op_str.lstrip('#'),16)
                    if any(s['va']<=target<s['va']+s['file_size'] for s in executable):
                        candidates.add(target)
        starts = sorted(candidates)
    return raw, parsed, member, starts


def read(raw, parsed, address, length):
    offset = map_va(parsed,address,length)
    return raw[offset:offset+length]


def discover(kernel, output):
    from capstone import Cs, CS_ARCH_ARM64
    output.mkdir(parents=True,exist_ok=True)
    save(output/'experiment.json',dict(
        hypothesis='the target AppleT8110DART fileset contains separable native register or page-table encoding writers that can be executed against an explicit method ABI',
        expected='identify target field producers and MMIO store instructions, then execute one bounded full function and compare its fields to unchanged pinned m1n1 definitions',
        reject='infer runtime values from compatible strings, manufacture native MMIO values, or import functional RAM into native DMA Bus'))
    reports = []
    decoder = Cs(CS_ARCH_ARM64,0)
    for name in ('com.apple.driver.AppleT8110DART','com.apple.driver.IODARTFamily'):
        raw,parsed,member,starts = view(kernel,name)
        functions = []
        executable = [s for s in parsed['segments'] if s['protection']&4 and s['file_size']]
        for n,a in enumerate(starts):
            segment = next((s for s in executable if s['va']<=a<s['va']+s['file_size']),None)
            if segment is None:
                continue
            z = min(starts[n+1] if n+1<len(starts) else segment['va']+segment['file_size'],segment['va']+segment['file_size'])
            words = [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoder.disasm(read(raw,parsed,a,z-a),a)]
            functions.append(dict(entry=hex(a),end=hex(z),words=words))
        report = dict(member=member,uuid=parsed.get('uuid'),segments=parsed['segments'],function_count=len(functions),functions=functions)
        save(output/(name.rsplit('.',1)[-1]+'.json'),report)
        (output/(name.rsplit('.',1)[-1]+'.asm')).write_text('\n\n'.join('\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n')
        hits = [dict(entry=f['entry'],end=f['end'],hits=[w for w in f['words'] if any(k in w[3] for k in ('#0x1000','#0x1400','#0xc00','#0xe,','#0x24'))]) for f in functions]
        hits = [r for r in hits if r['hits']]
        reports.append(dict(member=member,function_count=len(functions),candidates=hits))
    save(output/'candidates.json',reports)
    print(json.dumps(reports))


def dependencies(kernel, output):
    from capstone import Cs, CS_ARCH_ARM64
    raw,parsed,member,starts = view(kernel,'com.apple.kernel')
    functions = []
    nearby=starts[bisect.bisect_left(starts,0xfffffe000816ec7c):bisect.bisect_left(starts,0xfffffe000816ec7c)+8]
    for requested in (0xfffffe000816e900,0xfffffe000816e970,0xfffffe000816ea9c,
                      0xfffffe000814ba18,0xfffffe000814ba50,0xfffffe000814bbf8,*nearby):
        n = bisect.bisect_right(starts,requested)-1
        a,z = starts[n:n+2]
        words = [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            for i in Cs(CS_ARCH_ARM64,0).disasm(read(raw,parsed,a,z-a),a)]
        functions.append(dict(requested=hex(requested),entry=hex(a),end=hex(z),words=words))
    save(output/'core-dependencies.json',functions)
    (output/'core-dependencies.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n')
    print(json.dumps([dict(entry=f['entry'],end=f['end'],instructions=len(f['words']))for f in functions]))


def operations(kernel,output):
    from types import SimpleNamespace
    sys.path.insert(0,str(RESEARCH.parent))
    from research.kernelcache_image import format8_members
    from capstone import Cs,CS_ARCH_ARM64
    raw,parsed,member,starts=view(kernel,'com.apple.kernel')
    base=0xfffffe0007004000
    fixups=format8_members(SimpleNamespace(data=raw,read=lambda a,n:raw[a-base:a-base+n]))
    rows=[]
    for table in (0xfffffe0007a65b20,0xfffffe0007a65b70):
        for offset in range(0,0x50,8):
            address=table+offset
            f=fixups.get(address)
            value=int.from_bytes(read(raw,parsed,address,8),'little')
            rows.append(dict(table=hex(table),offset=hex(offset),raw=hex(value),fixup=f))
    save(output/'operations-tables.json',rows)
    functions=[]
    for address in sorted({r['fixup']['target'] for r in rows if r['fixup']}):
        if not starts[0]<=address<starts[-1]:continue
        n=bisect.bisect_right(starts,address)-1
        a,z=starts[n:n+2]
        if a!=address:continue
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,0).disasm(read(raw,parsed,a,z-a),a)]
        functions.append(dict(entry=hex(a),end=hex(z),words=words))
    save(output/'operations-functions.json',functions)
    (output/'operations-functions.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n')
    print(json.dumps([dict(table=r['table'],offset=r['offset'],target=hex(r['fixup']['target'])if r['fixup']else None)for r in rows]))


def context_producers(kernel,output):
    from capstone import Cs,CS_ARCH_ARM64
    raw,parsed,member,starts=view(kernel,'com.apple.kernel')
    functions=[]
    for n,a in enumerate(starts[:-1]):
        if not 0xfffffe000816b000<=a<0xfffffe000816e900:continue
        z=starts[n+1]
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,0).disasm(read(raw,parsed,a,z-a),a)]
        functions.append(dict(entry=hex(a),end=hex(z),words=words))
    save(output/'context-producers.json',functions)
    (output/'context-producers.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n')
    print(json.dumps(dict(functions=len(functions),scope='directly preceding shared IOMMU context lifecycle code')))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--phase',choices=('discover','dependencies','operations','context'),default='discover')
    args=vars(p.parse_args())
    selected={'discover':discover,'dependencies':dependencies,'operations':operations,'context':context_producers}[args.pop('phase')]
    selected(**args)
