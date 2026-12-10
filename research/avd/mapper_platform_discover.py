"""Bind the platform mapper property query to target code and archived inputs."""
import argparse
import bisect
import json
from pathlib import Path
import plistlib
import struct
from capstone import Cs, CS_ARCH_ARM64
from general_descriptor_build import image_binding, B
from mapper_policy_discover import kernel_bounds
from locate import macho


def discover(kernel, device_tree, output):
    raw, outer, image, fixups = image_binding(kernel)
    cs = Cs(CS_ARCH_ARM64, 0); cs.detail = True
    strings = {}
    for name in ('IOPlatformMapperPresent', 'iommu-present', 'AppleARMPE'):
        positions = []; cursor = 0
        while (cursor := raw.find(name.encode()+b'\0', cursor)) >= 0:
            for segment in outer['segments']:
                if segment['file_offset'] <= cursor < segment['file_offset']+segment['file_size']:
                    positions.append(segment['va']+cursor-segment['file_offset'])
            cursor += 1
        strings[name] = positions
    wanted = {address: name for name, addresses in strings.items() for address in addresses}
    refs = []
    for segment in outer['segments']:
        if not segment['protection'] & 4: continue
        data = raw[segment['file_offset']:segment['file_offset']+segment['file_size']]
        for n, (word,) in enumerate(struct.iter_unpack('<I', data)):
            pc = segment['va']+4*n
            if word & 0x9F000000 == 0x10000000:  # ADR, not just ADRP
                imm = ((word >> 5) & 0x7FFFF) << 2 | (word >> 29) & 3
                if imm & 0x100000: imm -= 0x200000
                if pc+imm in wanted:
                    refs.append(dict(name=wanted[pc+imm], pc=hex(pc), kind='ADR'))
            if word & 0x9F000000 != 0x90000000: continue
            imm = ((word >> 5) & 0x7FFFF) << 2 | (word >> 29) & 3
            if imm & 0x100000: imm -= 0x200000
            page = (pc & ~4095)+(imm << 12)
            if page not in {a & ~4095 for a in wanted}: continue
            register = word & 31
            for j in range(1, min(13, len(data)//4-n)):
                follow = struct.unpack_from('<I', data, (n+j)*4)[0]
                if follow & 0xFFC00000 == 0x91000000 and (follow >> 5) & 31 == register:
                    address = page+((follow >> 10) & 4095)
                    if address in wanted:
                        refs.append(dict(name=wanted[address], pc=hex(pc), add_pc=hex(pc+4*j),
                            kind='ADRP/ADD', window=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
                            for i in cs.disasm(data[max(0, n*4-24):(n+j)*4+32], pc-24)]))
                if follow & 0xFC000000 == 0x94000000: break
                # Stores do not clobber their Rt; use architectural writes.
                decoded = next(cs.disasm(data[(n+j)*4:(n+j+1)*4],pc+4*j), None)
                if decoded and any(decoded.reg_name(reg) in ('x'+str(register),'w'+str(register))
                                   for reg in decoded.regs_access()[1]): break
    section = next(s for s in outer['segments'] if s['name'] == '__PRELINK_INFO')
    plist = plistlib.loads(raw[section['file_offset']:section['file_offset']+section['file_size']].rstrip(b'\0'))
    bundles = [p for p in plist['_PrelinkInfoDictionary'] if p.get('CFBundleIdentifier') in
        ('com.apple.driver.AppleARMPlatform', 'com.apple.driver.AppleT8132')]
    def property_occurrences(obj, path=''):
        out = []
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key == 'IOPlatformMapperPresent': out.append(path+'/'+key)
                out += property_occurrences(value, path+'/'+key)
        elif isinstance(obj, list):
            for n, value in enumerate(obj): out += property_occurrences(value, path+'/'+str(n))
        return out
    dt = device_tree.read_bytes(); nodes = []
    def parse(offset, path):
        count, children = struct.unpack_from('<II', dt, offset); offset += 8; props = {}
        for _ in range(count):
            key = dt[offset:offset+32].split(b'\0')[0].decode()
            size = struct.unpack_from('<I', dt, offset+32)[0] & 0x7FFFFFFF
            props[key] = dt[offset+36:offset+36+size]; offset = (offset+36+size+3) & ~3
        path += '/'+props.get('name', b'?').rstrip(b'\0').decode()
        if 'IOPlatformMapperPresent' in props or 'iommu-present' in props or path.count('/') == 1:
            nodes.append(dict(path=path, properties={k:v.hex() for k,v in props.items()
                if k in ('name','compatible','IOPlatformMapperPresent','iommu-present')}))
        for _ in range(children): offset = parse(offset, path)
        return offset
    assert parse(0, '') == len(dt)
    _, starts = kernel_bounds(raw, outer)
    def function(a):
        n = bisect.bisect_right(starts, a); entry, end = starts[n-1:n+1]; assert entry == a
        return dict(entry=hex(a), end=hex(end), words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            for i in cs.disasm(bytes(image.raw_byte(a+n) for n in range(end-a)), a)])
    functions = [function(B+x) for x in (0x85FA78C,0x85C191C,0x7FC6820,0x85C0828,0x7FC0A50)]
    arm_vtable = B+0x7B40C90
    assert fixups[arm_vtable+0x118]['target'] == B+0x85FA78C
    base_prefix = fixups[B+0x7B3AD78]['target']
    assert fixups[base_prefix+0x2C0]['target'] == B+0x866E848
    report = dict(strings={k:list(map(hex,v)) for k,v in strings.items()}, name_references=refs,
        file_pointer_references=[dict(address=hex(a),fixup=f) for a,f in fixups.items() if f['target'] in wanted],
        prelink_property_occurrences=property_occurrences(plist),
        platform_personalities={p['CFBundleIdentifier']:p.get('IOKitPersonalities',{}) for p in bundles},
        archived_DT_nodes=nodes, archived_DT=str(device_tree),
        AppleARMPE=dict(meta_getter=hex(B+0x88B4908),metaclass=hex(B+0xAC85D28),
            instance_vtable=hex(arm_vtable),getProperty_slot=hex(arm_vtable+0x118),
            getProperty_fixup=fixups[arm_vtable+0x118],start=hex(B+0x88B4A8C),
            super_start_call=hex(B+0x88B4C44),super_vtable_GOT=hex(B+0x7B3AD78),
            super_start_slot=hex(base_prefix+0x2C0),super_start_fixup=fixups[base_prefix+0x2C0]),
        super_start_call_words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in
            cs.disasm(bytes(image.raw_byte(B+0x88B4C24+n) for n in range(0x24)),B+0x88B4C24)],
        source_bindings=dict(char_key_getter='IORegistryEntry.cpp:836',
            symbol_key_getter='IORegistryEntry.cpp:732',property_table='IORegistryEntry.cpp:2614',
            symbol_intern='OSSymbol.cpp:438..451',symbol_pool='OSSymbol.cpp:199..222',
            platform_key_consumer='IOPlatformExpert.cpp:157',
            scan='exact NUL string locations, ADR and up-to-12-instruction ADRP/ADD materializations, format8 pointers, complete Prelink dictionaries and complete DT property names'),
        lifecycle=dict(query=hex(B+0x866E8F0),char_getter=hex(B+0x85FA78C),
            withCString=hex(B+0x85C191C),findSymbol=hex(B+0x85C0828),symbol_pool=hex(B+0xABF7878),
            registry_property_table='IORegistryEntry instance+0x20, read at 85fa910 after key intern + property lock',
            producer='runtime IORegistryEntry property table; named setter or static property entry not found in the bounded target materialization scan',
            native_policy='unknown; no equivalence between arm-io iommu-present and platform expert key is bound'),
        functions=functions)
    output.mkdir(parents=True, exist_ok=True)
    (output/'source.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join(f['entry']+'..'+f['end']+'\n'+
        '\n'.join(' '.join(w) for w in f['words']) for f in functions)+'\n')
    print(json.dumps(dict(name_references=[{k:v for k,v in r.items() if k!='window'} for r in refs],
        prelink_property_occurrences=report['prelink_property_occurrences'],DT_nodes=nodes)))
    return report


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','device-tree','output'): p.add_argument('--'+key,type=Path,required=True)
    discover(**vars(p.parse_args()))
