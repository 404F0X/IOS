"""Extract AP IOSurface -> opcode205 -> firmware AFPP field provenance."""
import argparse
import json
import re
from pathlib import Path
import sys
from capstone import Cs,CS_ARCH_ARM64

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va

def discover(kernel,payload,output):
    kr,fw=kernel.read_bytes(),payload.read_bytes()
    entries=macho(kr)['entries']
    image=macho(kr,next(e['file_offset'] for e in entries if e['id']=='com.apple.driver.AppleH16ANEInterface'))
    surface=macho(kr,next(e['file_offset'] for e in entries if e['id']=='com.apple.iokit.IOSurface'))
    cs=Cs(CS_ARCH_ARM64,0)
    def window(a,z,kind='ap'):
        if kind=='firmware':data=fw[a+0x4000:z+0x4000]
        else:
            off=map_va(surface if kind=='iosurface' else image,a,z-a)
            data=kr[off:off+z-a]
        return dict(entry=hex(a),end=hex(z),component=kind,
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(data,a)])
    rows=[window(a,z,k) for a,z,k in (
        (0xFFFFFE0008F0656C,0xFFFFFE0008F06588,'ap'),
        (0xFFFFFE0008F03F54,0xFFFFFE0008F0410C,'ap'),
        (0xFFFFFE0008F04274,0xFFFFFE0008F042F0,'ap'),
        (0xFFFFFE0008F04698,0xFFFFFE0008F04724,'ap'),
        (0xFFFFFE0008F05C24,0xFFFFFE0008F05D48,'ap'),
        (0xFFFFFE000A182EC4,0xFFFFFE000A182F20,'iosurface'),
        (0x8841C,0x88490,'firmware'),(0x886E4,0x88768,'firmware'),
        (0x3F95C,0x3F97C,'firmware'),(0x89010,0x89048,'firmware'))]
    off=map_va(image,0xFFFFFE00073266C0,8)
    matches=[m.start() for m in re.finditer(b'ANEH',kr)]
    report=dict(windows=rows,descriptor_bytes=48,packet_bytes=56,
        program_header_search=dict(required_magic='ANEH / 0x48454e41 at89010..89020',
            firmware_payload_occurrences=[hex(m.start()) for m in re.finditer(b'ANEH',fw)],
            kernelcache_occurrences=[dict(file_offset=hex(a),prefix=kr[a:a+32].hex()) for a in matches],
            kernelcache_all_occurrences_are_ANEHAL_or_ANEHint_names=all(kr[a:a+6] in (b'ANEHAL',b'ANEHin') for a in matches)),
        provenance=dict(surface_id='AP command +0x18 ->8f0656c W1 ->8f03f54 ->8f03fec ->IOSurface a182ec4',
            descriptor_publication='8f046b0 copies 0x48-byte mapping descriptor; authenticated storage pointer ->8f04720 H11ANEIn+0x230',
            mode='driver+0xe0e9 byte ->AP packet+0x18: zero ->1, nonzero ->3',
            physical='[H11ANEIn+0x230]+0x10 ->AP packet+0x20',
            size='[H11ANEIn+0x230]+0x0 ->AP packet+0x28',
            target_data_literal=dict(address='0xfffffe00073266c0',raw=kr[off:off+8].hex(),
                meaning='KNDF/version1 metadata at mapping descriptor+0x38; not a complete program'),
            firmware='packet+8 copied48B by8841c; consumer884bc loads PA at command+0x28 and size at command+0x30; mapping result ->server+0x5a90;3f970 sets+245'),
        remaining='Actual AP command surface ID, IOSurface backing/map/PA/size and driver mode input are absent. Firmware payload supplies consumer code and format constants, not that imported runtime program.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(windows=len(rows),descriptor_bytes=48,source='external AP IOSurface ID and mapped descriptor',
        firmware_ANEH_headers=len(report['program_header_search']['firmware_payload_occurrences']),
        kernelcache_name_occurrences=len(matches),
        kernelcache_all_matches_are_names=report['program_header_search']['kernelcache_all_occurrences_are_ANEHAL_or_ANEHint_names'])))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
