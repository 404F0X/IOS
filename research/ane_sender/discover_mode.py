"""Original-word provenance of the driver+e0e9 initializer default."""
import argparse
import json
from pathlib import Path
import sys
from capstone import Cs,CS_ARCH_ARM64
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va

def discover(kernel,output):
    raw=kernel.read_bytes()
    e=next(e for e in macho(raw)['entries'] if e['id']=='com.apple.driver.AppleH16ANEInterface')
    image=macho(raw,e['file_offset'])
    cs=Cs(CS_ARCH_ARM64,0)
    windows=[]
    for a,z in ((0xFFFFFE0008EB1308,0xFFFFFE0008EB135C),
                (0xFFFFFE0008EB13EC,0xFFFFFE0008EB13F0),
                (0xFFFFFE0008EB1868,0xFFFFFE0008EB18B4),
                (0xFFFFFE0008EB3144,0xFFFFFE0008EB3170),
                (0xFFFFFE0008EDECAC,0xFFFFFE0008EDECF4),
                (0xFFFFFE0008F05C3C,0xFFFFFE0008F05C48),
                (0xFFFFFE0008F05C7C,0xFFFFFE0008F05C80),
                (0xFFFFFE0008F05CB4,0xFFFFFE0008F05CD8)):
        off=map_va(image,a,z-a)
        windows.append(dict(entry=hex(a),end=hex(z),file_offset=hex(off),
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(raw[off:off+z-a],a)]))
    report=dict(component=e['id'],kernel=str(kernel),windows=windows,
        initializer='8eb3164 BL8eb1308;8eb1348/134c X21=driver+e0a8;8eb13ec W20=1;8eb1880 STRH atX21+40',
        fields={'driver+e0e8':1,'driver+e0e9':0},
        consumer='AP5cb4 reads driver+e0e9; mode0 ->packet+18=1; mapped-surface PA next at5cc8',
        exported_state='8edeccc/ecd0 also copies this byte to exported result+9',
        scope='target initializer default; full AP init/start/PAC and imported IOSurface remain upstream dependencies')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(windows=len(windows),store='0xfffffe0008eb1880',mode_default=0)))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
