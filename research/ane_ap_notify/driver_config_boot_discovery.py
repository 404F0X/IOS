"""Narrow target entries used by this new BootArgs/DT input branch."""
import argparse,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_config_boot as m


def discover(kernel,q,output):
    context=m.build(kernel,q,output,True);kc=context['kc'];cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);rows=[];slots=[]
    for offset in (0xb8,0xc0,0xc8,0xd0,0xd8,0xe0,0xe8):
        f=context['fixups'][m.B+0x7b3ed90+offset];slots.append(dict(slot=hex(offset),**f));context['bind'](f['target'])
    context['bind'](m.B+0x815b764)
    candidates=[]
    for pc in range(m.B+0x8580000,m.B+0x8590000,4):
        raw,sec=kc.word(pc)
        if raw and int.from_bytes(raw,'little')&0xffc00000==0x91000000 and (int.from_bytes(raw,'little')>>10)&0xfff==0x6f8:
            fn=kc.function(pc,sec['member']);candidates.append(dict(pc=hex(pc),function=fn))
            context['bind'](int(fn['entry'],16),int(fn['end'],16))
    for fn in context['functions']:
        if any(s['target']==int(fn['entry'],16) for s in slots) or int(fn['entry'],16)==m.B+0x815b764 or any(int(c['function']['entry'],16)==int(fn['entry'],16) for c in candidates):
            rows.extend(fn['words'])
    (output/'DT-producers-discovery.json').write_text(json.dumps(dict(slots=slots,words=rows,OSData_meta_candidates=candidates),indent=2)+'\n')
    (output/'DT-producers-discovery.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in rows)+'\n')
    print(json.dumps(dict(slots=slots,OSData_meta_candidates=candidates),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    discover(**vars(p.parse_args()))
