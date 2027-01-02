"""Direct target publisher/call provenance for gIODTPlane; bounded LC functions."""
import argparse
import bisect
import json
from pathlib import Path
import struct
from capstone import Cs,CS_ARCH_ARM64
from initializer_got import loader,macho

SLOT=0xFFFFFE000ABA4208

def kernel_functions(raw,outer):
    entry=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    inner=macho(raw,entry['file_offset']);pos=entry['file_offset']+32;fs=None
    for _ in range(struct.unpack_from('<I',raw,entry['file_offset']+16)[0]):
        cmd,size=struct.unpack_from('<II',raw,pos)
        if cmd==0x26:fs=struct.unpack_from('<II',raw,pos+8)
        pos+=size
    assert fs
    cursor=next(s['va'] for s in inner['segments'] if s['file_offset']==entry['file_offset'])
    starts=[];value=shift=0
    for b in raw[fs[0]:sum(fs)]:
        value|=(b&127)<<shift
        if b&128:shift+=7;continue
        if not value:break
        cursor+=value;starts.append(cursor);value=shift=0
    return inner,starts

def original(raw,inner,a,n):
    s=next(s for s in inner['segments'] if s['va']<=a and a+n<=s['va']+s['file_size'])
    off=s['file_offset']+a-s['va'];return raw[off:off+n]

def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fixups=loader(kernel,artifact_root)
    inner,starts=kernel_functions(raw,outer);cs=Cs(CS_ARCH_ARM64,0);cs.detail=True
    refs=[]
    for s in inner['segments']:
        if not s['protection']&4:continue
        for k,(w,) in enumerate(struct.iter_unpack('<I',raw[s['file_offset']:s['file_offset']+s['file_size']])):
            if w&0x9F000000!=0x90000000:continue
            pc=s['va']+k*4;imm=((w>>5)&0x7FFFF)<<2|((w>>29)&3)
            if imm&(1<<20):imm-=1<<21
            if (pc&~0xFFF)+(imm<<12)!=SLOT&~0xFFF:continue
            data=original(raw,inner,pc,min(0x100,s['va']+s['file_size']-pc))
            decoded=list(cs.disasm(data,pc))
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoded]
            reg='x'+str(w&31)
            live=True;hit=[]
            for n,i in enumerate(decoded):
                if live and '['+reg+', #0x208]' in i.op_str:
                    hit.append(words[n])
                if n and reg in [i.reg_name(r).replace('w','x',1) for r in i.regs_access()[1]]:live=False
                if i.mnemonic.startswith('bl') and (w&31)<19:live=False
            if not hit:continue
            p=bisect.bisect_right(starts,pc);a,z=starts[p-1:p+1]
            refs.append(dict(adrp=hex(pc),entry=hex(a),end=hex(z),accesses=hit,window=words))
    writers={int(r['entry'],16):int(r['end'],16) for r in refs if any(w[2].startswith('str') for w in r['accesses'])}
    funcs=[]
    for a,z in writers.items():
        funcs.append(dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]))
    dependencies=[]
    for entry in (0xFFFFFE00085FDD6C,0xFFFFFE00085F53B8,0xFFFFFE00085C191C,0xFFFFFE00085C0828):
        p=bisect.bisect_right(starts,entry);a,z=starts[p-1:p+1];assert a==entry
        dependencies.append(dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]))
    report=dict(slot=hex(SLOT),type='const IORegistryPlane * gIODTPlane',
        public_source='xnu10063.141.1 iokit/Kernel/IODeviceTreeSupport.cpp:132; IODeviceTreeAlloc -> IORegistryEntry::makePlane(kIODeviceTreePlane)',
        references=refs,publishers=funcs,dependencies=dependencies)
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'publishers.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in funcs)+'\n')
    (output/'dependencies.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in dependencies)+'\n')
    print(json.dumps(dict(slot=hex(SLOT),publishers=[{k:v for k,v in f.items() if k!='words'} for f in funcs])))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
