"""Target zone_init permanent-zone call ABI and actual constructor dependencies."""
import argparse,bisect,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from initializer_got import loader
from initializer_registry_discover import kernel_functions,original
B=0xFFFFFE0000000000

def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fx=loader(kernel,artifact_root);inner,starts=kernel_functions(raw,outer)
    cs=Cs(CS_ARCH_ARM64,0);cs.detail=True;strings=[];refs=[]
    for needle in (b'vm.permanent\0',b'vm.permanent.percpu\0'):
        cursor=raw.find(needle)
        while cursor>=0:
            for s in inner['segments']:
                if s['file_offset']<=cursor<cursor+len(needle)<=s['file_offset']+s['file_size']:
                    strings.append(dict(text=needle[:-1].decode(),address=hex(s['va']+cursor-s['file_offset'])))
            cursor=raw.find(needle,cursor+1)
    addresses={int(s['address'],16) for s in strings}
    for s in inner['segments']:
        if not s['protection']&4:continue
        for k,(w,) in enumerate(struct.iter_unpack('<I',raw[s['file_offset']:s['file_offset']+s['file_size']])):
            if w&0x9F000000!=0x90000000:continue
            pc=s['va']+k*4;imm=((w>>5)&0x7FFFF)<<2|((w>>29)&3)
            if imm&(1<<20):imm-=1<<21
            page=(pc&~0xFFF)+(imm<<12)
            if not any(a&~0xFFF==page for a in addresses):continue
            reg=w&31;p=bisect.bisect_right(starts,pc);a,z=starts[p-1:p+1]
            decoded=list(cs.disasm(original(raw,inner,pc,min(0x60,z-pc)),pc));hit=False
            for i in decoded[1:4]:
                if i.mnemonic=='add' and i.op_str.startswith('x0, x'+str(reg)+', #'):
                    value=page+i.operands[2].imm
                    if value in addresses:hit=True
            if hit:refs.append(dict(entry=hex(a),end=hex(z),call_block=hex(pc),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoded]))
    functions=[]
    for entry in (B+0x808A2F8,):
        p=bisect.bisect_right(starts,entry);a,z=starts[p-1:p+1];assert a==entry
        functions.append(dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]))
    invoke=fx[B+0x79D3C48]['target'];p=bisect.bisect_right(starts,invoke);a,z=starts[p-1:p+1];assert a==invoke
    setup=dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)])
    call=dict(entry=hex(B+0x8731B5C),end=hex(B+0x8731B84),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,B+0x8731B5C,0x28),B+0x8731B5C)])
    report=dict(strings=strings,zone_init_references=refs,functions=functions,publishers=[call],dependencies=[setup],
        block_fixups={hex(k):v for k,v in fx.items() if B+0x79D3C38<=k<B+0x79D3C78},
        lock_producer=dict(pc=hex(B+0x808A4A8),zone_array=hex(B+0xAB60F40),zone1=hex(B+0xAB61000),lock=hex(B+0xAB61080),
            source='accepted VM map_entry_zone 4866b93; reserved-default loop, not independent lock input'))
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'zone-init-calls.asm').write_text('\n\n'.join(' '.join((r['entry'],r['end']))+'\n'+'\n'.join(' '.join(w) for w in r['words']) for r in refs)+'\n')
    (output/'permanent-setup.asm').write_text('\n'.join(' '.join(w) for w in setup['words'])+'\n')
    print(json.dumps(dict(strings=strings,refs=[{k:v for k,v in r.items() if k!='words'} for r in refs],functions=[{k:v for k,v in r.items() if k!='words'} for r in functions])))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
