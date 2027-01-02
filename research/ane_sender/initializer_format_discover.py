"""Locate this formatter policy's static initializer and direct target references."""
import argparse
import json
from pathlib import Path
import struct
from capstone import Cs,CS_ARCH_ARM64
from initializer_got import loader,macho

POLICY=0xFFFFFE000AB51E58

def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fixups=loader(kernel,artifact_root)
    entry=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    inner=macho(raw,entry['file_offset']);cs=Cs(CS_ARCH_ARM64,0)
    section=next(s for s in inner['sections'] if s['va']<=POLICY<POLICY+4<=s['va']+s['size'])
    assert section['zero_fill'] and section['name']=='__common'
    kernel_image=type(image)(raw,entry['file_offset'],fixups,None)
    initial=kernel_image.read(POLICY,4)
    refs=[]
    for s in inner['segments']:
        if not s['protection']&4:continue
        for k,(word,) in enumerate(struct.iter_unpack('<I',raw[s['file_offset']:s['file_offset']+s['file_size']])):
            if word&0x9F000000!=0x90000000:continue
            pc=s['va']+k*4;imm=((word>>5)&0x7FFFF)<<2|((word>>29)&3)
            if imm&(1<<20):imm-=1<<21
            if (pc&~0xFFF)+(imm<<12)!=POLICY&~0xFFF:continue
            data=raw[s['file_offset']+k*4:s['file_offset']+min(s['file_size'],k*4+0x90)]
            decoded=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(data,pc)]
            reg='x'+str(word&31)
            relevant=[w for w in decoded if '['+reg+', #0xe58]' in w[3]]
            if relevant:refs.append(dict(adrp=hex(pc),accesses=relevant,window=decoded))
    report=dict(policy=hex(POLICY),public_symbol='_doprnt_truncates',
        public_source='https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/printf.c#L232',
        definition='boolean_t _doprnt_truncates = FALSE;',section=section,loader_initial_bytes=initial.hex(),
        producer='Mach-O S_ZEROFILL static initialization via existing StrictImage loader',
        direct_page_references=refs,
        direct_stores=[w for r in refs for w in r['accesses'] if w[2].startswith(('st','cas','swp','ldadd','ldset'))],
        scope='direct ADRP page/offset references; aliases are not asserted absent')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='direct_page_references'}))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
