"""Locate real IOMapper::gSystem publishers and their target callers."""
import argparse
import bisect
import json
from pathlib import Path
import struct
from capstone import Cs,CS_ARCH_ARM64
from capstone.arm64 import ARM64_OP_REG,ARM64_OP_IMM,ARM64_OP_MEM
from general_descriptor_build import image_binding,B
from locate import macho

SYSTEM=B+0xAB3F2C0


def kernel_bounds(raw,outer):
    entry=next(e for e in outer['entries']if e['id']=='com.apple.kernel')
    inner=macho(raw,entry['file_offset']);pos=entry['file_offset']+32;fs=None
    for _ in range(struct.unpack_from('<I',raw,entry['file_offset']+16)[0]):
        cmd,size=struct.unpack_from('<II',raw,pos)
        if cmd==0x26:fs=struct.unpack_from('<II',raw,pos+8)
        pos+=size
    assert fs
    cursor=next(s['va']for s in inner['segments']if s['file_offset']==entry['file_offset'])
    starts=[];value=shift=0
    for byte in raw[fs[0]:sum(fs)]:
        value|=(byte&127)<<shift
        if byte&128:shift+=7;continue
        if not value:break
        cursor+=value;starts.append(cursor);value=shift=0
    return inner,starts


def discover(kernel,output):
    raw,outer,image,fixups=image_binding(kernel);inner,starts=kernel_bounds(raw,outer)
    cs=Cs(CS_ARCH_ARM64,0);cs.detail=True
    executable=[s for s in inner['segments']if s['protection']&4]
    refs=[];writers=set()
    def bound(pc):
        n=bisect.bisect_right(starts,pc);return starts[n-1],starts[n]
    def words(a,z):
        return [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in cs.disasm(bytes(image.raw_byte(a+n)for n in range(z-a)),a)]
    for segment in executable:
        data=raw[segment['file_offset']:segment['file_offset']+segment['file_size']]
        for n,(word,)in enumerate(struct.iter_unpack('<I',data)):
            if word&0x9F000000!=0x90000000:continue
            pc=segment['va']+n*4;imm=((word>>5)&0x7FFFF)<<2|((word>>29)&3)
            if imm&(1<<20):imm-=1<<21
            if (pc&~0xFFF)+(imm<<12)!=SYSTEM&~0xFFF:continue
            reg='x'+str(word&31);known={reg:SYSTEM&~0xfff}
            end=bound(pc)[1]
            instructions=list(cs.disasm(data[n*4:n*4+min(0x300,end-pc)],pc))
            for instruction in instructions[1:]:
                hit=False
                for operand in instruction.operands:
                    if operand.type!=ARM64_OP_MEM:continue
                    base=instruction.reg_name(operand.mem.base)
                    if base in known and not operand.mem.index and known[base]+operand.mem.disp==SYSTEM:
                        hit=True
                if hit:
                    a,z=bound(instruction.address)
                    row=dict(pc=hex(instruction.address),entry=hex(a),end=hex(z),
                        word=instruction.bytes.hex(),mnemonic=instruction.mnemonic,operands=instruction.op_str)
                    refs.append(row)
                    if instruction.mnemonic.startswith('str'):writers.add((a,z))
                assignment=None
                operands=instruction.operands
                if instruction.mnemonic=='add'and len(operands)==3 and operands[2].type==ARM64_OP_IMM:
                    source_reg=instruction.reg_name(operands[1].reg)
                    if source_reg in known:
                        assignment=(instruction.reg_name(operands[0].reg),known[source_reg]+(operands[2].imm<<operands[2].shift.value))
                for written in instruction.regs_access()[1]:known.pop(instruction.reg_name(written).replace('w','x',1),None)
                if assignment:known[assignment[0]]=assignment[1]
                if instruction.mnemonic.startswith('bl'):
                    for k in range(19):known.pop('x'+str(k),None)
                if not known:break
    functions=[dict(entry=hex(a),end=hex(z),words=words(a,z))for a,z in sorted(writers)]
    entries={a for a,z in writers};callers=[]
    for segment in executable:
        data=raw[segment['file_offset']:segment['file_offset']+segment['file_size']]
        for n,(word,)in enumerate(struct.iter_unpack('<I',data)):
            if word&0xFC000000!=0x94000000:continue
            pc=segment['va']+n*4;delta=word&0x3FFFFFF
            if delta&(1<<25):delta-=1<<26
            target=pc+(delta<<2)
            if target not in entries:continue
            a,z=bound(pc)
            callers.append(dict(pc=hex(pc),target=hex(target),entry=hex(a),end=hex(z),
                window=words(max(a,pc-0x80),min(z,pc+0x30))))
    output.mkdir(parents=True,exist_ok=True)
    string_address=B+0x70A67BF
    property_name=bytes(image.raw_byte(string_address+n)for n in range(64)).split(b'\0')[0].decode()
    report=dict(system=hex(SYSTEM),references=refs,publishers=functions,callers=callers,
        native_policy_property=dict(address=hex(string_address),name=property_name),
        identities={'0xfffffe0008658950':'IOMapper::setMapperRequired(bool)',
                    '0xfffffe00086580d0':'IOMapper::start(IOService*)',
                    '0xfffffe000866e848':'IOPlatformExpert::start(IOService*)'},
        start_vtable_references=[dict(address=hex(a),fixup=r)for a,r in fixups.items()if r['target']==B+0x86580D0],
        caller_policy_conversion=words(B+0x866E920,B+0x866E92C),
        native_policy_status='unknown: runtime IOPlatformExpert property after boot-argument removal required',
        public_source='IOMapper.cpp:63,119,142..152',
        cached_gIOSystemMapper_is_separate=hex(B+0xABF7E98))
    (output/'source.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join(f['entry']+'..'+f['end']+'\n'+
        '\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n\nCALLERS\n'+
        '\n\n'.join(c['entry']+'\n'+'\n'.join(' '.join(w)for w in c['window'])for c in callers)+'\n')
    print(json.dumps(dict(publishers=[dict(entry=f['entry'],end=f['end'],words=len(f['words']))for f in functions],
        callers=[{k:v for k,v in c.items()if k!='window'}for c in callers])))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','output'):p.add_argument('--'+n,type=Path,required=True)
    discover(**vars(p.parse_args()))
