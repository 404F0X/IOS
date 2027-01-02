"""Bounded target references to the actual OSSymbolPool storage page."""
import argparse,bisect,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from capstone.arm64 import ARM64_OP_IMM,ARM64_OP_MEM,ARM64_OP_REG
from initializer_got import loader,macho,RejectImagePAC
from initializer_registry_discover import kernel_functions,original
B=0xFFFFFE0000000000
POOL=B+0xABF7878
HASH=POOL+0x10

def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fx=loader(kernel,artifact_root)
    inner,starts=kernel_functions(raw,outer);cs=Cs(CS_ARCH_ARM64,0);cs.detail=True
    refs=[];funcs={}
    for s in inner['segments']:
        if not s['protection']&4:continue
        for k,(w,) in enumerate(struct.iter_unpack('<I',raw[s['file_offset']:s['file_offset']+s['file_size']])):
            if w&0x9F000000!=0x90000000:continue
            pc=s['va']+k*4;imm=((w>>5)&0x7FFFF)<<2|((w>>29)&3)
            if imm&(1<<20):imm-=1<<21
            if (pc&~0xFFF)+(imm<<12)!=POOL&~0xFFF:continue
            p=bisect.bisect_right(starts,pc);a,z=starts[p-1:p+1]
            decoded=list(cs.disasm(original(raw,inner,pc,min(z-pc,0x100)),pc));known={};hits=[]
            def reg(r):return cs.reg_name(r).replace('w','x',1)
            for i in decoded:
                values={};ops=i.operands
                for op in ops:
                    if op.type==ARM64_OP_MEM and reg(op.mem.base) in known:
                        address=known[reg(op.mem.base)]+op.mem.disp
                        if POOL<=address<POOL+0x50:hits.append(hex(i.address))
                if i.mnemonic=='adrp':values[reg(ops[0].reg)]=ops[1].imm&((1<<64)-1)
                if i.mnemonic=='add' and len(ops)==3 and ops[1].type==ARM64_OP_REG and ops[2].type==ARM64_OP_IMM and reg(ops[1].reg) in known:
                    value=known[reg(ops[1].reg)]+(ops[2].imm<<ops[2].shift.value)
                    values[reg(ops[0].reg)]=value
                    if POOL<=value<POOL+0x50:hits.append(hex(i.address))
                for r in i.regs_access()[1]:known.pop(reg(r),None)
                if i.mnemonic.startswith('bl'):
                    for r in range(19):known.pop('x'+str(r),None)
                known.update(values)
            if not hits:continue
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoded]
            refs.append(dict(adrp=hex(pc),entry=hex(a),end=hex(z),hits=sorted(set(hits)),words=words))
            funcs[a]=z
    functions=[dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]) for a,z in sorted(funcs.items())]
    output.mkdir(parents=True,exist_ok=True)
    dependencies=[]
    for entry in (B+0x857D86C,B+0x80903BC,B+0x8026C54,B+0x80275FC,B+0x8027108,B+0x80271B4,B+0x872D778,B+0x872F704,B+0x8497B1C,B+0x8085140):
        p=bisect.bisect_right(starts,entry);a,z=starts[p-1:p+1];assert a==entry
        dependencies.append(dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]))
    report=dict(pool=hex(POOL),hash=hex(HASH),references=refs,functions=functions,
        publishers=[f for f in functions if int(f['entry'],16)==B+0x85C0394],dependencies=dependencies)
    ke=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    ki=type(image)(raw,ke['file_offset'],fx,RejectImagePAC())
    report['metaclass_expansion_typed_site']=dict(address=hex(B+0x7AE47A0),image_bytes=ki.read(B+0x7AE47A0,56).hex(),
        fixups={hex(k):v for k,v in fx.items() if B+0x7AE47A0<=k<B+0x7AE47D8})
    p=bisect.bisect_right(starts,B+0x872D778);a,z=starts[p-1:p+1]
    report['allocation_bootstrap']=dict(entry=hex(a),end=hex(z),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)])
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'references.asm').write_text('\n\n'.join(f['entry']+'..'+f['end']+'\n'+'\n'.join(' '.join(w) for w in f['words']) for f in functions)+'\n')
    (output/'dependencies.asm').write_text('\n\n'.join(f['entry']+'..'+f['end']+'\n'+'\n'.join(' '.join(w) for w in f['words']) for f in dependencies)+'\n')
    (output/'allocation-bootstrap.asm').write_text('\n'.join(' '.join(w) for w in report['allocation_bootstrap']['words'])+'\n')
    print(json.dumps(dict(publishers=[dict(entry=f['entry'],end=f['end'],words=len(f['words'])) for f in report['publishers']],dependencies=[dict(entry=f['entry'],end=f['end'],words=len(f['words'])) for f in dependencies])))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
