"""Lift complete target functions for the own-ANE platform/topology prelude."""
import argparse
import ast
import bisect
import json
from pathlib import Path
import struct
import subprocess
import sys
import textwrap
from types import SimpleNamespace
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from initializer_got import macho

B = 0xfffffe0000000000


def build(kernel, artifact_root, output, entries):
    output.mkdir(parents=True, exist_ok=True)
    raw = kernel.read_bytes()
    outer = macho(raw)
    inner_offset = next(r['file_offset'] for r in outer['entries'] if r['id']=='com.apple.kernel')
    inner = macho(raw, inner_offset)
    def read(va, size):
        segment = next(s for s in inner['segments']+outer['segments'] if s['va'] <= va and va+size <= s['va']+s['file_size'])
        offset = segment['file_offset']+va-segment['va']
        return raw[offset:offset+size]
    cursor = inner_offset+32
    for _ in range(struct.unpack_from('<I', raw, inner_offset+16)[0]):
        cmd, size = struct.unpack_from('<II', raw, cursor)
        if cmd == 0x26:
            offset, count = struct.unpack_from('<II', raw, cursor+8)
            functions_blob = raw[offset:offset+count]
        cursor += size
    current = next(s['va'] for s in inner['segments'] if s['file_offset']==inner_offset)
    starts, value, shift = [], 0, 0
    for byte in functions_blob:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
        else:
            if not value: break
            current += value
            starts.append(current)
            value = shift = 0
    legacy = artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    pure = artifact_root/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    source = pure.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)],
                           type_ignores=[]), str(pure), 'exec'), ns)
    source = (legacy/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n,ast.For)
                and isinstance(n.target,ast.Name) and n.target.id=='i'
                and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
    loop_source = textwrap.dedent(ast.get_source_segment(source,loop))
    loop_source = loop_source.replace('assert not i.writeback','pass # private writeback handling below')
    translate = compile(loop_source, str(legacy/'build.py')+':loop','exec')
    cs = Cs(CS_ARCH_ARM64,CS_MODE_ARM); cs.detail=True
    context = dict(globals(), ns=ns, raw=raw, emitted=set(), calls=set(), cases=[], unsupported=[])
    functions = [];handled=set()
    pending = list(entries)
    for requested in pending:
        if requested==B+0xa8c8cc4:
            # __TEXT_BOOT_EXEC has no member LC_FUNCTION_STARTS. This complete
            # trampoline ends at its real RETAB, immediately before zero pad.
            entry,end=requested,B+0xa8c8cf8
        else:
            entry=starts[bisect.bisect_right(starts,requested)-1]
            assert entry<=requested, hex(requested)
            end = starts[bisect.bisect_right(starts, entry)]
        data = read(entry,end-entry)
        decoded=[]
        for offset in range(0,len(data),4):
            va=entry+offset;word=data[offset:offset+4]
            ins=next(cs.disasm(word,va),None)
            if ins is None:
                assert (va,word.hex())==(B+0xa8c8cdc,'20142000'),(hex(va),word.hex())
                ins=SimpleNamespace(address=va,bytes=word,mnemonic='genter',op_str='#0x1420',operands=[],writeback=False)
            decoded.append(ins)
        assert len(decoded)*4==len(data)
        context.update(decoded=decoded, off=0, va=entry, raw=data, words=[])
        exec(translate,context)
        for ins in decoded:
            if ins.mnemonic=='genter':
                prefix=f'case {ins.address:#x}ULL:'
                index=next(i for i,line in enumerate(context['cases'])if line.startswith(prefix))
                context['cases'][index]=prefix+' (void)archop(s,0x00201420U,0,0);stop(s,3,0x00201420U);'
                handled.add(hex(ins.address))
            if ins.mnemonic=='sxtb':
                prefix=f'case {ins.address:#x}ULL:'
                index=next(i for i,line in enumerate(context['cases'])if line.startswith(prefix))
                code=ns['target'](ins.reg_name(ins.operands[0].reg),f'(int64_t)(int8_t)({ns["val"](ins,ins.operands[1])})')
                context['cases'][index]=prefix+' {'+code+'break;}'
                handled.add(hex(ins.address))
            if ins.mnemonic in ('ldrsb','ldrsh') and ins.writeback:
                base=ins.reg_name(ins.operands[1].mem.base)
                width=1 if ins.mnemonic=='ldrsb' else 2
                code='a='+ns['addr'](ins,ins.operands[1])+';'
                code+=ns['target'](ins.reg_name(ins.operands[0].reg),f'(int64_t)(int{width*8}_t)load(s,a,{width})')
                value=ns['reg'](base)+'+'+ns['val'](ins,ins.operands[-1]) if ins.operands[-1].type==ARM64_OP_IMM else 'a'
                code+=ns['target'](base,value)
                prefix=f'case {ins.address:#x}ULL:'
                index=next(i for i,line in enumerate(context['cases'])if line.startswith(prefix))
                context['cases'][index]=prefix+' {'+code+'break;}'
        functions.append(dict(entry=hex(entry),requested_entry=hex(requested),end=hex(end),words=context['words']))
        # Complete DT/argument-parser callees, rather than host property stubs.
        # The platform identify call stays in its retained parent Frame.
        for ins in decoded:
            if ins.mnemonic in ('b','bl') and ins.operands[0].type==ARM64_OP_IMM:
                dest=ins.operands[0].imm & ((1<<64)-1)
                if B+0x8700000 <= dest < B+0x87021cc and dest in starts and dest not in pending:
                    pending.append(dest)
    remaining=[]
    for pc,word,why in context['unsupported']:
        if pc in handled:continue
        if (pc,word)==('0xfffffe000815b85c','e0e7076f'):
            prefix=f'case {int(pc,16):#x}ULL:'
            index=next(i for i,line in enumerate(context['cases'])if line.startswith(prefix))
            context['cases'][index]=prefix+' memset(s->q[0],255,16);break;'
        elif (pc,word)==('0xfffffe00087019bc','601f0013'):
            prefix=f'case {int(pc,16):#x}ULL:'
            index=next(i for i,line in enumerate(context['cases'])if line.startswith(prefix))
            context['cases'][index]=prefix+' s->x[0]=(uint32_t)(int32_t)(int8_t)s->x[27];break;'
        else:remaining.append([pc,word,why])
    context['unsupported']=remaining
    (output/'source-receipt.json').write_text(json.dumps(dict(functions=functions,unsupported=context['unsupported']),indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n')
    (output/'lifted.inc').write_text('\n'.join(context['cases'])+'\n')
    (output/'map.h').write_bytes((legacy/'map.h').read_bytes())
    machine = (legacy/'map.c').read_text().replace('if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;','')
    (output/'map.c').write_text(machine)
    subprocess.run(['cc','-shared','-fPIC','-O1','-o',str(output/'map.so'),str(output/'map.c')],check=True)
    print(json.dumps(dict(functions=len(functions),words=len(context['cases']),unsupported=context['unsupported'],output=str(output))))


if __name__ == '__main__':
    p=argparse.ArgumentParser()
    for name in ('kernel','artifact-root','output'):p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--entry',dest='entries',type=lambda x:int(x,0),action='append',required=True)
    build(**vars(p.parse_args()))
