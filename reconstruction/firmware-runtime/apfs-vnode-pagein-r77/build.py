"""Target-word bound lift. No imported legacy module top-level code is executed."""
import ast
import bisect
import hashlib
import json
import pathlib
import struct
import re
import subprocess
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

D = pathlib.Path(__file__).resolve().parent
P = D.parents[2]
T = P / 'vm-vfs-upl/evidence/target'
B = 0xfffffe0000000000

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    inputs = [pathlib.Path(__file__), T/'kernelcache.macho',
              T/'r40-upl-fault-return/lift.py', T/'r40-upl-fault-return/map.c',
              T/'r40-upl-fault-return/map.h', T/'r40-upl-fault-return/lifted.inc',
              T/'r27-final-release/target-spans-a2.json']
    parents=[D.parent/n/'source-receipt.json' for n in ('vnode-opvector-r74-a2','vnode-lifecycle-r76-a2','vnode-pagein-r73-a2')]
    inputs.extend(parents)
    inputs.append(D.parent/'vnode-lifecycle-r76-a2/qemu-v9.2.0-translate-a64.c')
    inputs.append(D/'qemu-v9.2.0-pauth_helper.c')
    before = {str(p): digest(p) for p in inputs}
    (D/'build-before.json').write_text(json.dumps(before, indent=2))
    raw = inputs[1].read_bytes()
    assert digest(inputs[1]) == '6785c2b84d7a3ac536121f90376c5da57e625bf1af9ae3f83bcae7356f52b854'
    o = 0x8020
    segments = []
    for _ in range(struct.unpack_from('<I', raw, 0x8010)[0]):
        cmd, size = struct.unpack_from('<II', raw, o)
        if cmd == 0x19:
            segments.append(struct.unpack_from('<16sQQQQ', raw, o+8))
        if cmd == 0x26:
            fs = struct.unpack_from('<II', raw, o+8)
        o += size
    cur = next(s[1] for s in segments if s[3] == 0x8000)
    starts, value, shift = [], 0, 0
    for byte in raw[fs[0]:sum(fs)]:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
            continue
        if not value:
            break
        cur += value
        starts.append(cur)
        value = shift = 0
    # Reuse only the established pure translator definitions and their explicit
    # import dependencies. Never run legacy fixture discovery or output writes.
    pure_source=inputs[2].read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    tree = ast.parse(pure_source)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    ns = dict(globals())
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(inputs[2]), 'exec'), ns)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    # APFS executable bytes are outside embedded com.apple.kernel segments.
    # Outer target segments supply their actual VA/file mapping.
    outer=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        cmd,size=struct.unpack_from('<II',raw,outer)
        if cmd==0x19:segments.append(struct.unpack_from('<16sQQQQ',raw,outer+8))
        outer+=size
    entries = [0x84fc60c, 0x81a8edc, 0x81a8f78, 0x8090af4,
               0x80ffd54, 0x80f96a8, 0x84af634, 0x84af4fc, 0x8100e80,
               0x802ca00, 0x819e554, 0x819e1b4, 0x819f2d8, 0x84179d4, 0x80f9ab0,0x7fc0c80,0x8198188,0x8085140,0x81d0154,0x8125fcc,0x7fc68c0]
    # Finite accepted provider instruction coverage, redecoded from this raw
    # payload rather than copying executable output or installing host stubs.
    provider_pcs={int(x,16) for x in re.findall(r'case (0x[0-9a-f]+)ULL:',inputs[5].read_text())}
    frozen=json.loads(inputs[6].read_text())
    for key,word in frozen.items():
        va=int(key,16)
        seg=next(s for s in segments if s[1]<=va< s[1]+s[4])
        off=seg[3]+va-seg[1]
        assert raw[off:off+4].hex()==word
        provider_pcs.add(va)
    # Include only provider functions reached by direct edges from this target
    # closure, and only when accepted coverage contains their entry.
    seen_entries={B+v for v in entries}
    for entry in entries:
        va=B+entry;end=starts[bisect.bisect_right(starts,va)]
        seg=next(s for s in segments if s[1]<=va and end<=s[1]+s[4])
        off=seg[3]+va-seg[1]
        for i in cs.disasm(raw[off:off+end-va],va):
            if i.mnemonic in ('b','bl') and i.operands[0].type==ARM64_OP_IMM:
                dest=i.operands[0].imm&((1<<64)-1)
                if dest in provider_pcs and dest in starts and dest not in seen_entries:
                    seen_entries.add(dest);entries.append(dest-B)
    entries.extend((0x81983a8,0xa714c0c))
    entries.extend((0x7fc0a50,0x8126370,0x802f57c,0x7fc6820,0x7fc6950,0x8198bb0,0x8475ff8,0x8475e48,0x802dc10,0x802e72c,0x87303b4,0x873043c,0x8189944,0x8090af4,0x81a4c3c,0x81d1cc0))
    parent_words={};ranges={}
    for path in parents:
        for fn in json.loads(path.read_text())['functions']:
            for word in fn['words']:
                pc=int(word[0],16)
                assert pc not in parent_words or parent_words[pc]==word[1]
                parent_words[pc]=word[1]
            if fn['words']:
                first=int(fn['words'][0][0],16);last=int(fn['words'][-1][0],16)+4
                ranges[first]=max(ranges.get(first,0),last)
    assert len(parent_words)==17703,len(parent_words)
    entries.extend(a-B for a in ranges)
    entries.extend((0xa7425cc,0xa73cf88,0xa7ac278,0xa816bc0,0x802e900,0xa7451a0,0x81d0fb0,0x81cff4c,0x81d10b0,0xa7e4fcc,0xa73cec0,0x818fcf4,0x818fd1c,0x818df98,0xa739908,0xa738670,0xa738704,0xa734674))
    # Explicit raw code windows, not inferred APFS function boundaries.
    # APFS fileset has no LC_FUNCTION_STARTS. Uncovered successors stop.
    for entry in entries:
        if B+entry not in starts and B+entry not in ranges:
            ranges[B+entry]=B+entry+0x400
    ranges[B+0xa7425cc]=B+0xa7425f4
    ranges[B+0xa7429bc]=B+0xa742e50
    # Full bounded pagein implementation window through its final error paths;
    # next observed PACIBSP is d14. This remains a raw window, not LC metadata.
    ranges[B+0xa7451a0]=B+0xa745d14
    entries.append(0xa7429bc)
    # Explicit arm_init caller blocks. Intervening platform initialization and
    # the enclosing cold-entry function are not included or claimed executed.
    for entry,end in ((0x814f6f8,0x814f710),(0x814f824,0x814f82c)):
        ranges[B+entry]=B+end;entries.append(entry)
    entries.extend((0x87268b0,0x84b021c,0x8110f9c,0x84b04ec,0x802e8ac,0x815b5a0))
    for entry,end in ((0xa79c508,0xa79c564),(0xa79c564,0xa79c5c0)):
        ranges[B+entry]=B+end;entries.append(entry)
    # Source-located real mount field producers; guest use awaits the bound
    # complete live-in/lock contract, not a host write of a registration result.
    for entry,end in ((0x81a22a4,0x81a22d4),(0x81a22f8,0x81a2334)):
        ranges[B+entry]=B+end;entries.append(entry)
    for entry,end in ((0x85b6a38,0x85b6bb4),(0xa714b50,0xa714b64),(0xa714bfc,0xa714c0c),(0xa714d44,0xa714d54)):
        ranges[B+entry]=B+end;entries.append(entry)
    emitted=set()
    cases, receipt, unsupported, calls = [], [], [], set()
    for entry in dict.fromkeys(entries):
        va = B+entry
        assert va in starts or va in ranges or entry in (0x81983a8,0xa714c0c), hex(va)
        end = B+0xa714c60 if entry==0xa714c0c else B+0x8198418 if entry==0x81983a8 else ranges[va] if va in ranges else starts[bisect.bisect_right(starts, va)]
        end=ranges.get(va,end)
        seg = next(s for s in segments if s[1] <= va and end <= s[1]+s[4])
        off = seg[3]+va-seg[1]
        data = raw[off:off+end-va]
        decoded = list(cs.disasm(data, va))
        assert len(decoded)*4 == len(data)
        words = []
        for i in decoded:
            if i.address in emitted:continue
            emitted.add(i.address)
            assert raw[off+i.address-va:off+i.address-va+4] == i.bytes
            words.append([hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str])
            try:
                if i.mnemonic in ('ldp','ldnp') and not i.reg_name(i.operands[0].reg).startswith(('q','d','s')):
                    width=4 if i.reg_name(i.operands[0].reg).startswith('w') else 8
                    code='a='+ns['addr'](i,i.operands[2])+';{unsigned char transfer[16];uint64_t left=0,right=0;'+f'readmem(s,a,transfer,{2*width});memcpy(&left,transfer,{width});memcpy(&right,transfer+{width},{width});'+ns['target'](i.reg_name(i.operands[0].reg),'left')+ns['target'](i.reg_name(i.operands[1].reg),'right')+'}'
                    if i.writeback:
                        base=i.reg_name(i.operands[2].mem.base)
                        code+=ns['target'](base,ns['reg'](base)+'+'+ns['val'](i,i.operands[-1]) if i.operands[-1].type==ARM64_OP_IMM else 'a')
                elif i.mnemonic in ('ldr','ldur','ldp','ldnp') and i.reg_name(i.operands[0].reg).startswith(('q','d','s')):
                    pair=i.mnemonic in ('ldp','ldnp');width={'q':16,'d':8,'s':4}[i.reg_name(i.operands[0].reg)[0]]
                    operand=i.operands[2 if pair else 1]
                    code='a='+(ns['val'](i,operand) if operand.type==ARM64_OP_IMM else ns['addr'](i,operand))+';'
                    for k in range(2 if pair else 1):
                        q=int(i.reg_name(i.operands[k].reg)[1:])
                        code+='{unsigned char transfer[16]={0};'+f'readmem(s,a+{k*width},transfer,{width});memcpy(s->q[{q}],transfer,16);'+'}'
                    if i.writeback:
                        base=i.reg_name(i.operands[2 if pair else 1].mem.base)
                        code+=ns['target'](base,ns['reg'](base)+'+'+ns['val'](i,i.operands[-1]) if i.operands[-1].type==ARM64_OP_IMM else 'a')
                elif i.mnemonic=='ldset':
                    width=4 if i.op_str.startswith('w') else 8
                    code=f'a={ns["addr"](i,i.operands[2])};b={ns["val"](i,i.operands[0])};if(a&{width-1}ULL)stop(s,7,a);'+ns['target'](i.reg_name(i.operands[1].reg),f'atomic(s,a,b,0,{width},2)')
                elif i.mnemonic=='ldapur':
                    width=4 if i.op_str.startswith('w') else 8
                    code='a='+ns['addr'](i,i.operands[1])+f';b=load(s,a,{width});event(s,10,{int.from_bytes(i.bytes,"little")}U,a,0,0,b);'+ns['target'](i.reg_name(i.operands[0].reg),'b')
                elif i.mnemonic in ('retaa','retab'):
                    code=f'a=archop(s,{int.from_bytes(i.bytes,"little")}ULL,s->x[30],s->sp);s->pc=a;continue;'
                elif i.mnemonic in ('xpaci','xpacd'):
                    code=ns['target'](i.reg_name(i.operands[0].reg),f'archop(s,{int.from_bytes(i.bytes,"little")}U,{ns["val"](i,i.operands[0])},0)')
                elif i.mnemonic=='rev' and i.op_str.startswith('w'):
                    code=ns['target'](i.reg_name(i.operands[0].reg),f'__builtin_bswap32((uint32_t)({ns["val"](i,i.operands[1])}))')
                elif i.mnemonic=='stlurb':
                    code=f'store(s,{ns["addr"](i,i.operands[1])},{ns["val"](i,i.operands[0])},1);'
                elif i.mnemonic=='uminv':
                    dst=int(i.reg_name(i.operands[0].reg)[1:]);src=int(i.reg_name(i.operands[1].reg)[1:])
                    code=f'a=255;for(unsigned j=0;j<16;j++)if(s->q[{src}][j]<a)a=s->q[{src}][j];memset(s->q[{dst}],0,16);s->q[{dst}][0]=a;'
                elif i.mnemonic=='fmov' and i.op_str.startswith('w'):
                    dst=i.reg_name(i.operands[0].reg);src=int(i.reg_name(i.operands[1].reg)[1:])
                    code=f'a=0;memcpy(&a,s->q[{src}],4);'+ns['target'](dst,'a')
                elif i.mnemonic in ('eor','cmhi','cmeq','and','orr') and i.op_str.startswith('v') and len(i.operands)==3 and all(o.type==ARM64_OP_REG for o in i.operands):
                    assert i.op_str.count('.16b')==3,(hex(i.address),i.mnemonic,i.op_str)
                    dst,left,right=[int(i.reg_name(o.reg)[1:]) for o in i.operands]
                    l=f's->q[{left}][j]';r=f's->q[{right}][j]'
                    expr=f'({l}=={r}?255:0)' if i.mnemonic=='cmeq' else f'({l}>{r}?255:0)' if i.mnemonic=='cmhi' else l+{'eor':'^','and':'&','orr':'|'}[i.mnemonic]+r
                    code=f'for(unsigned j=0;j<16;j++)s->q[{dst}][j]={expr};'
                elif i.mnemonic in ('ldrsh','ldrsb'):
                    width=2 if i.mnemonic=='ldrsh' else 1
                    assert not i.writeback
                    code=ns['target'](i.reg_name(i.operands[0].reg),f'(int64_t)(int{width*8}_t)load(s,{ns["addr"](i,i.operands[1])},{width})')
                elif i.address == B+0x8100f04:
                    assert i.bytes.hex() == '8089df4c'
                    code = 'a=s->x[12];for(unsigned j=0;j<4;j++){readmem(s,a+j*8,s->q[0]+j*4,4);readmem(s,a+j*8+4,s->q[1]+j*4,4);}s->x[12]=a+32;'
                elif i.address == B+0x8100f10:
                    assert i.bytes.hex() == '8054004f'
                    code = 'for(unsigned j=0;j<4;j++)s->q[0][j*4+2]|=4;'
                elif i.address == B+0x8100f14:
                    assert i.bytes.hex() == 'a00100bd'
                    code = 'writemem(s,s->x[13],s->q[0],4);'
                elif i.mnemonic == 'st1':
                    assert i.address in (B+0x8100f18,B+0x8100f1c,B+0x8100f20)
                    lane=(i.address-(B+0x8100f14))//4
                    code = f'writemem(s,s->x[{13+lane}],s->q[0]+{lane*4},4);'
                elif i.mnemonic in ('autda','autia','pacda','pacia'):
                    code = ns['target'](i.reg_name(i.operands[0].reg),
                        f'archop(s,{int.from_bytes(i.bytes,"little")}U,'+
                        ns['val'](i,i.operands[0])+','+ns['val'](i,i.operands[1])+')')
                elif i.mnemonic in ('udiv','msub','smull','umulh','csinv','cneg','rbit','casal','casalh'):
                    v=lambda k:ns['val'](i,i.operands[k])
                    target=lambda expression:ns['target'](i.reg_name(i.operands[0].reg),expression)
                    if i.mnemonic=='udiv':code=target(f'({v(2)})?({v(1)})/({v(2)}):0')
                    elif i.mnemonic=='msub':code=target(f'({v(3)})-({v(1)})*({v(2)})')
                    elif i.mnemonic=='smull':code=target(f'(uint64_t)((int64_t)(int32_t)({v(1)})*(int64_t)(int32_t)({v(2)}))')
                    elif i.mnemonic=='umulh':code=target(f'(uint64_t)(((__uint128_t)({v(1)})*({v(2)}))>>64)')
                    elif i.mnemonic=='csinv':code=target(f'cond(s,{i.cc})?({v(1)}):~({v(2)})')
                    elif i.mnemonic=='cneg':code=target(f'cond(s,{i.cc})?0-({v(1)}):({v(1)})')
                    elif i.mnemonic=='rbit':
                        bits=32 if i.reg_name(i.operands[0].reg).startswith('w') else 64
                        code=f'a={v(1)};b=0;for(unsigned j=0;j<{bits};j++){{b=(b<<1)|(a&1);a>>=1;}}'+target('b')
                    else:
                        width=2 if i.mnemonic.endswith('h') else 4 if i.reg_name(i.operands[0].reg).startswith('w') else 8
                        code=f'a={ns["addr"](i,i.operands[2])};b={v(0)};c={v(1)};'+target(f'atomic(s,a,b,c,{width},0)')
                elif i.mnemonic == 'sbfiz':
                    shift,width=i.operands[2].imm,i.operands[3].imm
                    code = ns['target'](i.reg_name(i.operands[0].reg),
                        f'(((({ns["val"](i,i.operands[1])})&{(1<<width)-1}ULL)^{1<<(width-1)}ULL)-{1<<(width-1)}ULL)<<{shift}')
                elif i.mnemonic == 'bic':
                    code = ns['target'](i.reg_name(i.operands[0].reg),
                        '('+ns['val'](i,i.operands[1])+')&~('+ns['val'](i,i.operands[2])+')')
                else:
                    code = ns['translate'](i)
            except (ValueError, KeyError, IndexError) as exc:
                unsupported.append([hex(i.address), i.bytes.hex(), str(exc)])
                code = 'stop(s,11,s->pc);'
            cases.append(f'case {hex(i.address)}ULL: /* {i.mnemonic} {i.op_str} */ {code}break;')
            if i.mnemonic in ('bl', 'b') and i.operands[0].type == ARM64_OP_IMM:
                calls.add(i.operands[0].imm & ((1<<64)-1))
        receipt.append(dict(entry=hex(va), end=hex(end), fileoffset=hex(off), words=words))
    (D/'lifted.inc').write_text('\n'.join(cases))
    (D/'map.h').write_bytes(inputs[4].read_bytes())
    machine = inputs[3].read_text().replace('s->pc==B+0xa8c8cdc||s->pc==0x10000', 's->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000')
    machine=machine.replace('(old+expected)&mask','(add==2?(old|expected):(old+expected))&mask').replace('add?5:4','add==2?6:add?5:4')
    machine=machine.replace('typedef uint64_t U;', 'typedef uint64_t U;static _Thread_local U r77_pc,r77_step,r77_fault,r77_boundary;U r77_current_pc(void){return r77_pc;}U r77_current_step(void){return r77_step;}void r77_set_fault(U a){r77_fault=a;}void r77_set_boundary(U a){r77_boundary=a;}')
    machine=machine.replace('for(U step=0;;step++){','for(U step=0;;step++){r77_pc=s->pc;r77_step=step;')
    machine=machine.replace('if(step==100000)', 'if(r77_boundary&&s->pc==r77_boundary)break;if(step==100000)')
    machine=machine.replace('if(!s->env->read(s->env->ctx,a,v,n))stop(s,1,a);','r77_fault=a;if(!s->env->read(s->env->ctx,a,v,n))stop(s,1,r77_fault);')
    machine=machine.replace('if(!s->env->write(s->env->ctx,a,v,n))stop(s,1,a);','r77_fault=a;if(!s->env->write(s->env->ctx,a,v,n))stop(s,1,r77_fault);')
    (D/'map.c').write_text(machine)
    included = {int(w[0],16) for f in receipt for w in f['words']}
    (D/'source-receipt.json').write_text(json.dumps(dict(functions=receipt,
        unsupported=unsupported, unresolved_direct_destinations=[hex(c) for c in sorted(calls-included)],
        caveat='Unsupported instructions stop with error 11. Unlifted PCs stop with error 2; no provider success is synthesized.'), indent=2))
    # Generated compilation inputs have their own prospective binding, after
    # generation and before cc. Parent supervisor separately binds the producer.
    import supervise
    compile_paths=supervise.closure('build')+[D/'map.c',D/'map.h',D/'lifted.inc']
    compile_before=supervise.fingerprint(compile_paths)
    (D/'compile-before.json').write_text(json.dumps(compile_before,indent=2))
    argv=['/usr/bin/cc', '-shared', '-fPIC', '-O0', '-o', str(D/'map.so'), str(D/'map.c')]
    (D/'compile-command.json').write_text(json.dumps(argv,indent=2))
    proc = subprocess.run(argv, capture_output=True, text=True)
    (D/'build.log').write_text(proc.stdout+proc.stderr)
    compile_after=supervise.fingerprint(compile_paths)
    (D/'compile-after.json').write_text(json.dumps(compile_after,indent=2))
    assert compile_before==compile_after
    (D/'compiled-artifacts.json').write_text(json.dumps({str(D/n):digest(D/n) for n in ('map.c','map.h','lifted.inc','map.so','source-receipt.json')},indent=2))
    after = {str(p): digest(p) for p in inputs}
    (D/'build-after.json').write_text(json.dumps(after, indent=2))
    assert before == after
    (D/'build-result.json').write_text(json.dumps(dict(returncode=proc.returncode, unsupported=len(unsupported), functions=len(receipt), words=len(cases), behavior_pass=False), indent=2))
    print((D/'build-result.json').read_text())
    proc.check_returncode()

if __name__ == '__main__':
    main()
