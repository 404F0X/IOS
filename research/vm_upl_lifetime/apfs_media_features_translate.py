"""KC transcription with atomic register commit for resumable pair loads."""
import re
import apfs_parent_translate as base


def translate(pc,word,op,args):
    if 0xfffffe000a6e97b0<=pc<0xfffffe000a6e9958:
        # Same KC Fletcher vector loop as the stand-alone NXSB validator.
        from apfs_object_sum_check import translate as checksum
        return checksum(pc,word,op,args)
    a=base.split(args)
    if op=='dc' and word==0xd50b7423:
        # DC ZVA, X3 in the 64-byte software CPU profile. The caller
        # checks the complete aligned lines against the emulator writes.
        return (f'case {base.imm(pc)}:{{U line={base.val("x3")}&~UINT64_C(63);'
                f'for(unsigned j=0;j<64;j++)wr(h,{base.imm(pc)},line+j,1,0);'
                f'p={base.imm(pc+4)};break;}}')
    if op in ('ldr','ldur') and a[0].startswith(('q','d','s','h','b')):
        if op=='ldr' and a[1].startswith('#'):
            # Vector literal LDR has a signed, PC-relative imm19 in words.
            disp=(word>>5)&0x7ffff
            address=base.imm(pc+4*((disp^0x40000)-0x40000))
        else:
            m=re.fullmatch(r'\[(.*)\]!?',a[1]);parts=base.split(m[1]);register=parts[0]
            address=base.val(register)
            if len(parts)>1:address=f'({address})+({base.shifted(parts[1],parts[2:])})'
        size={'q':16,'d':8,'s':4,'h':2,'b':1}[a[0][0]];idx=int(a[0][1:])*2
        body=f'U address={address},lo=rd(h,{base.imm(pc)},address,{min(size,8)});'
        body+=(f'U hi=rd(h,{base.imm(pc)},address+8,8);' if size==16 else 'U hi=0;')
        body+=f'q[{idx}]=lo;q[{idx+1}]=hi;'
        if a[1].endswith('!'):body+=base.put(register,'address')
        if len(a)>2:body+=base.put(register,f'{base.val(register)}+{base.val(a[2])}')
        return f'case {base.imm(pc)}:{{ /* {op} {args} */ {body}p={base.imm(pc+4)};break;}}'
    # LDNP and STNP differ in the allocation hint, not the two data beats.
    if op not in ('ldp','ldpsw','ldnp'):return base.translate(pc,word,op,args)
    m=re.fullmatch(r'\[(.*)\]!?',a[2]);parts=base.split(m[1]);register=parts[0]
    address=base.val(register)
    if len(parts)>1:address=f'({address})+({base.shifted(parts[1],parts[2:])})'
    size=16 if a[0].startswith('q') else 8 if a[0].startswith(('x','d')) else 4
    if op=='ldpsw':size=4
    body=f'U address={address};'
    values=[]
    for i,dst in enumerate(a[:2]):
        values.append(f'value{i}')
        body+=f'U value{i}=rd(h,{base.imm(pc)},address+{i*size},{min(size,8)});'
        if size==16:body+=f'U high{i}=rd(h,{base.imm(pc)},address+{i*size+8},8);'
    for i,dst in enumerate(a[:2]):
        value=values[i]
        if op=='ldpsw':value=f'sx({value},32)'
        body+=base.put(dst,value)
        if dst.startswith(('q','d','s')):
            body+=f'q[{int(dst[1:])*2+1}]={"high"+str(i) if size==16 else "0"};'
    if a[2].endswith('!'):body+=base.put(register,'address')
    if len(a)>3:body+=base.put(register,f'{base.val(register)}+{base.val(a[3])}')
    return f'case {base.imm(pc)}:{{ /* {op} {args} */ {body}p={base.imm(pc+4)};break;}}'


def source(words,decoded,trace):
    return '\n'.join(translate(pc,int.from_bytes(words[pc],'little'),*decoded[pc]) for pc in sorted(set(trace)))+'\n'
