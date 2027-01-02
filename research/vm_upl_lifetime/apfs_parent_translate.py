"""Finite instruction-to-C cases; no observed register or memory values enter.
Unknown instructions retain an explicit boundary instead of a supplied result.
"""
import re

MASK=(1<<64)-1

def imm(n):return f'UINT64_C(0x{n&MASK:x})'

def split(s):return [v.strip() for v in re.split(r',\s*(?![^\[\{]*[\]\}])',s)]

def reg(s):
    s=s.strip()
    if s in ('xzr','wzr'):return '0'
    if s in ('sp','wsp'):return '*sp'
    if re.fullmatch('[xw][0-9]+',s):return f'x[{int(s[1:])}]'
    if re.fullmatch('[qdsbh][0-9]+',s):return f'q[{int(s[1:])*2}]'
    if re.fullmatch(r'v[0-9]+\.[0-9]+[bhsd]',s):return f'q[{int(s[1:].split(".")[0])*2}]'
    raise ValueError('register '+s)

def width(s):return 32 if s.startswith('w') else 64

def val(s):
    if s.startswith('#'):return imm(int(s[1:],0))
    if s=='xzr':return imm(0)  # ~XZR is an unsigned 64-bit all-ones value.
    v=reg(s)
    return f'(uint32_t)({v})' if s.startswith('w') else v

def put(r,v):
    if r in ('xzr','wzr'):return f'(void)({v});'
    if r.startswith('w'):v=f'(uint32_t)({v})'
    return f'{reg(r)}={v};'

def shifted(s,mods):
    v=val(s)
    for m in mods:
        a=m.split();kind=a[0];n=int(a[1][1:],0) if len(a)>1 else 0
        if kind=='lsl':v=f'(({v})<<{n})'
        elif kind=='lsr':v=f'(({v})>>{n})'
        elif kind=='asr':v=f'((U)((int64_t)sx({v},{width(s)})>>{n}))'
        elif kind.startswith('uxt'):v=f'(({v})&{imm((1<<dict(uxtb=8,uxth=16,uxtw=32,uxtx=64)[kind])-1)})';v=f'(({v})<<{n})'
        elif kind.startswith('sxt'):v=f'(sx({v},{dict(sxtb=8,sxth=16,sxtw=32,sxtx=64)[kind]})<<{n})'
        else:raise ValueError('modifier '+m)
    return v

CONDS={'eq':1,'ne':2,'hs':3,'cs':3,'lo':4,'cc':4,'mi':5,'pl':6,'vs':7,'vc':8,
       'hi':9,'ls':10,'ge':11,'lt':12,'gt':13,'le':14,'al':15}

def translate(pc,word,op,args):
    a=split(args);n=imm(pc+4);body=f'p={n};'
    if op in ('orr','and','eor') and a[0].startswith('v'):
        ids=[int(s[1:].split('.')[0])*2 for s in a];sym={'orr':'|','and':'&','eor':'^'}[op]
        halves=(0,) if a[0].endswith('.8b') else (0,1)
        body+=''.join(f'q[{ids[0]+j}]=q[{ids[1]+j}]{sym}q[{ids[2]+j}];' for j in halves)
        if len(halves)==1:body+=f'q[{ids[0]+1}]=0;'
    elif op=='movi' and a[0].startswith('d') and len(a)==2:
        dst=int(a[0][1:])*2
        body+=f'q[{dst}]={val(a[1])};q[{dst+1}]=0;'
    elif op=='ld1r' and re.fullmatch(r'\{v\d+\.2s\}',a[0]) and len(a)==2:
        dst=int(a[0][2:].split('.')[0])*2
        body+=f'U word=rd(h,{imm(pc)},{val(a[1][1:-1])},4);q[{dst}]=word|(word<<32);q[{dst+1}]=0;'
    elif op in ('movi','dup') and a[0].endswith('.2s') and len(a)==2:
        dst=int(a[0][1:].split('.')[0])*2
        body+=f'U word=(uint32_t)({val(a[1])});q[{dst}]=word|(word<<32);q[{dst+1}]=0;'
    elif op in ('ushl','cmeq') and all(s.endswith('.2s') for s in a):
        dst,left,right=[int(s[1:].split('.')[0])*2 for s in a]
        body+=f'U bits=0;for(unsigned i=0;i<64;i+=32){{uint32_t l=q[{left}]>>i,r=q[{right}]>>i;'
        if op=='ushl':
            # USHL interprets just the low byte of each shift as signed.
            body+='int shift=(int)(r&127)-(int)(r&128);uint32_t lane=shift<=-32||shift>=32?0:shift<0?l>>(-shift):l<<shift;'
        else:body+='uint32_t lane=l==r?UINT32_MAX:0;'
        body+=f'bits|=(U)lane<<i;}}q[{dst}]=bits;q[{dst+1}]=0;'
    elif op=='movi' and a[0].endswith('.4h') and len(a)==2:
        dst=int(a[0][1:].split('.')[0])*2
        body+=f'q[{dst}]=({val(a[1])}&65535)*UINT64_C(0x0001000100010001);q[{dst+1}]=0;'
    elif op=='ushll' and a[0].endswith('.4s') and a[1].endswith('.4h') and a[2]=='#0':
        dst,src=[int(r[1:].split('.')[0])*2 for r in a[:2]]
        body+=f'U lanes=q[{src}];q[{dst}]=(lanes&65535)|((lanes&UINT64_C(0xffff0000))<<16);'
        body+=f'q[{dst+1}]=((lanes>>32)&65535)|((lanes>>16)&UINT64_C(0xffff00000000));'
    elif op in ('umaxv','uminv') and a[1].endswith('.16b'):
        src=int(a[1][1:].split('.')[0])*2;dst=int(a[0][1:])*2
        body+=f'U extreme={0 if op=="umaxv" else 255};for(unsigned j=0;j<16;j++){{U byte=(q[{src}+j/8]>>((j%8)*8))&255;if(byte{" > " if op=="umaxv" else " < "}extreme)extreme=byte;}}q[{dst}]=extreme;q[{dst+1}]=0;'
    elif op in ('cmhi','cmeq') and len(a)==3 and all(s.endswith('.16b') for s in a):
        dst,left,right=[int(s[1:].split('.')[0])*2 for s in a]
        compare='==' if op=='cmeq' else '>'
        body+=f'U vector[2]={{0,0}};for(unsigned j=0;j<16;j++){{U l=(q[{left}+j/8]>>((j%8)*8))&255,r=(q[{right}+j/8]>>((j%8)*8))&255;vector[j/8]|=(l{compare}r?UINT64_C(255):0)<<((j%8)*8);}}q[{dst}]=vector[0];q[{dst+1}]=vector[1];'
    elif op=='movi' and a[0].endswith('.2d'):
        dst=int(a[0][1:].split('.')[0])*2;body+=f'q[{dst}]={val(a[1])};q[{dst+1}]={val(a[1])};'
    elif op=='dup' and a[0].endswith('.2d') and a[1].startswith('x'):
        dst=int(a[0][1:].split('.')[0])*2
        body+=f'q[{dst}]=q[{dst+1}]={val(a[1])};'
    elif op in ('cmhs','add','sub') and all(r.endswith('.2d') for r in a):
        dst,left,right=[int(r[1:].split('.')[0])*2 for r in a]
        for j in range(2):
            l,r=f'q[{left+j}]',f'q[{right+j}]'
            if op=='cmhs':v=f'({l}>={r}?UINT64_MAX:0)'
            elif op=='sub':v=f'({l}-{r})'
            else:v=f'({l}+{r})'
            body+=f'q[{dst+j}]={v};'
    elif op=='xtn' and a[0].endswith('.2s') and a[1].endswith('.2d'):
        dst,src=[int(r[1:].split('.')[0])*2 for r in a]
        body+=f'q[{dst}]=(uint32_t)q[{src}]|(q[{src+1}]<<32);q[{dst+1}]=0;'
    elif op=='dup' and a[0].endswith('.4h') and a[1].startswith('w'):
        dst=int(a[0][1:].split('.')[0])*2
        body+=f'q[{dst}]=({val(a[1])}&65535)*UINT64_C(0x0001000100010001);q[{dst+1}]=0;'
    elif op=='cmtst' and all(s.endswith('.4h') for s in a):
        dst,left,right=[int(s[1:].split('.')[0])*2 for s in a]
        body+=f'U bits=q[{left}]&q[{right}],v=0;for(unsigned j=0;j<64;j+=16){{if((bits>>j)&65535)v|=UINT64_C(65535)<<j;}}q[{dst}]=v;q[{dst+1}]=0;'
    elif op=='fmov':
        body+=put(a[0],val(a[1]))
    elif op=='umov' or (op=='mov' and a[1].startswith('v') and '[' in a[1]):
        m=re.fullmatch(r'v([0-9]+)\.([bhsd])\[([0-9]+)\]',a[1]);idx,kind,lane=m.groups();bits={'b':8,'h':16,'s':32,'d':64}[kind];offset=int(lane)*bits
        body+=put(a[0],f'(q[{int(idx)*2+offset//64}]>>{offset%64})&mask({bits})')
    elif op in ('pacibsp','autibsp','bti','nop','clrex') or op.startswith(('pacda','autda','pacia','autia','xpac')):pass
    elif op in ('ret','retab'):body='p=x[30];'
    elif op in ('b','bl'):
        body=(put('x30',n) if op=='bl' else '')+f'p={val(a[0])};'
    elif op.startswith('b.'):
        body=f'p=cond(f,{CONDS[op[2:]]})?{val(a[0])}:{n};'
    elif op in ('br','blr','braa','brab','blraa','blrab','braaz','blraaz'):
        body=(put('x30',n) if op.startswith('bl') else '')+f'p={val(a[0])};'
    elif op in ('cbz','cbnz'):
        body=f'p=({val(a[0])}{"==" if op=="cbz" else "!="}0)?{val(a[1])}:{n};'
    elif op in ('tbz','tbnz'):
        body=f'p=((({val(a[0])}>>{int(a[1][1:],0)})&1){"==" if op=="tbz" else "!="}0)?{val(a[2])}:{n};'
    elif op in ('adr','adrp','mov','movz','movn'):
        v=val(a[1]);v=f'~({v})' if op=='movn' else v
        body+=put(a[0],shifted(a[1],a[2:]) if op=='movz' and len(a)>2 else v)
    elif op=='movk':
        sh=int(a[2].split('#')[1],0) if len(a)>2 else 0
        body+=put(a[0],f'({val(a[0])}&~{imm(0xffff<<sh)})|({val(a[1])}<<{sh})')
    elif op in ('cmp','cmn','tst'):
        v=shifted(a[1],a[2:]);bits=width(a[0])
        body+=(f'f=flags({val(a[0])},{v},{int(op=="cmp")},{bits});' if op!='tst' else f'f=((({val(a[0])}&({v}))&{imm(1<<(bits-1))})?8:0)|(({val(a[0])}&({v}))?0:4);')
    elif op in ('ccmp','ccmn'):
        body+=f'f=cond(f,{CONDS[a[3]]})?flags({val(a[0])},{val(a[1])},{int(op=="ccmp")},{width(a[0])}):{int(a[2][1:],0)};'
    elif op in ('add','adds','sub','subs','and','ands','orr','eor','bic','bics','orn','eon'):
        v=shifted(a[2],a[3:]);l=val(a[1]);arith=op in ('add','adds','sub','subs');sub=op in ('sub','subs')
        sym='-' if sub else '+' if arith else '&' if op in ('and','ands','bic','bics') else '^' if op in ('eor','eon') else '|'
        if op in ('bic','bics','orn','eon'):v=f'~({v})'
        expr=f'({l}){sym}({v})'
        if op.endswith('s'):
            body+=(f'f=flags({l},{v},{int(sub)},{width(a[0])});' if arith else f'f=((({expr})&{imm(1<<(width(a[0])-1))})?8:0)|((({expr})&mask({width(a[0])}))?0:4);')
        body+=put(a[0],expr)
    elif op=='adc':
        body+=put(a[0],f'({val(a[1])})+({val(a[2])})+((f>>1)&1)')
    elif op in ('mvn','neg','negs'):
        v=shifted(a[1],a[2:]);body+=(f'f=flags(0,{v},1,{width(a[0])});' if op=='negs' else '')+put(a[0],f'{"~" if op=="mvn" else "-"}({v})')
    elif op in ('lsl','lsr','asr','ror'):
        v=val(a[1]);sh=f'({val(a[2])}&{width(a[0])-1})'
        expr=f'({v})<<{sh}' if op=='lsl' else f'({v})>>{sh}' if op=='lsr' else f'(U)((int64_t)sx({v},{width(a[0])})>>{sh})' if op=='asr' else f'(({v})>>{sh})|(({v})<<((-{sh})&{width(a[0])-1}))'
        body+=put(a[0],expr)
    elif op in ('ubfx','sbfx','ubfiz','sbfiz','bfi','bfxil'):
        sh,bits=int(a[2][1:],0),int(a[3][1:],0);v=val(a[1])
        if op in ('ubfx','sbfx','bfxil'):v=f'(({v})>>{sh})'
        v=f'({v}&mask({bits}))'
        if op in ('sbfx','sbfiz'):v=f'sx({v},{bits})'
        if op in ('ubfiz','sbfiz','bfi'):v=f'({v}<<{sh})'
        if op in ('bfi','bfxil'):v=f'({val(a[0])}&~(mask({bits})<<{sh if op=="bfi" else 0}))|{v}'
        body+=put(a[0],v)
    elif op in ('uxtb','uxth','uxtw','sxtb','sxth','sxtw'):
        bits={'b':8,'h':16,'w':32}[op[-1]];v=val(a[1]);body+=put(a[0],f'sx({v},{bits})' if op[0]=='s' else f'({v}&mask({bits}))')
    elif op in ('csel','csinc','csinv','csneg','cset','csetm','cinc','cinv','cneg'):
        cc=CONDS[a[-1]];test=f'cond(f,{cc})'
        if op in ('cset','csetm'):v=f'{test}?{imm(MASK) if op=="csetm" else "1"}:0'
        elif op in ('cinc','cinv','cneg'):v=f'{test}?{"~" if op=="cinv" else "-" if op=="cneg" else ""}({val(a[1])}{"+1" if op=="cinc" else ""}):{val(a[1])}'
        else:v=f'{test}?{val(a[1])}:({"~" if op=="csinv" else "-" if op=="csneg" else ""}({val(a[2])}){"+1" if op=="csinc" else ""})'
        body+=put(a[0],v)
    elif op in ('mul','madd','msub','umull','umaddl','smull','smaddl','udiv','sdiv'):
        l,r=val(a[1]),val(a[2]);v=f'({l})*({r})'
        # UMULL/UMADDL widen the W operands before the product. Casting
        # only the destination loses bits 32..63 under C's integer rules.
        if op in ('umull','umaddl'):v=f'(U)({l})*({r})'
        if op.startswith('sm'):v=f'sx({l},32)*sx({r},32)'
        if op in ('madd','umaddl','smaddl'):v=f'({v})+({val(a[3])})'
        if op=='msub':v=f'({val(a[3])})-({v})'
        if op in ('udiv','sdiv'):v=f'({r})?({l})/({r}):0' if op=='udiv' else f'({r})?(U)((int64_t)sx({l},{width(a[0])})/(int64_t)sx({r},{width(a[0])})):0'
        body+=put(a[0],v)
    elif op=='rev':
        body+=put(a[0],f'__builtin_bswap{width(a[0])}({val(a[1])})')
    elif op=='umulh':
        body+=put(a[0],f'(U)(((__uint128_t){val(a[1])}*{val(a[2])})>>64)')
    elif op=='smulh':
        body+=put(a[0],f'(U)(((__int128)(int64_t){val(a[1])}*(int64_t){val(a[2])})>>64)')
    elif op=='rbit':
        body+=f'U input={val(a[1])},result=0;for(unsigned i=0;i<{width(a[0])};i++){{result=(result<<1)|(input&1);input>>=1;}}'
        body+=put(a[0],'result')
    elif op=='clz':body+=put(a[0],f'({val(a[1])})?__builtin_clzll({val(a[1])})-{64-width(a[0])}:{width(a[0])}')
    elif op=='mrs':body+=put(a[0],f'mrs(h,p,{imm(word)})')
    elif op=='dmb':body+=f'{{U unused=0;if(!h->b->action(h->b->opaque,11,p,{imm(word)},&unused))stop(h,3,p,{imm(word)},0);h->r->actions++;}}'
    elif op in ('swph','ldclr') or op.startswith(('ldr','ldur','str','stur','ldp','stp','stnp','ldaxr','ldxr','ldar','ldapr','ldapur','stlr','stlur','cas','ldadd','ldset')):
        pair=op.startswith(('ldp','stp','stnp'));atomic=op in ('swph','ldclr') or op.startswith(('cas','ldadd','ldset'));idx=2 if pair or atomic else 1
        mem=a[idx];m=re.fullmatch(r'\[(.*)\]!?',mem)
        if not m:address=val(mem);base=None
        else:
            parts=split(m[1]);base=parts[0];address=val(base)
            if len(parts)>1:address=f'({address})+({shifted(parts[1],parts[2:])})'
        body+='U address='+address+';'
        bits=128 if a[0].startswith('q') else 64 if a[0].startswith(('x','d')) else 32
        size=bits//8
        if op.endswith(('b','sb')):size=1
        if op.endswith(('h','sh')):size=2
        if op.endswith('sw'):size=4
        def load(r,offset=0):
            v=f'rd(h,p,address+{offset},{size})'
            if op.endswith(('sb','sh','sw')):v=f'sx({v},{size*8})'
            if bits==128:return put(r,f'rd(h,p,address+{offset},8)')+f'q[{int(r[1:])*2+1}]=rd(h,p,address+{offset+8},8);'
            return put(r,v)
        def store(r,offset=0):
            if bits==128:return f'wr(h,p,address+{offset},8,{val(r)});wr(h,p,address+{offset+8},8,q[{int(r[1:])*2+1}]);'
            return f'wr(h,p,address+{offset},{size},{val(r)});'
        if atomic:
            body+=f'U old=rd(h,p,address,{size});'
            if op.startswith('cas'):body+=f'wr(h,p,address,{size},old=={val(a[0])}?{val(a[1])}:old);'+put(a[0],'old')
            elif op=='swph':body+=f'wr(h,p,address,{size},(uint16_t)({val(a[0])}));'+put(a[1],'old')
            elif op=='ldclr':body+=f'wr(h,p,address,{size},old&~({val(a[0])}));'+put(a[1],'old')
            elif op.startswith('ldset'):body+=f'wr(h,p,address,{size},old|{val(a[0])});'+put(a[1],'old')
            else:body+=f'wr(h,p,address,{size},old+{val(a[0])});'+put(a[1],'old')
        elif op.startswith(('st','str')):body+=store(a[0])+ (store(a[1],size) if pair else '')
        else:body+=load(a[0])+(load(a[1],size) if pair else '')
        if mem.endswith('!'):body+=put(base,'address')
        if len(a)>idx+1:body+=put(base,f'{val(base)}+{val(a[idx+1])}')
    else:raise ValueError(op+' '+args)
    body=body.replace('h,p,',f'h,{imm(pc)},').replace('opaque,11,p,',f'opaque,11,{imm(pc)},')
    return f'case {imm(pc)}:{{ /* {op} {args} */ {body} break;}}'


def source(words,decoded,trace):
    rows=[];unsupported=[]
    for pc in sorted(set(trace)):
        try:rows.append(translate(pc,int.from_bytes(words[pc],'little'),*decoded[pc]))
        except (ValueError,KeyError,IndexError) as e:unsupported.append((hex(pc),str(e)))
    if unsupported:raise ValueError(unsupported)
    return '\n'.join(rows)+'\n'
