"""Continuous arm_init up to the first CPU registration call (not executed)."""
import struct
import monitor_matrix_target as matrix
from monitor_cpu_first import ROWS,CORRECT,cold_seed
from monitor_matrix_target import BASE,check,timer

START=matrix.STOP
PARSE=BASE+0x815b764
REGISTER=BASE+0x815b890
OFFSETS=BASE+0x7a65430
SHIFT=BASE+0x79d8ff8
USER32=BASE+0xaba06c0
OUT=timer.ROOT/'registration'


def prepare():
    k,arg,code,root,capacity,tree,_=timer.prepare()
    timer.bind(k,code)
    timer.declare(k,arg)
    matrix.bind(k,code)
    matrix.declare(k,arg)
    words,decoded=code
    more,ops,_=check.ap.vr.source(k,[PARSE,BASE+0x815c668])
    words.update(more)
    decoded.update(ops)
    cs=check.model.Cs(check.model.CS_ARCH_ARM64,check.model.CS_MODE_ARM)
    for pc in range(START,BASE+0x814f980,4):
        raw=k.word(pc)[0]
        op=next(cs.disasm(raw,pc))
        words[pc]=raw
        decoded[pc]=op.mnemonic,op.op_str
    assert decoded[BASE+0x814f97c]==('bl','#'+hex(PARSE))
    assert decoded[REGISTER]==('bl','#'+hex(BASE+0x8727460))
    for addr,n in ((BASE+0x705b540,48),(BASE+0x79d8954,8),(SHIFT,4),(USER32,4),
                   (OFFSETS,16),(BASE+0x705cd60,0x100),(BASE+0x70a6a00,0x30),
                   (BASE+0x815c568,0x100),(BASE+0x815c780,32)):
        data=check.model.section(k,addr,n)[0]
        if addr in (SHIFT,USER32): assert not any(data)
        check.pe._admit(arg,addr,data)
    # Unmodified cold arrays with the two saved KC pointer fixups. No
    # finished CPU rows, caller frame or previous parse outputs are loaded.
    seed=cold_seed()
    assert struct.unpack_from('<QQ',seed.info,0x18)==(ROWS,ROWS+1200)
    check.pe._admit(arg,ROWS,bytes(seed)[:1456])
    check.pe._admit(arg,CORRECT,bytes([seed.config_correct]))
    return k,arg,code,root,capacity,tree


def original(inputs):
    _,arg,code,root,capacity,tree=prepare()
    g=check.dt.original(dict(arg,return_sentinel=REGISTER),*code,system=matrix.steps(inputs,True))
    assert not g['status'] and g['stop']==REGISTER,(
        hex(g['stop']),g['strict'][:1],g['instructions'])
    trace=g['trace']
    i,j=trace.index(START),trace.index(PARSE)
    assert i==60280 and trace[j-1]==BASE+0x814f97c and trace.count(PARSE)==1
    assert trace[-1]==REGISTER-4 and not g['pending']
    sp=g['frame']['sp']
    assert sp==arg['sp']-0x120 and g['frame']['x'][29]==sp+0x110
    cells=check.ap.memory(g['blocks'])
    def data(a,n): return bytes(cells[a+i] for i in range(n))
    def number(a,n): return int.from_bytes(data(a,n),'little')
    assert number(sp+0x118,8)==BASE+0x814f980
    assert data(root,len(tree))==tree
    cpus=number(sp+0x70,8)
    assert root<cpus<root+len(tree)<=root+capacity
    # Each lookup consumes the pointer published by this execution's PE.
    fields=[(pc,op,a,n,int.from_bytes(bytes.fromhex(v),'little')) for op,pc,a,n,v in g['accesses']
            if pc in (BASE+0x814f8e4,BASE+0x814f91c,BASE+0x814f948,BASE+0x814f950,
                      BASE+0x814f954,BASE+0x815b7bc,BASE+0x815b7e0)]
    return dict(stop=g['stop'],words=g['instructions'],prefix=i,setup=j-i,parse=len(trace)-j,
                fields=fields,physical=g['frame']['x'][0],sp=sp,cpus=cpus,root=root,tree_size=len(tree),
                shift=number(SHIFT,4),user32=number(USER32,4),remaining_mask=number(sp+0x30,8),
                visited=number(sp+0x60,8),mapping=struct.unpack('<2q',data(sp+0xa0,16)),
                max_aff0=struct.unpack('<2q',data(sp+0x90,16)),
                limit=number(sp+0x3c,4),offsets=data(OFFSETS,16),
                output=data(ROWS,1456)+data(CORRECT,1),boot=data(check.ap.BOOT_COPY,0x480))
