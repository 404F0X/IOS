"""Carry one original arm_init CPU into the first registration pre-call."""
from unicorn import arm64_const as ar
import monitor_cpu_request as request
from monitor_registration_target import prepare,BASE,check,matrix,REGISTER,OUT

DEST=OUT/'request'
STORES=(BASE+0xa8c8cc8,BASE+0x7fc535c,BASE+0x7fc5364)


def original(inputs):
    kernel,arg,code,*_=prepare()
    words,decoded=code
    cs=check.model.Cs(check.model.CS_ARCH_ARM64,check.model.CS_MODE_ARM)
    # Bind only the call stub, its entry frame and the prefix through the
    # first unavailable Apple register. No monitor return is installed.
    for start,end in ((0x8727460,0x8727474),(0xa8c8cc4,0xa8c8cd4),(0x7fc5358,0x7fc5380)):
        for pc in range(BASE+start,BASE+end,4):
            raw=kernel.word(pc)[0]
            op=next(cs.disasm(raw,pc))
            words[pc]=raw
            decoded[pc]=op.mnemonic,op.op_str
    previous=matrix.steps(inputs,True)
    operations=[]
    at_thread={}
    def system(machine,pc,op,word,events):
        if pc in request.SIGN:
            assert op=='pacibsp'
        elif pc==request.THREAD:
            assert op=='mrs' and word==0xd538d089
            at_thread.update(sp=machine.reg_read(ar.UC_ARM64_REG_SP),
                             fp=machine.reg_read(ar.UC_ARM64_REG_X29))
        elif pc==request.STATUS:
            assert op=='mrs' and word==0xd53ef80e
            operations.append((pc,False))
            return False
        else:
            return previous(machine,pc,op,word,events)
        machine.emu_start(pc,0,count=1)
        assert machine.reg_read(ar.UC_ARM64_REG_PC)==pc+4
        operations.append((pc,True))
        return True
    arg.update(cpu_sign_sites=request.SIGN,return_sentinel=REGISTER+4)
    g=check.dt.original(arg,*code,system=system)
    assert g['status']==3 and g['stop']==request.STATUS and not g['pending'],(
        hex(g['stop']),g['strict'][:1],g['instructions'])
    trace=g['trace']
    prefix=trace.index(REGISTER)
    assert prefix==84164 and trace.count(REGISTER)==1
    assert trace[trace.index(request.THREAD)+2]==request.STATUS
    # Public-access helpers exclude this private stack. Split the raw pair
    # stores into ordered 64-bit values before comparing the C spills.
    stack=[]
    for op,pc,a,n,v in g['accesses']:
        if op!='w' or pc not in STORES: continue
        assert n in (8,16)
        raw=bytes.fromhex(v)
        for i in range(0,n,8):
            stack.append((pc,a+i,int.from_bytes(raw[i:i+8],'little')))
    assert len(stack)==6
    f=g['frame']
    assert f['x'][9]==0
    return kernel,dict(words=g['instructions'],prefix=prefix,added=g['instructions']-prefix,
                       strict_added=trace.index(request.THREAD)-prefix,thread=at_thread,
                       stack=stack,sp=f['sp'],fp=f['x'][29],row=f['x'][20],logical=f['x'][21],
                       physical=f['x'][0],request=f['x'][16],operations=operations)
