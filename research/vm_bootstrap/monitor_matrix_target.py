"""Original J717AP arm_init through boot CPU matrix feature publication."""
from unicorn import arm64_const as ar
import monitor_arm_matrix as matrix
import monitor_wfe_target as timer
from monitor_wfe_target import BASE,check

START=timer.STOP
STOP=BASE+0x814f8e0
ENTRY=BASE+0x815e2e0
RESUME=BASE+0x814f86c
UNKNOWN=BASE+0x815e3a8
ABSENT=BASE+0x815e3c4
LEVEL=BASE+0x7a65ca0
SECOND=BASE+0x7a65688
ENABLE=BASE+0x79d89e0
SME=BASE+0x7a66210
OUT=timer.ROOT/'matrix'
READS={0x815e2f4:(matrix.AMXIDR,'amxidr'),0x815e330:(matrix.MPIDR,'mpidr'),
       0x815e348:(matrix.ACTLR,'actlr'),0x814f8a0:(matrix.PFR1,'pfr1'),
       0x814f8b4:(matrix.CPACR,'cpacr')}


def bind(kernel,code):
    words,decoded=code
    cs=check.model.Cs(check.model.CS_ARCH_ARM64,check.model.CS_MODE_ARM)
    for start,end in ((START,STOP),(ENTRY,BASE+0x815e3ec),(BASE+0x7fc60c4,BASE+0x7fc60d0)):
        for pc in range(start,end,4):
            words[pc]=kernel.word(pc)[0]
            op=next(cs.disasm(words[pc],pc))
            decoded[pc]=op.mnemonic,op.op_str
    assert decoded[START+8]==('bl','#'+hex(ENTRY))
    assert decoded[BASE+0x815e2f4][0]=='mrs'
    diagnostic=check.model.section(kernel,BASE+0x705d04a,133)[0]
    assert diagnostic.startswith(b'Unknown AMX feature ID') and b'machine_routines_apple.c\0AMXIDR_EL1' in diagnostic


def declare(kernel,arg):
    for a,size in ((LEVEL,4),(SECOND,4),(ENABLE,1),(SME,4),(BASE+0x705b520,32)):
        data=check.model.section(kernel,a,size)[0]
        if size==32: assert data[8:].startswith(b'enable_sme\0')
        else: assert int.from_bytes(data,'little')==int(a==ENABLE)
        check.pe._admit(arg,a,data)


def steps(inputs,continuous):
    previous=timer.steps('software',None)
    def system(machine,pc,op,word,events):
        if pc in (*timer.APPLE,timer.START+12,timer.READ,timer.WRITE):
            return previous(machine,pc,op,word,events)
        offset=pc-BASE
        available=True
        recorded=False
        value=0
        if op=='mrs':
            bit,key=READS[offset]
            assert word&31==8
            available=bool(inputs.supplied&bit)
            # In the continuous run, leave every standard register on the
            # existing guest CPU. Only AMXIDR comes from an external fixture.
            recorded=bit==matrix.AMXIDR or not continuous
            if available and recorded:
                value=getattr(inputs,key)
                machine.reg_write(ar.UC_ARM64_REG_X8,value)
        elif op=='msr':
            rt=word&31
            assert rt in (0,8,31)
            if rt!=31: value=machine.reg_read(ar.UC_ARM64_REG_X0+rt)
            if offset in (0x815e3e4,0x815e340):
                available=bool(inputs.supplied&matrix.APPLE_WRITES)
                recorded=True
            elif offset in (0x814f8d0,0x814f8d4,0x814f8d8,0x814f8dc):
                available=bool(inputs.supplied&matrix.SME_WRITES)
                recorded=True
            else: assert offset in (0x7fc60c4,0x814f8c0)
        else: assert op=='isb'
        if available:
            if recorded: machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
            else:
                machine.emu_start(pc,0,count=1)
                if op=='mrs': value=machine.reg_read(ar.UC_ARM64_REG_X8)
            assert machine.reg_read(ar.UC_ARM64_REG_PC)==pc+4
        events.append((pc,value,word,available))
        return available
    return system


def run(arg,code,inputs,*,continuous=False,goal=STOP):
    g=check.dt.original(dict(arg,return_sentinel=goal),*code,system=steps(inputs,continuous))
    assert g['status'] in (0,3) and not g['pending'],(hex(g['stop']),g['strict'][:1])
    if not g['status']: assert g['stop']==goal
    trace=g['trace']
    prefix=trace.index(START)
    assert trace.count(ENTRY)==1 and trace[prefix+3]==ENTRY
    returned=RESUME in trace
    if returned:
        assert trace[trace.index(RESUME)-1]==BASE+0x7fc60cc and g['frame']['sp']==arg['sp']
    assert g['frame']['x'][22]==1
    if g['stop']==STOP:
        assert g['frame']['x'][19]==ENABLE and g['frame']['x'][20]==timer.BOOT_POINTER&~4095
    cells=check.ap.memory(g['blocks'])
    def data(addr,n): return bytes(cells[addr+i] for i in range(n))
    fields=[(pc,op,a,n,int.from_bytes(bytes.fromhex(v),'little')) for op,pc,a,n,v in g['accesses']
            if a in (LEVEL,SECOND,ENABLE,SME) or pc==BASE+0x814f870]
    actions=g['architecture_events']
    if continuous:
        assert prefix==59843 and actions[4][0]==timer.WRITE
        actions=actions[5:]
    return dict(stop=g['stop'],sp=g['frame']['sp'],returned=returned,words=g['instructions'],
                prefix=prefix,added=g['instructions']-prefix,actions=actions,fields=fields,
                boot=data(check.ap.BOOT_COPY,0x480),enable=data(ENABLE,1)[0],
                pair=[int.from_bytes(data(a,4),'little') for a in (LEVEL,SECOND)],
                sme=int.from_bytes(data(SME,4),'little'))


def original(inputs):
    kernel,arg,code,*_=timer.prepare()
    timer.bind(kernel,code)
    timer.declare(kernel,arg)
    bind(kernel,code)
    declare(kernel,arg)
    return run(arg,code,inputs,continuous=True),kernel,code


def control(kernel,code,boot,inputs,*,line=None,goal=STOP):
    ap=check.ap
    arg=dict(entry=START,registers=[0]*30+[START],sp=ap.SP,profile=1,architecture={},
             initial_q=bytes(512).hex(),initial_nzcv=0,blocks=[])
    def add(a,blob): arg['blocks'].append(dict(address=a,data=blob.hex()))
    data=bytearray(boot)
    if line is not None:
        assert len(line)<1024
        data[0x6c:0x46c]=line.ljust(1024,b'\0')
    add(ap.BOOT_COPY,data)
    add(timer.BOOT_POINTER,ap.BOOT_COPY.to_bytes(8,'little'))
    add(ap.STACK,bytes(0x8000))
    for a,n in ((BASE+0x8701790,32),(BASE+0x7fc6800,32),(BASE+0x7fc6940,16)):
        add(a,check.model.section(kernel,a,n)[0])
    declare(kernel,arg)
    return run(arg,code,inputs,goal=goal)
