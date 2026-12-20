"""Original arm_init and WFE event stream on the J717AP firmware projection."""
from monitor_cpu_chosen_target import BASE,ROOT,check,prepare
from unicorn import arm64_const as ar

START=BASE+0x814f82c
STOP=BASE+0x814f860
INVALID=BASE+0x814feb4
EVENTI=BASE+0x7a65290
BOOT_POINTER=BASE+0x7ad5568
CLOCK=BASE+0xaba45e8
FUNCTION=BASE+0x815d9c8
APPLE=(BASE+0x814f830,BASE+0x814f834)
READ=BASE+0x814f850
WRITE=BASE+0x814f85c
CNTKCTL=(3,0,14,1,0)
OUT=ROOT/'wfe'


def bind(kernel,instructions):
    words,decoded=instructions
    cs=check.model.Cs(check.model.CS_ARCH_ARM64,check.model.CS_MODE_ARM)
    for pc in (*range(START,STOP,4),*range(FUNCTION,BASE+0x815da88,4)):
        words[pc]=kernel.word(pc)[0]
        op=next(cs.disasm(words[pc],pc))
        decoded[pc]=op.mnemonic,op.op_str
    assert decoded[START+16]==('bl','#'+hex(FUNCTION))
    assert decoded[READ]==('mrs','x9, cntkctl_el1') and decoded[WRITE]==('msr','cntkctl_el1, x8')


def declare(kernel,arg):
    for a,n in ((BASE+0x705ce30,32),(EVENTI,4)):
        data,_=check.model.section(kernel,a,n)
        if a==EVENTI: assert data==b'\xff'*4
        else: assert data[4:].startswith(b'wfe_events_sec\0')
        check.pe._admit(arg,a,data)


def steps(mode,initial):
    def system(machine,pc,op,word,events):
        # Only Apple-specific writes go to a recording peripheral. The ISB
        # and architectural MRS/MSR run on the original Unicorn CPU.
        if pc in APPLE:
            assert op=='msr' and word&31==8
            events.append((pc,machine.reg_read(ar.UC_ARM64_REG_X8),word,mode!='strict'))
            if mode=='strict': return False
            machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
            return True
        if pc==READ and mode=='record':
            events.append((pc,0,word,False))
            return False
        assert pc in (START+12,READ,WRITE)
        if pc==READ and initial is not None:
            # Only the bounded, separate controls supply initial values.
            machine.cpr_write(*CNTKCTL,initial)
        machine.emu_start(pc,0,count=1)
        assert machine.reg_read(ar.UC_ARM64_REG_PC)==pc+4
        if pc==READ:
            value=machine.reg_read(ar.UC_ARM64_REG_X9)
            assert value==machine.cpr_read(*CNTKCTL)
        elif pc==WRITE:
            value=machine.reg_read(ar.UC_ARM64_REG_X8)
            assert value==machine.cpr_read(*CNTKCTL)
        else:
            assert op=='isb'
            value=0
        events.append((pc,value,word,True))
        return True
    return system


def run(arg,instructions,mode,initial=None,*,invalid=False):
    assert mode in ('strict','record','software')
    goal=INVALID if invalid else STOP
    guest=check.dt.original(dict(arg,return_sentinel=goal),*instructions,system=steps(mode,initial))
    stop={'strict':APPLE[0],'record':READ,'software':goal}[mode]
    assert guest['stop']==stop and guest['status']==(0 if mode=='software' else 3),(
        mode,hex(guest['stop']),guest['strict'][:1],guest['instructions'])
    assert not guest['pending'] and guest['frame']['sp']==arg['sp']
    trace=guest['trace']
    start=trace.index(START)
    assert trace.count(START)==1
    if mode=='software' and not invalid:
        assert trace[-1]==WRITE and guest['frame']['x'][30]==BASE+0x814f840
    cells=check.ap.memory(guest['blocks'])
    def read(a,n):
        return bytes(cells[a+i] for i in range(n))
    selected=[(pc,op,a,n,int.from_bytes(bytes.fromhex(data),'little'))
              for op,pc,a,n,data in guest['accesses']
              if pc in (BASE+0x815d9e0,BASE+0x815da30,BASE+0x815da78,BASE+0x814f844)]
    return dict(stop=stop,words=guest['instructions'],prefix=start,added=guest['instructions']-start,
                actions=guest['architecture_events'],fields=selected,sp=guest['frame']['sp'],
                boot=read(check.ap.BOOT_COPY,0x480),clock=read(CLOCK-0x48,200),
                eventi=int.from_bytes(read(EVENTI,4),'little'),
                boot_pointer=int.from_bytes(read(BOOT_POINTER,8),'little'))


def continuous():
    kernel,arg,instructions,*_=prepare()
    bind(kernel,instructions)
    declare(kernel,arg)
    target=run(arg,instructions,'software')
    assert target['prefix']==59411 and target['boot_pointer']==check.ap.BOOT_COPY
    return target,kernel,instructions


def control(kernel,instructions,source,mode,*,line=None,hz=None,initial=None,invalid=False):
    # Local ABI at the first timer instruction for negative and boundary
    # controls. Its clock and boot bytes come from the continuous producer.
    ap=check.ap
    arg=dict(entry=START,registers=[0]*30+[START],sp=ap.SP,profile=1,architecture={},
             initial_q=bytes(512).hex(),initial_nzcv=0,blocks=[])
    def add(a,data):
        arg['blocks'].append(dict(address=a,data=data.hex()))
    boot=bytearray(source['boot'])
    if line is not None:
        assert len(line)<1024
        boot[0x6c:0x46c]=line.ljust(1024,b'\0')
    add(ap.BOOT_COPY,boot)
    add(BOOT_POINTER,source['boot_pointer'].to_bytes(8,'little'))
    clock=bytearray(source['clock'])
    if hz is not None: clock[0x48:0x50]=hz.to_bytes(8,'little')
    add(CLOCK-0x48,clock)
    add(ap.STACK,bytes(0x8000))
    for a,n in ((BASE+0x8701790,32),(BASE+0x7fc6800,32),(BASE+0x7fc6940,16)):
        add(a,check.model.section(kernel,a,n)[0])
    declare(kernel,arg)
    return run(arg,instructions,mode,initial,invalid=invalid)
