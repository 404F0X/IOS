"""97218 independent function ABIs: finite Device ports, original words before C.

Every byte of software input is declared here. Device observations and write
sinks are separate ordered transactions, never ordinary RAM or inferred state.
Saved targets are reused when only the C implementation/checker is changed.
"""
from __future__ import annotations
import argparse, copy, ctypes as C, json, subprocess
from pathlib import Path
import mmu_runtime_timer_check as t
from mmu_runtime_cache_controller_check import U, Read, Write, Action, Bus, Result, Invoke

RECEIVER, TABLE, POINTERS = 0x500000, 0x501000, 0x502000
BASE, STACK, SP, RETURN = 0x10000000, 0x800000, 0x80ff00, 0x900000
RANGES = ((0x97218,0x9739c),(0xa5398,0xa53b0),(0x936d0,0x93828),(0x94660,0x94718))
ARCH = {0x94670:(1,2),0x97254:(1,1),0x9736c:(3,0),0x97370:(4,0),
        0x9737c:(2,1),0x97384:(1,1),0x94708:(2,2)}

class Missing(Exception): pass

def put(memory,address,value,width):
    memory.update(enumerate(value.to_bytes(width,'little'),address))

def entry(version,wide,descriptors,count=None):
    return dict(version=version,wide=wide,descriptors=descriptors,
                count=len(descriptors) if count is None else count)

def transaction(operation,pc,address,width,value=None):
    row=dict(operation=operation,pc=pc,address=address,width=width)
    if value is not None: row['value']=value
    return row

def rmw(wide,offset,old):
    n=8 if wide else 4
    address=BASE+(offset&0xffffffff)
    return [transaction('r',0x97350 if wide else 0x97300,address,n,old),
            transaction('w',0x97364 if wide else 0x97314,address,n)]

def cases():
    return [
      dict(name='word32-count-and-uxtw',daif=0x80,entries=[entry(1,False,
           [(0x07fffff8,0x00ff00ff,0x00120034),(0x40,0,0)],1)],
           port=rmw(False,-8,0xa5a55a5a),expect=dict(status=0,transactions=2)),
      dict(name='word64-sentinel',daif=0x80,entries=[entry(3,True,
           [(0x28,0x00ff0000ffff0000,0x0012000000340000),(0x87ffffff,0,0)],3)],
           port=rmw(True,0x28,0xa5a55a5af0f00f0f),expect=dict(status=0,transactions=2)),
      dict(name='mixed-highest-version-first-tie',daif=0x40,entries=[
           entry(1,False,[(0x10,0,0x11)]),entry(7,False,[(0x20,0xff00,0x1200)]),
           entry(7,False,[(0x30,0,0x33)]),entry(260,False,[(0x40,0,0x44)]),
           entry(2,True,[(0x50,0,0x55)]),entry(9,True,[(0x60,0xff0000000000,0x120000000000)])],
           port=rmw(False,0x20,0x87654321)+rmw(True,0x60,0x123456789abcdef0),
           expect=dict(status=0,transactions=4)),
      dict(name='signed-negative-table-count',daif=0x80,entries=[],table_count=0xffffffff,
           port=[],expect=dict(status=0,transactions=0)),
      dict(name='missing-device-read32',daif=0x80,entries=[entry(1,False,[(0x70,0xf0,3)])],
           port=[],expect=dict(status=1,stop=0x97300,missing=BASE+0x70,width=4,transactions=0)),
      dict(name='missing-device-write64',daif=0x80,entries=[entry(1,True,[(0x80,0xf000000000,0x300000000)])],
           port=rmw(True,0x80,0x8765432101234567)[:1],
           expect=dict(status=2,stop=0x97364,missing=BASE+0x80,width=8,transactions=1)),
    ]

def seed(case):
    memory={}
    for address,size in ((RECEIVER,0x20),(TABLE,16),(POINTERS,max(8,len(case['entries'])*8))):
        memory.update({address+j:0xcc for j in range(size)})
    put(memory,RECEIVER+8,BASE,8);put(memory,TABLE,POINTERS,8)
    put(memory,TABLE+8,case.get('table_count',len(case['entries'])),4)
    put(memory,0xdaa0f,4,4);put(memory,0xdaa13,0xffffffff,4);put(memory,0xb0380,0,1)
    for i,e in enumerate(case['entries']):
        address=0x503000+i*0x100;put(memory,POINTERS+i*8,address,8)
        # Include a readable final raw tag because native code checks it before count.
        size=8+(len(e['descriptors'])+1)*(20 if e['wide'] else 12)
        memory.update({address+j:0xcc for j in range(size)})
        put(memory,address+1,int(e['wide']),1);put(memory,address+3,e['count'],1)
        put(memory,address+4,e['version'],4)
        cursor=address+8
        for raw,clear,set_bits in e['descriptors']:
            put(memory,cursor,raw,4);n=8 if e['wide'] else 4
            put(memory,cursor+4,clear,n);put(memory,cursor+4+n,set_bits,n);cursor+=4+n*2
        put(memory,cursor,0x07ffffff,4)
    return memory

class Port:
    def __init__(self,plan):self.plan=copy.deepcopy(plan);self.position=0;self.transactions=[]
    def access(self,operation,pc,address,width,value=None):
        request=transaction(operation,pc,address,width)
        if self.position==len(self.plan):raise Missing(request)
        expected=self.plan[self.position]
        if any(request[k]!=expected[k] for k in request):raise Missing(request)
        if operation=='r':value=expected['value']
        elif 'value' in expected and value!=expected['value']:raise Missing(request)
        self.transactions.append(request|dict(value=value));self.position+=1;return value
    def snapshot(self):return dict(plan=self.plan,position=self.position,transactions=self.transactions)

def device(address):return BASE<=address<BASE+(1<<32)

def original(code,case,memory):
    live=dict(memory);uc=t.Uc(t.UC_ARCH_ARM64,t.UC_MODE_ARM)
    uc.ctl_set_cpu_model(t.UC_CPU_ARM64_MAX)
    pages={p&~0xfff for p in code}|{p&~0xfff for p in memory}|{RETURN}
    pages.update(range(STACK,STACK+0x10000,0x1000))
    # Transport pages contain no declared Device RAM. Also map expected missing accesses.
    pages.update((BASE+(d[0]&0x07ffffff if d[0]&0x04000000==0 else
                        ((d[0]&0x07ffffff)-0x08000000)&0xffffffff))&~0xfff
                 for e in case['entries'] for d in e['descriptors'] if (d[0]<<5)&0xffffffff!=0xffffffe0)
    for row in case['port']:pages.add(row['address']&~0xfff)
    for page in sorted(pages):uc.mem_map(page,0x1000)
    for pc,data in code.items():uc.mem_write(pc,data)
    for row in t.pack(memory):uc.mem_write(int(row['address'],0),bytes.fromhex(row['data']))
    uc.mem_write(STACK,b'\xcc'*0x10000)
    for i,r in enumerate(t.REGS):uc.reg_write(r,0x1110000000000000+i)
    uc.reg_write(t.REGS[0],RECEIVER);uc.reg_write(t.REGS[1],TABLE)
    uc.reg_write(t.REGS[29],SP);uc.reg_write(t.REGS[30],RETURN)
    uc.reg_write(t.UC_ARM64_REG_SP,SP);uc.reg_write(t.UC_ARM64_REG_PC,0x97218)
    initial=t.frame(uc);port=Port(case['port']);accesses=[];actions=[];trace=[]
    daif=case['daif'];status=missing=width=0
    def access(machine,operation,address,size,value,_):
        nonlocal status,missing,width
        pc=machine.reg_read(t.UC_ARM64_REG_PC);kind='r' if operation==16 else 'w'
        if STACK<=address<STACK+0x10000:return
        try:
            if device(address):
                v=port.access(kind,pc,address,size,value&((1<<(size*8))-1))
                if kind=='r':machine.mem_write(address,v.to_bytes(size,'little'))
                data=v.to_bytes(size,'little')
            else:
                if any(address+j not in live for j in range(size)):raise Missing()
                if kind=='r':data=bytes(live[address+j]for j in range(size))
                else:data=(value&((1<<(size*8))-1)).to_bytes(size,'little');live.update(enumerate(data,address))
            accesses.append([kind,pc,address,size,data.hex()])
        except Missing:
            status=1 if kind=='r' else 2;missing=address;width=size;raise
    uc.hook_add(t.UC_HOOK_MEM_READ|t.UC_HOOK_MEM_WRITE,access)
    for _ in range(2000):
        pc=uc.reg_read(t.UC_ARM64_REG_PC)
        if pc==RETURN:break
        if pc not in code:status=5;missing=pc;break
        if pc in (0x9466c,0x97250,0x97374):
            uc.reg_write(t.REGS[9 if pc==0x97374 else 8],daif)
            uc.reg_write(t.UC_ARM64_REG_PC,pc+4)
        elif pc in ARCH:
            kind,operand=ARCH[pc]
            actions.append(dict(kind=kind,pc=pc,operand=operand,result=0))
            if kind==1:daif|=operand<<6
            elif kind==2:daif&=~(operand<<6)
            uc.reg_write(t.UC_ARM64_REG_PC,pc+4)
        else:
            try:uc.emu_start(pc,RETURN,count=1)
            except Missing:break
        trace.append([pc,code[pc].hex()])
    else:raise AssertionError('instruction budget exceeded')
    frame=t.frame(uc);stop=int(frame['pc'],0)
    if status==0:
        assert stop==RETURN
        assert frame['x'][19:30]==initial['x'][19:30] and int(frame['sp'],0)==SP
    return dict(status=status,stop=stop,missing=missing,width=width,daif=daif,
                returned=int(status==0),frame=frame,initial_frame=initial,
                initial_ram=t.pack(memory),final_ram=t.pack(live),accesses=accesses,
                actions=actions,port=port.snapshot(),trace=trace)

def reference(lib,case,memory):
    live=dict(memory);port=Port(case['port']);accesses=[];actions=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            if device(address):value=port.access('r',pc,address,width)
            else:
                if any(address+j not in live for j in range(width)):return 0
                value=int.from_bytes(bytes(live[address+j]for j in range(width)),'little')
            out[0]=value;accesses.append(['r',pc,address,width,value.to_bytes(width,'little').hex()]);return 1
        except Missing:return 0
        except Exception as e:errors.append(str(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            if device(address):port.access('w',pc,address,width,value)
            else:
                if any(address+j not in live for j in range(width)):return 0
                live.update(enumerate(value.to_bytes(width,'little'),address))
            accesses.append(['w',pc,address,width,value.to_bytes(width,'little').hex()]);return 1
        except Missing:return 0
        except Exception as e:errors.append(str(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        if ARCH.get(pc)!=(kind,operand):errors.append(['action',kind,pc,operand]);return 0
        actions.append(dict(kind=kind,pc=pc,operand=operand,result=0));out[0]=0;return 1
    @Invoke
    def invoke(_,call,out):errors.append(['unexpected callee',call[0].target]);return 0
    bus=Bus(None,read,read,write,action);result=Result()
    status=lib.runtime_cache_controller_tuning(C.byref(bus),RECEIVER,TABLE,case['daif'],invoke,None,C.byref(result))
    assert status==result.status
    return {n:getattr(result,n)for n in ('status','stop','missing','width','daif','returned')}|dict(
        final_ram=t.pack(live),accesses=accesses,actions=actions,port=port.snapshot(),errors=errors)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--payload',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True);definitions=json.loads(json.dumps(cases()))
    t.save(args.output/'experiment.json',dict(
        hypothesis='97218 selects the highest eligible per-width table then performs exact32/64 Device RMWs with strict finite I/O boundaries',
        inputs='independent software receiver, table, selector=FFFFFFFF, inactive IRQ accounting and separate finite Device observations/sinks',
        native_observation=False,parent_guest_replay=0,old_ABIs_replayed=0,
        RAM_scope='all declared software bytes; private ABI stack is UC transport and callee-saved/SP invariants are checked',
        expected_comparison='full declared RAM, ordered normal/Device byte accesses, port journal, architecture actions, DAIF and exact strict stop',
        cases=definitions))
    raw=args.payload.read_bytes();image=t.macho(raw);code={};cs=t.Cs(t.CS_ARCH_ARM64,t.CS_MODE_ARM)
    for start,end in RANGES:
        for instruction in cs.disasm(t.read_va(raw,image['segments'],start,end-start),start):
            code[instruction.address]=bytes(instruction.bytes)
    t.save(args.output/'source.json',dict(uuid=image['uuid'],payload=str(args.payload),
        words=[dict(pc=hex(pc),bytes=bytes(data).hex())for pc,data in sorted(code.items())]))
    targets=[];new_words=0
    for case in definitions:
        path=args.output/(case['name']+'-target.json.gz');memory=seed(case)
        if path.exists():
            target=t.load_json(path);assert target['case']==case and target['initial_ram']==t.pack(memory)
        else:
            target=original(code,case,memory);new_words+=len(target['trace'])
            t.save(path,dict(case=case,native_observation=False,**target))
        expected=case['expect']
        for name,value in expected.items():
            assert (target['port']['position']if name=='transactions'else target[name])==value,(case['name'],name)
        targets.append((case,memory,target))
    # Every original target is durable before loading or calling the C model.
    library_path=args.output/'reference.so';directory=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
        str(directory/name)for name in ('mmu_runtime_cache_controller.c','mmu_runtime_device_mapper.c','mmu_runtime_callbacks.c')]+['-o',str(library_path)]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library_path.resolve()))
    lib.runtime_cache_controller_tuning.argtypes=[C.POINTER(Bus),U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for case,memory,target in targets:
        observed=reference(lib,case,memory);t.save(args.output/(case['name']+'-C.json.gz'),observed)
        assert not observed['errors'],observed['errors']
        for name in ('status','missing','width','daif','returned','final_ram','actions','port'):
            assert target[name]==observed[name],(case['name'],name,target[name],observed[name])
        if target['status']:assert target['stop']==observed['stop'],(case['name'],'stop')
        assert target['accesses']==observed['accesses'],(case['name'],'ordered accesses including width')
        rows.append(dict(name=case['name'],status='PASS',instructions=len(target['trace']),
                         target_status=target['status'],stop=hex(target['stop']),
                         Device_transactions=target['port']['position']))
    report=dict(status='PASS_TUNABLES_FUNCTION_ABIS',cases=rows,
        new_original_instructions=sum(r['instructions']for r in rows),
        original_instructions_executed_this_invocation=new_words,
        saved_original_instructions=sum(r['instructions']for r in rows),
        main_guest_invocations=0,old_ABIs_replayed=0)
    t.save(args.output/'checks.json',report);print(report)

if __name__=='__main__':main()
