"""New live cache writer and strict maintenance ABIs; no old ancestor execution."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import arm64_const as A
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack,frame,REGS
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats,number
from mmu_runtime_gpio_io_check import LeafBus,Missing

STACK,SP,RETURN=0x700000,0x700c00,0x900000
WINDOWS=((0x94ac0,0x94c24),(0x958d0,0x9595c),(0x95974,0x95a08),
         (0xa53b8,0xa53c4),(0x93060,0x93160),(0xa5754,0xa575c),(0x93544,0x936d0))
class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes actions guard threshold line selected cache_requests'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

class Architecture:
    def __init__(self,data,instructions,code):
        self.profile=copy.deepcopy(data['architecture']);self.instructions=instructions;self.code=code
        self.events=[];self.strict=[];self.values={};self.selected=None
    def operation(self,kind,pc,operand):
        mnemonic,operands=self.instructions[pc];value=0;name=''
        if kind==8:
            assert mnemonic=='mrs'and operand==int.from_bytes(self.code[pc],'little')
            name=operands.split(', ')[1]
            if name=='ccsidr_el1':
                banks=self.profile.get('ccsidr_banks',{});key=str(self.selected)
                if key not in banks:raise KeyError(name)
                value=banks[key]
            else:value=self.profile['reads'][name]
        elif kind==9:
            assert mnemonic=='msr';name=operands.split(',')[0]
            if 'msr '+name not in self.profile['permit']:raise KeyError(name)
            assert name=='csselr_el1';self.selected=operand;self.values[name]=operand
        else:
            name=mnemonic+' '+operands.split(',')[0]if mnemonic=='dc'else mnemonic
            assert(kind,mnemonic)in[(3,'dsb'),(4,'isb'),(11,'dc'),(12,'dmb')]
            if name not in self.profile['permit']:raise KeyError(name)
        self.events.append([kind,pc,operand,value]);return value
    def state(self):return dict(selected=self.selected,values=self.values,profile=self.profile)

def original(code,instructions,data):
    memory=LeafBus(data['ram'],data['port']);arch=Architecture(data,instructions,code)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    for page in {a&~0xfff for a in memory.memory}|{a&~0xfff for a in code}|{RETURN}:
        uc.mem_map(page,0x1000)
    for pc,word in code.items():uc.mem_write(pc,word)
    for row in data['ram']:uc.mem_write(number(row['address']),bytes.fromhex(row['data']))
    for j,reg in enumerate(REGS):uc.reg_write(reg,0x11000000+j)
    for j in range(32):uc.reg_write(getattr(A,'UC_ARM64_REG_Q'+str(j)),int.from_bytes(bytes([j+1])*16,'little'))
    uc.reg_write(A.UC_ARM64_REG_SP,SP);uc.reg_write(REGS[30],RETURN);uc.reg_write(A.UC_ARM64_REG_PC,0x94ac0)
    initial=frame(uc);trace=[];status=missing=width=0;strict=None;stages=[];consumer=False
    def hook(machine,access,address,size,value,_):
        pc=machine.reg_read(A.UC_ARM64_REG_PC)
        if access==UC_MEM_READ:machine.mem_write(address,memory.read(pc,address,size))
        else:
            if size==16:
                operands=instructions[pc][1];reg=operands.split(',')[0]
                if reg.startswith('q'):value=machine.reg_read(getattr(A,'UC_ARM64_REG_Q'+reg[1:]))
                else:raise AssertionError((hex(pc),operands,size))
            memory.write(pc,address,(value&((1<<(8*size))-1)).to_bytes(size,'little'))
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    for _ in range(4000):
        pc=uc.reg_read(A.UC_ARM64_REG_PC)
        if pc==0x94c24:
            stages.append(dict(boundary=hex(pc),frame=frame(uc),ram=pack(memory.memory),architecture=arch.state(),
                               instructions=len(trace),access_count=len(memory.accesses)))
            if not data['consume']:break
            consumer=True
            # Explicit second function ABI, not a simulated branch in firmware.
            uc.reg_write(REGS[0],data['buffer']);uc.reg_write(REGS[1],data['length']);uc.reg_write(REGS[30],RETURN)
            uc.reg_write(A.UC_ARM64_REG_PC,0x95974);continue
        if pc==RETURN:break
        before=frame(uc)
        if pc not in code:status=4;missing=pc;strict=before;break
        mnemonic,operands=instructions[pc]
        if mnemonic in('mrs','msr','isb','dsb','dmb','dc'):
            kind={'mrs':8,'msr':9,'isb':4,'dsb':3,'dmb':12,'dc':11}[mnemonic]
            if mnemonic=='mrs':operand=int.from_bytes(code[pc],'little')
            elif mnemonic in('msr','dc'):operand=uc.reg_read(REGS[int(operands.rsplit('x',1)[1])])
            else:operand=0
            try:value=arch.operation(kind,pc,operand)
            except KeyError:
                status=3;missing=operand;strict=before;arch.strict.append([kind,pc,operand]);break
            if mnemonic=='mrs':uc.reg_write(REGS[int(operands.split(',')[0][1:])],value)
            uc.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            try:uc.emu_start(pc,RETURN,count=1)
            except Missing as error:
                access,_,missing,width=error.detail;status=1 if access=='read'else 2;strict=before;break
        trace.append([pc,code[pc].hex()])
    else:raise RuntimeError('new cache ABI finite budget')
    final=strict or frame(uc)
    return dict(status=status,stop=number(final['pc']),missing=missing,width=width,returned=not status,
        value=number(final['x'][0]),initial_frame=initial,frame=final,ram_overlay=pack(memory.memory),
        accesses=memory.accesses,strict=memory.strict,architecture=arch.state(),actions=arch.events,architecture_strict=arch.strict,
        device_io=memory.port,daif=data['daif'],trace=trace,instructions_retired=len(trace),stages=stages,
        consumer_entered=consumer,target_saved_before_C=True,original_word_engine='Unicorn ordinary target words; original privileged words use explicit strict software architecture interface',
        native_observation=False,old_ancestor_instructions_executed=0)

def reference(lib,data,instructions,code):
    memory=LeafBus(data['ram'],data['port']);arch=Architecture(data,instructions,code);errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:out[0]=arch.operation(kind,pc,operand);return 1
        except KeyError:arch.strict.append([kind,pc,operand]);return 0
        except Exception as e:errors.append(repr(e));return 0
    callbacks=Bus(None,read,read,write,action);r=Result()
    if data['consume']:
        status=lib.runtime_channel_cache_prepared_reference(C.byref(callbacks),data['buffer'],data['length'],RETURN,C.byref(r))
    else:status=lib.runtime_channel_cache_state_reference(C.byref(callbacks),0x94ac0,None,0x94c24,C.byref(r))
    return dict(status=status,result=plain(r),errors=errors,ram_overlay=pack(memory.memory),accesses=memory.accesses,
        strict=memory.strict,architecture=arch.state(),actions=arch.events,architecture_strict=arch.strict,
        device_io=memory.port,daif=data['daif'])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-cache-state'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    a.output.mkdir(exist_ok=True,parents=True)
    assert(a.output/'experiment.json').exists(),'hypothesis must be written before execution'
    raw=a.payload.read_bytes();segments,_=image(raw)
    def primary(address,length):
        s=next(s for s in segments if s[1]<=address and address+length<=s[1]+s[3]);o=s[2]+address-s[1]
        return raw[o:o+length]
    source_path=a.output/'source.json'
    names=['missing-CLIDR','missing-selected-CCSIDR','produced-range-missing-DC','produced-range-finite-requests','produced-whole-finite-requests']
    if not source_path.exists():
        words=[]
        for lo,hi in WINDOWS:words.extend([i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(primary(lo,hi-lo),lo))
        save(source_path,dict(payload=str(a.payload),UUID='ccdf9835-1b7b-3e14-b2f9-a57ed24f0167',windows=WINDOWS,words=words,
            cases=names,data=[dict(address=hex(x),data=primary(x,n).hex())for x,n in[(0xb4120,24),(0x950bc,16)]],
            live_writer='94AC0 MRS CLIDR ->94AF8 STR D0,D9D70; low uint32 LoC, next LoUU',
            startup_order='runtime DATA copy94AB8/95A0 returns94ABC; cache initializer94AC0..94C24 precedes VM/thread/configuration; no cold DATA guard substitutes live cache state',
            inheritance='D9D7C also feeds95960 alignment getter; old cold8 alignment prefix cannot be transported over a producer changing it',
            maintenance='95974 threshold dispatcher;959AC cache-line clean/invalidate;A53B8->93060 set/way',native_Bus_continued=False))
    source=load(source_path);code={pc:bytes.fromhex(word)for pc,word,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
    for index,name in enumerate(names):
        input_path=a.output/(name+'-input.json.gz');target=a.output/(name+'-target.json.gz')
        if not input_path.exists():
            assert not a.cached_reference
            memory={STACK+j:0xcc for j in range(0x2000)}
            memory.update((0xd9d68+j,0xcc)for j in range(0x5c))
            for row in source['data']:memory.update(enumerate(bytes.fromhex(row['data']),int(row['address'],0)))
            # Explicit software loader override input, not a copied final threshold.
            memory.update((0xda91b+j,0)for j in range(8))
            profile=dict(reads={}if index==0 else dict(clidr_el1=0x09000004,ctr_el0=0x80040004),
                ccsidr_banks={}if index<2 else {'0':2},permit=['msr csselr_el1','isb'])
            if index==3:profile['permit']+=['dc cvac','dsb']
            if index==4:profile['permit']+=['dmb','dc csw','dsb']
            data=dict(entry=0x94ac0,sp=SP,return_pc=RETURN,ram=pack(memory),daif=0x200,
                port=dict(read_observations=[],write_admissions=[],read_position=0,write_position=0,transactions=[]),
                architecture=profile,consume=index>=2,buffer=0x10020803,length=64 if index==4 else 33,
                origin='new independent finite software cache writer ABI; unspecified CC cache-table storage, primary code constants, explicit loader override0; no native RAM or payload backing imported',
                stages='94AC0..94C24 then explicit95974 function ABI'if index>=2 else'94AC0 initializer prefix',
                software_cache_profile='CLIDR09000004;CCSIDR2 means one set/one way/64B line;CTR80040004; values are chosen inputs, not measured ANE registers',
                action_semantics='finite software requests/receipts only; no claim of physical cache maintenance completion')
            compressed(input_path,data)
        if not target.exists():
            assert not a.cached_reference;compressed(target,original(code,ins,load(input_path)))
    if a.targets_only:
        print([(n,load(a.output/(n+'-target.json.gz'))['instructions_retired'])for n in names]);return
    if not a.cached_reference:
        library=a.output/'reference.so';d=Path(__file__).parent
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'mmu_runtime_channel_cache_state.c'),str(d/'mmu_runtime_memory.c'),'-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()))
        lib.runtime_channel_cache_state_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(Result)]
        lib.runtime_channel_cache_prepared_reference.argtypes=[C.POINTER(Bus),U,U,U,C.POINTER(Result)]
        for name in names:
            path=a.output/(name+'-C.json.gz')
            if not path.exists():compressed(path,reference(lib,load(a.output/(name+'-input.json.gz')),ins,code))
    rows=[]
    for name in names:
        t=load(a.output/(name+'-target.json.gz'));c=load(a.output/(name+'-C.json.gz'));r=c['result']
        assert not c['errors'],(name,c['errors'])
        assert(r['status'],r['stop'],r['missing'],r['width'])==(t['status'],t['stop'],t['missing'],t['width']),(name,r,t['status'],hex(t['stop']))
        def nonstack(accesses):return[x for x in accesses if not STACK<=x[2]<STACK+0x2000]
        actual,wanted=beats(nonstack(c['accesses'])),beats(nonstack(t['accesses']))
        if actual!=wanted:
            i=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
            save(a.output/(name+'-access-difference.json'),dict(index=i,actual=actual[max(0,i-2):i+5],expected=wanted[max(0,i-2):i+5],counts=[len(actual),len(wanted)]))
            raise AssertionError((name,'ordered accesses',i,len(actual),len(wanted)))
        def normal(rows):return{p:v for p,v in unpack(rows).items()if not STACK<=p<STACK+0x2000}
        assert normal(c['ram_overlay'])==normal(t['ram_overlay']),(name,'all nonstack RAM')
        for key in ['strict','architecture','actions','architecture_strict','device_io','daif']:assert c[key]==t[key],(name,key,c[key],t[key])
        if t['consumer_entered']and t['returned']:assert r['value']==t['value'],(name,'return value')
        rows.append(dict(name=name,status='PASS',new_original_words=t['instructions_retired'],stop=hex(t['stop']),missing=hex(t['missing']),
            ordered_nonstack_beats=len(actual),cache_requests=r['cache_requests'],architecture_actions=len(c['actions'])))
    checks=dict(status='PASS_LIVE_CACHE_WRITER_AND_MAINTENANCE',rows=rows,new_original_words=sum(x['new_original_words']for x in rows),
        old49898_ancestor_executed=0,native_register_observations=0,payload_backing_added=0,
        comparison='complete nonstack RAM and ordered reads/writes, strict stops, Device, DAIF and architecture banks/actions; function ABI, not full intermediate CPU-register equivalence')
    save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
