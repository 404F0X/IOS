"""New memset function ABIs against target words, including real Unicorn ZVA."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import arm64_const as A
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack,frame,REGS
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats
from mmu_runtime_gpio_io_check import LeafBus,Missing

STACK,SP,ARENA,RETURN=0x700000,0x700c00,0x600000,0x900000
class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes actions'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def definitions():
    rows=[('zero0',0,0,0),('byte1',0xa5,1,0),('byte7',0x1a5,7,3),
        ('byte8',0x7e,8,1),('byte63',0xff,63,5),('zero64',0,64,0),
        ('byte65',0x12,65,3),('zero129',0x100,129,1),('byte1023',0x81,1023,31),
        ('byte1024',0xfe,1024,0),('zero1024',0,1024,0),('zero1093',0,1093,3),
        ('missing-write8',0x55,8,0),('missing-zva',0,1024,0)]
    return [dict(name=n,byte=b,length=l,offset=o,zva_profile=n!='missing-zva',
        missing_write=n=='missing-write8')for n,b,l,o in rows]

def input_for(case):
    memory={ARENA+j:0xa5 for j in range(0x2000)}
    memory.update((STACK+j,0xcc)for j in range(0x2000))
    if case['missing_write']:
        for j in range(8):del memory[ARENA+j]
    return dict(case=case,destination=ARENA+case['offset'],ram=pack(memory),
        port=dict(read_observations=[],write_admissions=[],read_position=0,write_position=0,transactions=[]),
        architecture=dict(profile='explicit Unicorn MAX EL1/DCZID4'if case['zva_profile']else'no ZVA interface',
            native_observation=False,DCZID_EL0=4 if case['zva_profile']else None),
        entry=0x935b4,sp=SP,return_pc=RETURN,native_runtime_imported=False)

def original(code,data):
    bus=LeafBus(data['ram'],data['port']);uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);uc.reg_write(A.UC_ARM64_REG_PSTATE,0x204)
    assert uc.cpr_read(3,3,0,0,7)==4
    for page in{a&~0xfff for a in bus.memory}|{ARENA,0x93000,RETURN}:uc.mem_map(page,0x1000)
    for pc,word in code.items():uc.mem_write(pc,word)
    for row in data['ram']:uc.mem_write(int(row['address'],0),bytes.fromhex(row['data']))
    for j,reg in enumerate(REGS):uc.reg_write(reg,0x1110000000000000+j)
    for reg,value in [(REGS[0],data['destination']),(REGS[1],data['case']['byte']),
        (REGS[2],data['case']['length']),(REGS[30],RETURN),(A.UC_ARM64_REG_SP,SP),
        (A.UC_ARM64_REG_PC,0x935b4)]:uc.reg_write(reg,value)
    initial=frame(uc)
    def hook(machine,access,address,width,value,_):
        pc=machine.reg_read(A.UC_ARM64_REG_PC)
        if access==UC_MEM_READ:
            content=bus.read(pc,address,width);machine.mem_write(address,content)
        else:
            if pc==0x935b4 and width==16:content=machine.reg_read(REGS[29]).to_bytes(8,'little')+RETURN.to_bytes(8,'little')
            elif pc==0x93588:content=bytes(width)
            elif width==16:content=machine.reg_read(REGS[1]).to_bytes(8,'little')*2
            else:content=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            bus.write(pc,address,content)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    trace=[];events=[];status=missing=width=0;strict=None
    for _ in range(2000):
        pc=uc.reg_read(A.UC_ARM64_REG_PC)
        if pc==RETURN:break
        assert pc in code,hex(pc)
        before=frame(uc)
        if pc==0x93588:
            address=uc.reg_read(REGS[3])
            if not data['case']['zva_profile']:
                status,missing,width,strict=3,address,64,before;break
            events.append(dict(pc=pc,kind=10,address=address))
        try:uc.emu_start(pc,RETURN,count=1)
        except Missing as error:
            kind,_,missing,width=error.detail;status=1 if kind=='read'else 2;strict=before;break
        trace.append([pc,code[pc].hex()])
    else:raise RuntimeError('finite memset budget exhausted')
    final=strict or frame(uc)
    return dict(status=status,stop=int(final['pc'],0),missing=missing,width=width,
        initial_frame=initial,frame=final,ram=pack(bus.memory),accesses=bus.accesses,
        events=events,trace=trace,instructions_retired=len(trace),target_saved_before_C=True,
        ZVA='actual original DC ZVA words execute in Unicorn MAX at EL1; observed DCZID_EL0=4',
        parent_replay=0,native_hardware_inputs=0)

def reference(lib,data):
    bus=LeafBus(data['ram'],data['port']);errors=[];events=[]
    @Read
    def read(_,pc,address,width,value):
        try:value[0]=int.from_bytes(bus.read(pc,address,width),'little');return 1
        except Missing:return 0
    @Write
    def write(_,pc,address,width,value):
        try:bus.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,address,value):
        assert(kind,pc)==(10,0x93588)
        if not data['case']['zva_profile']:return 0
        assert address%64==0
        bus.write(pc,address,bytes(64));events.append(dict(pc=pc,kind=kind,address=address));value[0]=0;return 1
    result=Result();callbacks=Bus(None,read,read,write,action)
    status=lib.runtime_memory_fill(C.byref(callbacks),data['destination'],data['case']['byte'],
        data['case']['length'],RETURN,C.byref(result))
    return dict(status=status,result=plain(result),accesses=bus.accesses,ram=pack(bus.memory),events=events,errors=errors)

def check(args):
    args.output.mkdir(parents=True,exist_ok=True);cases=definitions()
    def outside(rows):return[row for row in rows if not STACK<=row[2]<STACK+0x2000]
    def normal(rows):return{a:v for a,v in unpack(rows).items()if not STACK<=a<STACK+0x2000}
    if not args.cached_reference:
        raw=args.payload.read_bytes();segments,_=image(raw)
        segment=next(r for r in segments if r[1]<=0x93544<r[1]+r[3]);offset=segment[2]+0x93544-segment[1]
        words={pc:raw[offset+pc-0x93544:offset+pc-0x93544+4]for pc in range(0x93544,0x936d0,4)}
        save(args.output/'experiment.json',dict(hypothesis='935B4 full memset including byte mask, paired overlapping stores and explicit64B ZVA matches original words on finite new ABI inputs',
            cases=cases,old_ABIs=0,native_Bus_continued=False,callee_services=0))
        save(args.output/'source.json',dict(payload=str(args.payload),words=[[hex(pc),word.hex()]for pc,word in words.items()]))
        for case in cases:
            inp=args.output/(case['name']+'-input.json.gz');target=args.output/(case['name']+'-target.json.gz')
            if not inp.exists():compressed(inp,input_for(case))
            if not target.exists():compressed(target,original(words,load(inp)))
        library=args.output/'reference.so'
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_suffix('.c')).replace('_check.c','.c'),'-o',str(library)]
        built=subprocess.run(command,capture_output=True,text=True);(args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_memory_fill.argtypes=[C.POINTER(Bus),U,U,U,U,C.POINTER(Result)]
        for case in cases:
            path=args.output/(case['name']+'-C.json.gz')
            if not path.exists():compressed(path,reference(lib,load(args.output/(case['name']+'-input.json.gz'))))
    rows=[]
    def architectural_accesses(accesses,events,native):
        """DC ZVA is one64B action; QEMU repeats first-byte hooks."""
        result=[];index=event_index=0;receipts=[];source=outside(accesses)
        while index<len(source):
            row=source[index]
            if row[1]!=0x93588:result.append(row);index+=1;continue
            event=events[event_index];base=event['address'];group=[]
            while index<len(source)and source[index][1]==0x93588 and base<=source[index][2]<base+64:
                group.append(source[index]);index+=1
            expected=[['w',0x93588,base,64,'00'*64]]
            if native:
                byte_writes=[['w',0x93588,base+j,1,'00']for j in range(64)]
                extra=group[:-64]
                assert 0<=len(extra)<=4 and extra==[byte_writes[0]]*len(extra)and group[-64:]==byte_writes,('DC ZVA hook shape',event_index,group)
                receipts.append(dict(pc='0x93588',address=hex(base),raw_hooks=len(group),
                    operation='one actual DC ZVA instruction, one64B architectural write',
                    extra_first_byte_hooks=len(extra),original_raw_accesses_preserved=True))
            else:assert group==expected,('C Bus64B ZVA action',group)
            result.extend(expected);event_index+=1
        assert event_index==len(events)
        return beats(result),receipts
    for case in cases:
        name=case['name'];data=load(args.output/(name+'-input.json.gz'))
        target=load(args.output/(name+'-target.json.gz'));observed=load(args.output/(name+'-C.json.gz'));result=observed['result']
        assert not observed['errors'],observed['errors']
        assert [observed['status'],result['stop'],result['missing'],result['width']]==[target['status'],target['stop'],target['missing'],target['width']],(name,result,target)
        assert normal(observed['ram'])==normal(target['ram']),(name,'all nonstack RAM')
        actual,_=architectural_accesses(observed['accesses'],observed['events'],False)
        wanted,receipts=architectural_accesses(target['accesses'],target['events'],True)
        if receipts:save(args.output/(name+'-ZVA-hook-receipt.json'),receipts)
        assert actual==wanted,(name,'ordered memory accesses')
        assert observed['events']==target['events'] and result['actions']==len(target['events'])
        assert result['value']==data['destination']
        assert bool(result['returned'])==(target['status']==0)
        rows.append(dict(name=name,status='PASS',instructions=target['instructions_retired'],writes=result['writes'],ZVA_actions=result['actions'],stop=hex(result['stop'])))
    checks=dict(status='PASS_NEW_MEMSET_ORIGINAL_AND_C',cases=len(rows),rows=rows,
        original_instructions=sum(r['instructions']for r in rows),native_hardware_inputs=0,old_ABIs_rerun=0)
    save(args.output/'checks.json',checks);print(checks)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-runtime-memory'))
    p.add_argument('--cached-reference',action='store_true');check(p.parse_args())
