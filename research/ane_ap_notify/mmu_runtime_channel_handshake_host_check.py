"""Separate finite post-ready host-consumer ABIs; no main-Bus continuation."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.arm64_const import *
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack,frame,REGS
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats,number
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_channel_handshake_check import Result as PrefixResult
from mmu_runtime_gpio_io_check import LeafBus,Missing,DEVICE

STACK,SP,RETURN=0x700000,0x700c00,0x900000
GPIO,MAPPER,OUT,DEST,POOL=0x600000,0x610000,0x620000,0x620100,0x630000
HOST,PHYS=0x20000000,0x10000000
GPIO_VT,MAPPER_VT=0xd41b0,0xd5280
MASK=(1<<64)-1
WINDOWS=((0x7478,0x7b24),(0x88d8,0x8998),(0x94a8,0x94b8),
         (0x3b73c,0x3ba30),(0x2c920,0x2c97c))
class Result(C.Structure):
    _fields_=[('base',PrefixResult)]+[(n,U)for n in
        'entry header physical_header ipc_descriptor map_length copy_destination copy_count diagnostic_string diagnostic_line mapping_calls unmapping_calls'.split()]

def definitions():
    return [dict(name=name,**options)for name,options in [
        ('valid-no-copy',dict(no_destination=True,count=0,capacity=12)),
        ('valid-vector9-clamped',dict(count=9,capacity=12)),
        ('valid-overlap-scalar5',dict(count=5,capacity=5,overlap=True)),
        ('invalid-null-ipc',dict(count=0,capacity=0,null_ipc=True)),
        ('invalid-extra-short',dict(count=0,capacity=0,short_extra=True)),
        ('missing-header60',dict(count=0,capacity=0,missing_header=True)),
        ('missing-third-output',dict(count=0,capacity=0,missing_output=True)),
    ]]

def finite_input(case,primary):
    memory={STACK+j:0xcc for j in range(0x2000)}
    for address,length in [(GPIO,0x50),(MAPPER,0x78),(OUT,0x80),(DEST,0x100),(HOST,0x200),(0x50ae38,8)]:
        memory.update((address+j,0xa5)for j in range(length))
    def put(address,value,width=8):memory.update(enumerate((value&MASK).to_bytes(width,'little'),address))
    for address,value in [(0x5085d0,GPIO),(0x508718,MAPPER),(0x508758,POOL),
        (GPIO,GPIO_VT),(GPIO+0x40,8),(GPIO+0x48,DEVICE),(MAPPER,MAPPER_VT),
        (MAPPER+0x48,0),(MAPPER+0x60,PHYS),(MAPPER+0x68,0x100000),(MAPPER+0x70,(PHYS-HOST)&MASK)]:put(address,value)
    # Only the four target vtable slots are primary file data. Object fields,
    # buffers, register arguments and port samples are explicit new software ABI.
    for address in [GPIO_VT+0x28,GPIO_VT+0x30,MAPPER_VT+0x28,MAPPER_VT+0x30]:
        memory.update(enumerate(primary[address],address))
    fields={0:0x32000000,8:0 if case.get('null_ipc')else 0x10020000,
        0x10:0x10030000,0x18:0x10000,0x20:0x10040000,
        0x28:0x80 if case.get('short_extra')else 0x400,0x30:0x23,0x38:0,0x40:0,0x48:0,
        0x50:0x800,0x58:0,0x60:0,0x68:case['count']}
    for offset,value in fields.items():put(HOST+offset,value,4 if offset in(0x30,0x68)else 8)
    for j in range(64):put(HOST+0x6c+4*j,0xa5000000+j,4)
    fp=SP+0xa0;destination=0 if case.get('no_destination')else(HOST+0x70 if case.get('overlap')else DEST)
    for offset,value in [(0x10,OUT+0x40),(0x18,OUT+0x30),(0x20,OUT+0x38),(0x28,destination),(0x30,OUT+0x48)]:put(fp+offset,value)
    put(OUT+0x48,case['capacity'])
    if case.get('missing_header'):
        for j in range(8):del memory[HOST+0x60+j]
    if case.get('missing_output'):
        for j in range(8):del memory[OUT+0x10+j]
    registers=[0x1110000000000000+j for j in range(31)]
    for index,value in {20:0x5085d0,21:OUT+0x20,22:0x100,23:OUT+8,24:OUT,25:OUT+0x10,26:OUT+0x18,27:0x10440,29:fp,30:RETURN}.items():registers[index]=value
    port=dict(read_observations=[dict(pc=0x88f4,address=DEVICE+4,width=4,value=0),
        dict(pc=0x88f4,address=DEVICE,width=4,value=PHYS)],
        write_admissions=[dict(pc=0x8954,address=DEVICE+24,width=4)for _ in range(6)],
        read_position=0,write_position=0,transactions=[],native_observation=False,
        backing='none; independent finite post-ready software ABI only')
    return dict(case=case,entry=0x7478,registers=registers,sp=SP,daif=0x200,
        ram=pack(memory),port=port,return_pc=RETURN,
        scope='separate interior7478 ABI; no native ready magic or main-Bus state imported',
        normal_memory='explicit software header/outputs/cached mapper fields and private CC stack',
        primary_vtable_slots=[hex(a)for a in primary],hardware_observation=False)

def original(code,data,extra_scratch_pages=()):
    bus=LeafBus(data['ram'],data['port']);uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={address&~0xfff for address in bus.memory}|{pc&~0xfff for pc in code}|{DEVICE&~0xfff,RETURN,0x34000,0x29000,0x9b000,0x2b000,0x95000,0x93000}|set(extra_scratch_pages)
    for page in pages:uc.mem_map(page,0x1000)
    for pc,word in code.items():uc.mem_write(pc,word)
    for row in data['ram']:uc.mem_write(number(row['address']),bytes.fromhex(row['data']))
    for reg,value in zip(REGS,data['registers'],strict=True):uc.reg_write(reg,value)
    for j in range(32):uc.reg_write(globals()['UC_ARM64_REG_Q'+str(j)],int.from_bytes(bytes([j+1])*16,'little'))
    uc.reg_write(UC_ARM64_REG_SP,data['sp']);uc.reg_write(UC_ARM64_REG_PC,data['entry']);uc.reg_write(UC_ARM64_REG_NZCV,0)
    def memory_hook(machine,access,address,width,value,_):
        pc=machine.reg_read(UC_ARM64_REG_PC)
        if access==UC_MEM_READ:
            content=bus.read(pc,address,width);machine.mem_write(address,content)
        else:
            if pc==0x7810 and width==16:
                base=machine.reg_read(REGS[11])-0x10;index=(address-base)//16
                assert index in(0,1)
                content=machine.reg_read(globals()['UC_ARM64_REG_Q'+str(index)]).to_bytes(16,'little')
            else:content=(value&((1<<(8*width))-1)).to_bytes(width,'little')
            bus.write(pc,address,content)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory_hook)
    initial=frame(uc);trace=[];status=missing=width=0;strict_frame=None
    for _ in range(3000):
        pc=uc.reg_read(UC_ARM64_REG_PC)
        if pc==RETURN:break
        if pc not in code:status=4;missing=pc;break
        before=frame(uc)
        try:uc.emu_start(pc,RETURN,count=1)
        except Missing as error:
            kind,_,missing,width=error.detail;status=1 if kind=='read'else 2;strict_frame=before;break
        trace.append([pc,code[pc].hex()])
    else:raise RuntimeError('finite new host-consumer instruction budget exhausted')
    final=strict_frame or frame(uc)
    return dict(status=status,stop=number(final['pc']),missing=missing,width=width,
        initial_frame=initial,frame=final,raw_Unicorn_frame=frame(uc),initial_ram=data['ram'],ram_overlay=pack(bus.memory),
        accesses=bus.accesses,strict=bus.strict,initial_device_io=data['port'],device_io=bus.port,trace=trace,
        instructions_retired=len(trace),original_word_engine='Unicorn AArch64, raw payload words',
        target_saved_before_C=True,main_runtime_replay=0,native_hardware_inputs=0)

def c_reference(library,data):
    memory=LeafBus(data['ram'],data['port']);errors=[];invokes=[]
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as error:errors.append(repr(error));return 0
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as error:errors.append(repr(error));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.missing=call.contents.target;out.contents.daif=data['daif'];return 0
    callbacks=Bus(None,read,read,write,Action());result=Result()
    status=library.runtime_channel_host_reference(C.byref(callbacks),data['entry'],(U*31)(*data['registers']),
        data['sp'],data['daif'],1,invoke,None,C.byref(result))
    return dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),errors=errors,invokes=invokes,
        accesses=memory.accesses,strict=memory.strict,ram_overlay=pack(memory.memory),device_io=memory.port)

def nonstack(rows):return[row for row in rows if not STACK<=row[2]<STACK+0x2000]
def nonstack_ram(rows):return{a:v for a,v in unpack(rows).items()if not STACK<=a<STACK+0x2000}

def check(args):
    args.output.mkdir(parents=True,exist_ok=True);cases=definitions()
    if not args.cached_reference:
        assert not(args.output/'source.json').exists()or args.finish_saved_new,'use --finish-saved-new for this incomplete new batch or --cached-reference for comparison only'
        save(args.output/'experiment.json',dict(
            hypothesis='post-ready7478 consumes explicit software GPIO1/0, really uses cached-range map/unmap, publishes all host fields, validates them and performs the count-limited copy before requesting the real IPC resource',
            cases=[c['name']for c in cases],main_runtime_replay=0,old_ABIs=0,native_hardware_inputs=0,
            source_input='separate finite software interior-function ABI, no native Bus or AP writer RAM',
            mapper_return_services=0,callee_write_replay=0,
            expected='valid paths reach actual34A70 pool acquisition; invalid and missing inputs preserve original diagnostics/fault PCs'))
        raw=args.payload.read_bytes();segments,_=image(raw)
        def primary_at(address,width):
            segment=next(row for row in segments if row[1]<=address and address+width<=row[1]+row[3])
            off=segment[2]+address-segment[1];return raw[off:off+width]
        words=[]
        for lo,hi in WINDOWS:
            words.extend([[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(primary_at(lo,hi-lo),lo)])
        primary={address:primary_at(address,8)for address in(GPIO_VT+0x28,GPIO_VT+0x30,MAPPER_VT+0x28,MAPPER_VT+0x30)}
        source=dict(payload=str(args.payload),windows=[list(r)for r in WINDOWS],words=words,
            vtable_slots={hex(a):b.hex()for a,b in primary.items()},entry='0x7478',native_Bus_continued=False)
        if(args.output/'source.json').exists():assert load(args.output/'source.json')==source,'retained raw source changed'
        else:save(args.output/'source.json',source)
        code={pc:bytes.fromhex(word)for pc,word,_,_ in words}
        for case in cases:
            data=finite_input(case,primary);input_path=args.output/(case['name']+'-input.json.gz')
            if input_path.exists():assert load(input_path)==data,'retained independent input changed'
            else:compressed(input_path,data)
            target_path=args.output/(case['name']+'-target.json.gz')
            if not target_path.exists():
                target=original(code,data);compressed(target_path,target)
        # Every raw original target is immutable on disk before the first C call.
        directory=Path(__file__).parent;library=args.output/'reference.so'
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(name+'.c'))for name in('mmu_runtime_channel_handshake','mmu_runtime_gpio_io','mmu_runtime_memory')]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_host_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_channel_host_reference.restype=C.c_int
        for case in cases:
            data=load(args.output/(case['name']+'-input.json.gz'))
            c_path=args.output/(case['name']+'-C.json.gz')
            if not c_path.exists():
                observed=c_reference(lib,data);compressed(c_path,observed)
    reports=[]
    for case in cases:
        name=case['name'];data=load(args.output/(name+'-input.json.gz'))
        target=load(args.output/(name+'-target.json.gz'));observed=load(args.output/(name+'-C.json.gz'));result=observed['result'];base=result['base']
        assert not observed['errors'],(name,observed['errors'])
        assert(observed['status'],base['status'],base['stop'],base['missing'],base['width'])==(target['status'],target['status'],target['stop'],target['missing'],target['width']),(name,base,target['status'],hex(target['stop']),hex(target['missing']))
        actual,wanted=beats(nonstack(observed['accesses'])),beats(nonstack(target['accesses']))
        if actual!=wanted:
            i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
            save(args.output/(name+'-first-access-difference.json'),dict(index=i,actual=actual[max(0,i-3):i+8],expected=wanted[max(0,i-3):i+8],counts=[len(actual),len(wanted)]))
            raise AssertionError((name,'complete ordered nonstack accesses',i,len(actual),len(wanted)))
        expected_ram=nonstack_ram(target['ram_overlay']);assert nonstack_ram(observed['ram_overlay'])==expected_ram,(name,'complete nonstack RAM')
        assert observed['device_io']==target['device_io'],(name,'complete Device ledger/transactions')
        assert observed['strict']==target['strict'],(name,'strict operation/address/width')
        assert not base['returned'] and base['daif']==data['daif']
        if target['status']==4:
            pending=base['pending'];assert pending['target']==target['stop']
            assert pending['pc']==target['trace'][-1][0] and pending['return_pc']==number(target['frame']['x'][30])
            for j,arg in enumerate(pending['arguments']):
                if pending['defined_argument_mask']&(1<<j):assert arg==number(target['frame']['x'][j]),(name,'pending ABI argument',j,arg,target['frame']['x'][j])
        reports.append(dict(name=name,status='PASS',instructions=target['instructions_retired'],stop=hex(target['stop']),
            strict_status=base['status'],copy_words=result['copy_count'],mapped_header=hex(result['header']),
            map_calls=result['mapping_calls'],unmap_calls=result['unmapping_calls'],
            ordered_nonstack_beats=len(actual),complete_nonstack_RAM_bytes=len(expected_ram),
            Device_reads=target['device_io']['read_position'],Device_writes=target['device_io']['write_position']))
    checks=dict(status='PASS_NEW_FINITE_CHANNEL_HOST_CONSUMER_C',cases=len(reports),rows=reports,
        new_original_instructions=sum(row['instructions']for row in reports),old_ABIs_rerun=0,
        native_Bus_continued=False,native_hardware_inputs=0,mapper_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',checks);print(checks);return checks

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-channel-host'))
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--cached-reference',action='store_true')
    parser.add_argument('--finish-saved-new',action='store_true',help='finish only missing new targets/C results after a failed batch')
    check(parser.parse_args())
