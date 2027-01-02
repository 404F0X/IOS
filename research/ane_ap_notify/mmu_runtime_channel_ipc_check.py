"""New finite IPC continuation/pool/deferred-map/descriptor original-word cases."""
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
from mmu_runtime_gpio_io_check import LeafBus,Missing,DEVICE
from mmu_runtime_channel_handshake_host_check import STACK,MASK,GPIO,MAPPER,OUT,POOL,HOST,PHYS

QUEUE,CELLS,MUTEX,CURRENT,REGISTRY,SPACE,RECORDS,HEAP,CHUNK=0x631000,0x632000,0x633000,0x640000,0x641000,0x650000,0x651000,0x660000,0x661000
IPC=0x10020000
WINDOWS=((0x2c920,0x2cd1c),(0x34a70,0x34a98),(0x3464c,0x346ec),
    (0x9a5d4,0x9a68c),(0x9a83c,0x9a890),(0x99ed4,0x99ef4),
    (0x9baa8,0x9bb28),(0x9b964,0x9b990),(0x9a97c,0x9aa10),
    (0x2f0b0,0x2f1cc),(0x9c040,0x9c150),(0x9c334,0x9c350),(0x9bf28,0x9bf84),(0x968a4,0x96914),
    (0x94660,0x94718),(0xa5068,0xa5070),(0xa51d0,0xa51d8),(0xa51e4,0xa51ec),
    (0xa56f8,0xa5704),(0xa57b0,0xa57c4),(0xa5368,0xa5380),
    (0x936d0,0x93828),(0x5700,0x58dc),(0x5524,0x5674),(0x7984,0x7a54),
    (0x88d8,0x8998),(0x6cd8,0x6f5c),(0x93ac8,0x93b4c),(0x940b4,0x94138),
    (0x9a210,0x9a4bc),(0xa5680,0xa5690),(0xa563c,0xa5654),(0xa54a4,0xa54ac))
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value stop missing width daif reads writes actions allocations mapper mutex resource address_space record mapped_address descriptors descriptor_count channel_table scratch visited'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]


def fixture(parent,primary,recursive=False):
    data=copy.deepcopy(parent);ram=unpack(data['ram'])
    def reserve(address,size,byte=0xcc):ram.update((address+j,byte)for j in range(size))
    def put(address,value,width=8):ram.update(enumerate((value&((1<<(width*8))-1)).to_bytes(width,'little'),address))
    for address,size in [(POOL,0x58),(QUEUE,0x30),(CELLS,18),(MUTEX,0x18),(CURRENT,0x40),(REGISTRY,16),
        (SPACE,0x60),(RECORDS,4*0x58),(HEAP,0xa0),(CHUNK,0x4008),(IPC,0x800),(0x4b81a0,16)]:reserve(address,size)
    for address,value,width in [(POOL+0x40,1,4),(POOL+0x4c,0,4),(POOL+0x50,QUEUE,8),
        (QUEUE,2,4),(QUEUE+8,8,8),(QUEUE+0x10,0,4),(QUEUE+0x14,1,4),(QUEUE+0x18,CELLS,8),
        (QUEUE+0x20,0,8),(QUEUE+0x28,0,8),(CELLS,1,1),(CELLS+1,MUTEX,8),(CELLS+9,0,1),
        (MUTEX,CURRENT if recursive else 0,8),(MUTEX+8,0,8),(MUTEX+0x10,2 if recursive else 0,8),
        (0xd9e28,CURRENT,8),(CURRENT+0x10,1,8),(REGISTRY+8,CURRENT,8),
        (0x50ae18,2,4),(0x50ae10,REGISTRY,8),(0x50a5a0,0,4),(0x50ab18,0,8),
        (MAPPER+0x40,0,1),(MAPPER+0x48,MUTEX if recursive else 0,8),(MAPPER+0x58,SPACE,8),
        (SPACE,0xd4da0,8),(SPACE+8,RECORDS,8),(SPACE+0x10,4,8),(SPACE+0x18,0,8),
        (SPACE+0x20,0,8),(SPACE+0x28,0,8),(SPACE+0x5c,0,1),
        (0x50a408,HEAP,8),(0x50a418,0,8),(0xd9cb0,0xbaadd00d,8),
        (HEAP+0x90,CHUNK,8),(CHUNK,0x4001,8),(CHUNK+8,0,8),(CHUNK+16,0,8),
        (CHUNK+0x3ff8,0x4000,8),(CHUNK+0x4000,0x22,8)]:put(address,value,width)
    # Explicit new interior ABI locals, not recovered native stack values.
    caller_sp=data['sp']+0x70
    put(caller_sp+0x38,OUT+0x60);put(caller_sp+0x44,0x20,4);put(caller_sp+0x48,8)
    for address,content in primary.items():ram.update(enumerate(content,address))
    data['ram']=pack(ram);data['software_fixture']=dict(
        origin='new finite software function ABI; pool, ring, mutex, current registry, deferred mapping queue and valid single-free-block method heap',
        main_native_RAM_imported=False,cached_main_pool_imported=False,
        mapper_policy='deferred address-space command ring (SPACE+5C=0) and immediate-PTE flag mapper+40=0',
        heap='explicit4000-byte free boundary-tag chunk; raw9A3C4 and reused C compute every returned allocation',
        stack_locals='explicit caller private+38 parent,+44 mode,+48 count8 for the new caller continuation')
    if recursive:
        data['entry']=0x2c920;data['registers'][0:3]=[MAPPER,IPC,0x800]
        data['registers'][30]=0x7984;data['sp']=caller_sp
        data['registers'][29]=caller_sp+0xa0
    return data


def original(code,instructions,data):
    bus=LeafBus(data['ram'],data['port']);uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    uc.mem_map(0,0x100000)
    pages={address&~0xfff for address in bus.memory}|{pc&~0xfff for pc in code}|{DEVICE&~0xfff,data['return_pc']&~0xfff,POOL&~0xfff}
    for page in pages:
        if page>=0x100000:uc.mem_map(page,0x1000)
    for pc,word in code.items():uc.mem_write(pc,word)
    for row in data['ram']:uc.mem_write(number(row['address']),bytes.fromhex(row['data']))
    for reg,value in zip(REGS,data['registers'],strict=True):uc.reg_write(reg,value)
    q=data.get('q')
    for j in range(32):uc.reg_write(globals()['UC_ARM64_REG_Q'+str(j)],number(q[j])if q else int.from_bytes(bytes([j+1])*16,'little'))
    uc.reg_write(UC_ARM64_REG_SP,data['sp']);uc.reg_write(UC_ARM64_REG_PC,data['entry']);uc.reg_write(UC_ARM64_REG_NZCV,data.get('nzcv',0))
    atomic_store=True;uncommitted=0
    def memory_hook(machine,access,address,width,value,_):
        nonlocal uncommitted
        pc=machine.reg_read(UC_ARM64_REG_PC)
        if access==UC_MEM_READ:
            content=bus.read(pc,address,width);machine.mem_write(address,content)
        else:
            if instructions[pc][0]=='cas'and not atomic_store:
                uncommitted+=1;return
            if width==16:
                assert 'q0'in instructions[pc][1],(hex(pc),instructions[pc])
                content=machine.reg_read(UC_ARM64_REG_Q0).to_bytes(16,'little')
            else:content=(value&((1<<(8*width))-1)).to_bytes(width,'little')
            bus.write(pc,address,content)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory_hook)
    initial=frame(uc);trace=[];status=missing=width=0;strict_frame=None;actions=[];daif=data['daif']
    for _ in range(30000):
        pc=uc.reg_read(UC_ARM64_REG_PC)
        if pc==data['return_pc']:break
        if pc not in code:status=4;missing=pc;break
        mnemonic,operands=instructions[pc];before=frame(uc)
        if mnemonic=='mrs'and operands.endswith(', daif'):
            index=int(operands.split(',')[0][1:]);uc.reg_write(REGS[index],daif)
            actions.append([8,pc,int.from_bytes(code[pc],'little'),daif]);uc.reg_write(UC_ARM64_REG_PC,pc+4)
        elif mnemonic=='msr'and operands.startswith(('daifset,','daifclr,')):
            operand=int(operands.split('#')[1],0);kind=1 if operands.startswith('daifset')else 2
            daif=daif|operand<<6 if kind==1 else daif&~(operand<<6)
            actions.append([kind,pc,operand,0]);uc.reg_write(UC_ARM64_REG_PC,pc+4)
        else:
            if mnemonic=='cas':
                expected=operands.split(',')[0].strip();base=operands.split('[')[1].split(']')[0].strip()
                n=4 if expected.startswith('w')else 8;address=uc.reg_read(REGS[int(base[1:])])
                value=uc.reg_read(REGS[int(expected[1:])])&((1<<(8*n))-1)
                atomic_store=value==int.from_bytes(uc.mem_read(address,n),'little')
            try:uc.emu_start(pc,data['return_pc'],count=1)
            except Missing as error:
                kind,_,missing,width=error.detail;status=1 if kind=='read'else 2;strict_frame=before;break
        trace.append([pc,code[pc].hex()])
    else:raise RuntimeError('finite new IPC instruction budget exhausted')
    final=strict_frame or frame(uc)
    return dict(status=status,stop=number(final['pc']),missing=missing,width=width,returned=not status,
        value=number(final['x'][0]),initial_frame=initial,frame=final,raw_Unicorn_frame=frame(uc),
        initial_ram=data['ram'],ram_overlay=pack(bus.memory),accesses=bus.accesses,strict=bus.strict,
        initial_device_io=data['port'],device_io=bus.port,trace=trace,instructions_retired=len(trace),
        actions=actions,initial_daif=data['daif'],daif=daif,uncommitted_failed_CAS_hooks=uncommitted,
        target_saved_before_C=True,original_word_engine='Unicorn raw AArch64 words; explicit software DAIF only',
        native_hardware_inputs=0,old_ABI_replay=0)


def c_reference(lib,data):
    memory=LeafBus(data['ram'],data['port']);errors=[];invokes=[];actions=[];daif=data['daif']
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
    @Action
    def action(_,kind,pc,operand,out):
        nonlocal daif
        if kind==8:
            assert operand==0xd53b4228;out[0]=daif
        elif kind==1:daif|=operand<<6;out[0]=0
        elif kind==2:daif&=~(operand<<6);out[0]=0
        else:errors.append(('unknown explicit architecture',kind,pc,operand));return 0
        actions.append([kind,pc,operand,out[0]]);return 1
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.missing=call.contents.target;out.contents.daif=daif;return 0
    callbacks=Bus(None,read,read,write,action);result=Result()
    status=lib.runtime_channel_ipc_reference(C.byref(callbacks),data['entry'],(U*31)(*data['registers']),
        data['sp'],data['return_pc'],data['daif'],1,invoke,None,C.byref(result))
    return dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),errors=errors,invokes=invokes,
        accesses=memory.accesses,strict=memory.strict,ram_overlay=pack(memory.memory),device_io=memory.port,daif=daif,actions=actions)


def nonstack(rows):return[row for row in rows if not STACK<=row[2]<STACK+0x2000]
def nonstack_ram(rows):return{a:v for a,v in unpack(rows).items()if not STACK<=a<STACK+0x2000}


def retained_target(directory,name):
    complete=directory/(name+'-target-complete.json.gz')
    return load(complete if complete.exists()else directory/(name+'-target.json.gz'))

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if not args.cached_reference:
        assert not(args.output/'source.json').exists()or args.finish_saved_new,'reuse completed cases only with --cached-reference'
        raw=args.payload.read_bytes();segments,_=image(raw)
        def primary_at(address,width):
            segment=next(row for row in segments if row[1]<=address and address+width<=row[1]+row[3]);off=segment[2]+address-segment[1]
            return raw[off:off+width]
        words=[]
        for lo,hi in WINDOWS:words.extend([[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(primary_at(lo,hi-lo),lo)])
        primary={a:primary_at(a,n)for a,n in[(0xd4db8,8),(0xb426d,1),(0xb0380,1),(0xb0140,12)]}
        for address in [0xb47e8,0xb444d,0xb82ab,0xb4450,0xb4458,0xb47bb,0xb4460,0xb4467]:
            blob=primary_at(address,0x40);primary[address]=blob[:blob.index(0)+1]
        source=dict(payload=str(args.payload),windows=[list(w)for w in WINDOWS],words=words,
            input_parent=str(args.parent/'valid-no-copy-target.json.gz'),main_native_continued=False,
            cases=['retained-bus-missing-pool','software-pool-deferred-map','software-returned-caller-descriptors-channels','software-recursive-mutex'])
        path=args.output/'source.json'
        if path.exists():
            prior=load(path);assert prior['words']==source['words'] and prior['cases']==source['cases'],'retained raw source changed'
        else:save(path,source)
        save(args.output/'experiment.json',dict(
            hypothesis='the retained finite34A70 boundary is a real pool input requirement; a declared independent pool/registry/heap fixture executes real acquisition, deferred VM log, owner query/unlock,5700 descriptors and6CD8 allocation/group prefix',
            cases=source['cases'],native_main_continued=False,native_hardware_inputs=0,
            source='previous finite host ABI only; additional explicit software fixture, no same-reset pool/RAM imported',
            mapper_return_services=0,allocator_return_services=0,callee_write_replay=0))
        previous=load(args.parent/'valid-no-copy-target.json.gz');old_input=load(args.parent/'valid-no-copy-input.json.gz')
        parent=dict(entry=0x34a70,registers=[number(v)for v in previous['frame']['x']],sp=number(previous['frame']['sp']),
            q=previous['frame']['q'],nzcv=number(previous['frame']['nzcv']),daif=old_input['daif'],
            ram=previous['ram_overlay'],port=previous['device_io'],return_pc=0x7984,
            origin='literal continuation of the retained independent finite host target at34A70; not the native reset Bus')
        code={pc:bytes.fromhex(word)for pc,word,_,_ in words};instructions={pc:(m,o)for pc,_,m,o in words}
        definitions=[('retained-bus-missing-pool',parent),('software-pool-deferred-map',fixture(parent,primary)),
                     ('software-returned-caller-descriptors-channels',None),('software-recursive-mutex',fixture(parent,primary,True))]
        for name,data in definitions:
            if data is None:
                prev=retained_target(args.output,'software-pool-deferred-map');base=load(args.output/'software-pool-deferred-map-input.json.gz')
                assert prev['returned'] and prev['stop']==0x7984,'finish the parent original code-only continuation before deriving caller input'
                data=copy.deepcopy(base);data.update(entry=0x7984,registers=[number(v)for v in prev['frame']['x']],
                    sp=number(prev['frame']['sp']),q=prev['frame']['q'],nzcv=number(prev['frame']['nzcv']),
                    ram=prev['ram_overlay'],port=copy.deepcopy(prev['device_io']),return_pc=0x80cc,daif=prev['daif'])
                # Admit only the two upcoming output sinks, never a Device read.
                data['port']['write_admissions']+= [dict(pc=0x8954,address=DEVICE+24,width=4)for _ in range(2)]
                data['origin']='new caller7984 continuation of the just-saved software pool/deferred-map target; only two finite output sinks added'
            path=args.output/(name+'-input.json.gz')
            if path.exists():assert load(path)==data,'retained input changed'
            else:compressed(path,data)
            path=args.output/(name+'-target.json.gz')
            if not path.exists():compressed(path,original(code,instructions,data))
        # All new raw targets are saved before any C execution.
        directory=Path(__file__).parent;library=args.output/'reference.so'
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(name+'.c'))for name in('mmu_runtime_channel_ipc','mmu_runtime_environment_pools','mmu_runtime_object_registry',
                'mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_gpio_io')]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_ipc_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_channel_ipc_reference.restype=C.c_int
        for name in source['cases']:
            path=args.output/(name+'-C.json.gz')
            if not path.exists():compressed(path,c_reference(lib,load(args.output/(name+'-input.json.gz'))))
    source=load(args.output/'source.json');reports=[]
    for name in source['cases']:
        target=retained_target(args.output,name);observed=load(args.output/(name+'-C.json.gz'));result=observed['result']
        assert not observed['errors'],(name,observed['errors'])
        assert(observed['status'],result['status'],result['stop'],result['missing'],result['width'])==(target['status'],target['status'],target['stop'],target['missing'],target['width']),(name,result,target['status'],hex(target['stop']),hex(target['missing']))
        actual,wanted=beats(nonstack(observed['accesses'])),beats(nonstack(target['accesses']))
        if actual!=wanted:
            i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
            save(args.output/(name+'-first-access-difference.json'),dict(index=i,actual=actual[max(0,i-3):i+8],expected=wanted[max(0,i-3):i+8],counts=[len(actual),len(wanted)]))
            raise AssertionError((name,'complete ordered nonstack accesses',i,len(actual),len(wanted)))
        expected_ram=nonstack_ram(target['ram_overlay']);assert nonstack_ram(observed['ram_overlay'])==expected_ram,(name,'complete nonstack RAM')
        assert observed['device_io']==target['device_io']and observed['strict']==target['strict'],(name,'Device/strict access')
        assert observed['daif']==result['daif']==target['daif']and observed['actions']==target['actions'],(name,'DAIF/architecture actions',observed['actions'],target['actions'])
        assert bool(result['returned'])==target['returned']
        if target['returned']:assert result['value']==target['value']
        if target['status']==4:
            pending=result['pending'];assert pending['target']==target['stop'] and pending['pc']==target['trace'][-1][0]
            assert pending['return_pc']==number(target['frame']['x'][30])
            for j,arg in enumerate(pending['arguments']):
                if pending['defined_argument_mask']&(1<<j):assert arg==number(target['frame']['x'][j]),(name,'pending argument',j,arg,target['frame']['x'][j])
        reports.append(dict(name=name,status='PASS',instructions=target['instructions_retired'],stop=hex(target['stop']),
            strict_status=result['status'],returned=bool(result['returned']),value=hex(result['value']),
            ordered_nonstack_beats=len(actual),complete_nonstack_RAM_bytes=len(expected_ram),
            architecture_actions=len(observed['actions']),allocations=result['allocations'],
            descriptors=hex(result['descriptors']),descriptor_count=result['descriptor_count'],
            deferred_record=hex(result['record']),uncommitted_failed_CAS_hooks=target['uncommitted_failed_CAS_hooks']))
    checks=dict(status='PASS_NEW_FINITE_CHANNEL_IPC_C',rows=reports,cases=len(reports),
        new_saved_original_instructions=sum(r['instructions']for r in reports),old_ABIs_rerun=0,
        main_native_continued=False,native_hardware_inputs=0,mapper_return_services=0,allocator_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',checks);print(checks);return checks

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-channel-host'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-channel-ipc'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--finish-saved-new',action='store_true')
    check(p.parse_args())
