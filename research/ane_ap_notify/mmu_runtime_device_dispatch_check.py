"""New finite dispatcher inputs: raw A64 targets first, independent C second."""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,struct,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A

U=C.c_uint64
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
INVOKE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(U),C.POINTER(U))
class Result(C.Structure):
    _fields_=[(n,U)for n in ('value','stop','missing','missing_size','reads','writes','invokes')]+[('status',C.c_uint)]

OBJECT,TABLE,OUTPUT=0x61000000,0x61001000,0x61002000
BASE,ALIAS=0x2f0000000,0x2f0010000
STACK,RETURN=0x78000000,0x7f000000
WINDOWS=((0x99d70,0x99ed4),(0x96ba8,0x96c00),(0xa58a4,0xa58ac),
         (0xa5068,0xa5070),(0xa5260,0xa5274),(0xa569c,0xa56ac),(0xa51f4,0xa5200))
DEVICE_READS={0x99dc8:0x40,0xa56a4:0x40,0x99e08:0x80,
    0x99e68:0x40,0x99e7c:0x40,0x99e94:0x40,0x99ea8:0x400,0x99ec4:0x80c}
GPRS=[getattr(A,'UC_ARM64_REG_X'+str(i))for i in range(31)]
QREGS=[getattr(A,'UC_ARM64_REG_Q'+str(i))for i in range(32)]

def read_json(path):
    with(gzip.open(path,'rt')if path.suffix=='.gz'else path.open())as f:return json.load(f)
def save(path,value):
    with(gzip.open(path,'wt')if path.suffix=='.gz'else path.open('w'))as f:json.dump(value,f,separators=(',',':'));f.write('\n')
def file_reader(raw):
    segments=[];p=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,p)
        if command==0x19:segments.append(struct.unpack_from('<QQQQ',raw,p+24))
        p+=size
    def read(address,size):
        s=next(s for s in segments if s[0]<=address and address+size<=s[0]+s[3])
        p=s[2]+address-s[0];return raw[p:p+size]
    return read

def experiment(args):
    raw=args.payload.read_bytes();read=file_reader(raw)
    source=read_json(args.parent/'source.json');known={int(a,16):w for a,w,_,_ in source['words']}
    words=[]
    for start,end in WINDOWS:
        decoded=list(Cs(CS_ARCH_ARM64,0).disasm(read(start,end-start),start))
        assert sum(i.size for i in decoded)==end-start
        for i in decoded:
            if i.address in known:assert i.bytes.hex()==known[i.address]
            words.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
    groups={
        'lifecycle':dict(flag=0x81,base=BASE,length=0x12340,fields=[0x4a,1,12,1]),
        'mapper_strict_len_zero':dict(flag=0x80,base=BASE,length=0,fields=[2,1,3,1]),
        'mapper_failure':dict(flag=0x80,base=BASE,length=0x2468,fields=[2,1,3,1]),
        'mapper_explicit_alias':dict(flag=0x80,base=BASE,length=0x2468,fields=[2,1,3,1]),
        'null_base':dict(flag=0x80,base=0,length=0,fields=[2,1,3,1]),
    }
    cases=[]
    def add(name,command,arg2=0,arg3=0,samples=(),group='lifecycle',**other):
        cases.append(dict(name=name,group=group,command=command,arg2=arg2,arg3=arg3,samples=list(samples),**other))
    add('readback_to_object',4,samples=[0xa5b79c3b])
    add('change_field8',21,0x12345678,samples=[0x88776655])
    add('change_field4',23,0xabcdef42,samples=[0xfedcba98])
    add('control40_enable',20,1,samples=[0x12345678])
    add('control40_disable',20,0,samples=[0xffffffff])
    add('control80_enable',20,0x100000000,1,samples=[0xface0120])
    add('control80_disable',20,0,1,samples=[0xdeadbeef])
    add('control_nonzero_without_bit0_noop',20,1,2)
    add('apply_current_readback_fields',5,samples=[0x5a1bc0ff,0x11110000,0x22223333,0x89abcdef,0x10203040])
    add('base_already_initialized_then_apply',1,samples=[0x55556666,0x77778888,0x9999aaaa,0xbbbbcccc,0xddddeeee])
    add('metadata_query',8,3,OUTPUT)
    for command in [2,3,22,6,7,*range(9,20),0,24,0xffffffff]:add('command_'+str(command),command)
    add('apply_read_exhaustion',5,samples=[0x11223344,0x55667788,0x99aabbcc])
    add('base_mapper_missing',1,0x7f,0xbeef,group='mapper_strict_len_zero')
    add('base_mapper_failed',1,0xbb,0xcc,group='mapper_failure',mapper_return=0)
    add('base_mapper_new_alias_then_apply',1,group='mapper_explicit_alias',mapper_return=ALIAS,
        samples=[0x12345670,0x23456780,0x34567890,0x456789a0,0x56789ab0])
    add('base_null_then_apply_missing',1,group='null_base')
    return dict(hypothesis='all original jump-table destinations and base initialization preserve current-state RMW, exact error returns and strict input boundaries',
        profile='EXPLICIT_FINITE_CONTROL_METHOD_ABI',native_observation=False,
        Device_reads='independent finite observations; no write-implies-readback model',
        mapper='9CD18 unknown by default; optional explicit software function-return ABI, not native VM success',
        metadata='explicit raw data array for command8; not a constructed native vtable',
        objects='fresh finite receiver groups; lifecycle calls share produced RAM; no runtime checkpoint object imported',
        groups=groups,cases=cases,words=words,table_address='0xb4256',table=read(0xb4256,23).hex(),
        parent_guest_replay=0,main_runtime_guest_instructions=0,old_leaf_cases_replayed=0)

def initial_object(group):
    data=bytearray(b'\xcc'*0x3000)
    def put(offset,width,value):data[offset:offset+width]=value.to_bytes(width,'little')
    put(0,8,TABLE);put(8,8,group['base']);put(0x10,8,group['length']);put(0x18,1,group['flag'])
    for offset,width,value in zip((0x20,0x24,0x28,0x2d),(4,1,4,1),group['fields'],strict=True):put(offset,width,value)
    for i in range(8):put(0x1000+i*8,8,0x76543210aabbccda+i)
    return data
def frame(uc):
    return dict(x=[hex(uc.reg_read(r))for r in GPRS],sp=hex(uc.reg_read(A.UC_ARM64_REG_SP)),
        pc=hex(uc.reg_read(A.UC_ARM64_REG_PC)),nzcv=hex(uc.reg_read(A.UC_ARM64_REG_NZCV)>>28),
        q=b''.join(uc.reg_read(r).to_bytes(16,'little')for r in QREGS).hex())
def new_machine(inputs,group):
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages={int(a,16)&~4095 for a,_,_,_ in inputs['words']}|{0xb4000,0x9c000,RETURN}
    for page in pages:uc.mem_map(page,0x1000);uc.mem_write(page,b'\xcc'*0x1000)
    for a,w,_,_ in inputs['words']:uc.mem_write(int(a,16),bytes.fromhex(w))
    uc.mem_write(0xb4256,bytes.fromhex(inputs['table']))
    uc.mem_map(OBJECT,0x3000);uc.mem_write(OBJECT,bytes(initial_object(inputs['groups'][group])))
    for base in (BASE,ALIAS):uc.mem_map(base,0x1000);uc.mem_write(base,b'\xcc'*0x1000)
    uc.mem_map(STACK,0x4000);uc.mem_write(STACK,b'\xcc'*0x4000)
    return uc

def targets(args,inputs):
    originals=[];machines={}
    for index,case in enumerate(inputs['cases']):
        uc=machines.setdefault(case['group'],None)
        if uc is None:uc=machines[case['group']]=new_machine(inputs,case['group'])
        registers=[0x1011000000000000+index*0x1000+0x101*i for i in range(31)]
        registers[0:4]=[OBJECT,case['command'],case['arg2'],case['arg3']];registers[30]=RETURN
        for r,v in zip(GPRS,registers,strict=True):uc.reg_write(r,v)
        for i,r in enumerate(QREGS):uc.reg_write(r,int.from_bytes(bytes([(i+index)&255])*16,'little'))
        uc.reg_write(A.UC_ARM64_REG_SP,STACK+0x3f00);uc.reg_write(A.UC_ARM64_REG_NZCV,0xa0000000)
        initial=frame(uc);before=bytes(uc.mem_read(OBJECT,0x3000)).hex()
        events=[];stack_accesses=[];pcs=[];missing={};cursor=0
        def code(machine,pc,size,_):
            nonlocal cursor
            if pc==0x9cd18:
                args0=[machine.reg_read(r)for r in GPRS[:4]];events.append(['invoke',0x96bd4,pc,args0])
                if 'mapper_return'not in case:
                    missing.update(kind='invoke',pc=pc,address=pc,width=0);machine.emu_stop();return
                machine.reg_write(GPRS[0],case['mapper_return']);machine.reg_write(A.UC_ARM64_REG_PC,machine.reg_read(GPRS[30]));return
            pcs.append(pc)
            if pc in DEVICE_READS:
                address=machine.reg_read(GPRS[8])+DEVICE_READS[pc]
                if not any(base<=address<base+0x1000 for base in (BASE,ALIAS))or cursor==len(case['samples']):
                    missing.update(kind='read',pc=pc,address=address,width=4);machine.emu_stop();return
                machine.mem_write(address,case['samples'][cursor].to_bytes(4,'little'));cursor+=1
        def read(machine,access,address,width,value,_):
            row=['r',machine.reg_read(A.UC_ARM64_REG_PC),address,width,int.from_bytes(machine.mem_read(address,width),'little')]
            (stack_accesses if STACK<=address<STACK+0x4000 else events).append(row)
        def write(machine,access,address,width,value,_):
            row=['w',machine.reg_read(A.UC_ARM64_REG_PC),address,width,value&((1<<(8*width))-1)]
            (stack_accesses if STACK<=address<STACK+0x4000 else events).append(row)
        handles=[uc.hook_add(UC_HOOK_CODE,code),uc.hook_add(UC_HOOK_MEM_READ,read),uc.hook_add(UC_HOOK_MEM_WRITE,write)]
        uc.emu_start(0x99d70,RETURN,count=400)
        for handle in handles:uc.hook_del(handle)
        originals.append(dict(name=case['name'],group=case['group'],initial_frame=initial,initial_object=before,
            frame=frame(uc),object_RAM=bytes(uc.mem_read(OBJECT,0x3000)).hex(),
            Device_shadow={hex(base):bytes(uc.mem_read(base,0x1000)).hex()for base in (BASE,ALIAS)},
            stack_RAM=bytes(uc.mem_read(STACK,0x4000)).hex(),stack_accesses=stack_accesses,
            events=events,pcs=pcs,missing=missing,observations_consumed=cursor,
            retired_original_instructions=len(pcs)-int(bool(missing)and missing['pc']in DEVICE_READS)))
        assert missing or uc.reg_read(A.UC_ARM64_REG_PC)==RETURN,('unexpected original boundary',case['name'],frame(uc))
    save(args.output/'original-targets.json.gz',originals)
    return originals

def compare(args,inputs,originals):
    directory=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(directory/'mmu_runtime_device_dispatch.c'),str(directory/'mmu_runtime_device.c'),'-o',str(args.output/'dispatch.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'dispatch.so').resolve()))
    lib.runtime_device_dispatch_reference.argtypes=[C.POINTER(U),READ,WRITE,INVOKE,C.c_void_p,C.POINTER(Result)]
    states={};observed=[]
    for case,target in zip(inputs['cases'],originals,strict=True):
        state=states.setdefault(case['group'],dict(object=initial_object(inputs['groups'][case['group']]),
            Device={base:bytearray(b'\xcc'*0x1000)for base in (BASE,ALIAS)}))
        before=state['object'].hex();events=[];errors=[];cursor=0
        @READ
        def read(_,pc,address,width,out):
            nonlocal cursor
            if OBJECT<=address and address+width<=OBJECT+0x3000:
                value=int.from_bytes(state['object'][address-OBJECT:address-OBJECT+width],'little')
            elif 0xb4256<=address and address+width<=0xb4256+23:
                value=int.from_bytes(bytes.fromhex(inputs['table'])[address-0xb4256:address-0xb4256+width],'little')
            elif any(base<=address and address+width<=base+0x1000 for base in (BASE,ALIAS)):
                if cursor==len(case['samples']):return 0
                value=case['samples'][cursor];cursor+=1;base=next(base for base in (BASE,ALIAS)if base<=address<base+0x1000)
                state['Device'][base][address-base:address-base+width]=value.to_bytes(width,'little')
            else:return 0
            out[0]=value;events.append(['r',pc,address,width,value]);return 1
        @WRITE
        def write(_,pc,address,width,value):
            value&=(1<<(8*width))-1
            if OBJECT<=address and address+width<=OBJECT+0x3000:
                state['object'][address-OBJECT:address-OBJECT+width]=value.to_bytes(width,'little')
            elif any(base<=address and address+width<=base+0x1000 for base in (BASE,ALIAS)):
                base=next(base for base in (BASE,ALIAS)if base<=address<base+0x1000)
                state['Device'][base][address-base:address-base+width]=value.to_bytes(width,'little')
            else:errors.append(('unknown write',pc,address,width));return 0
            events.append(['w',pc,address,width,value]);return 1
        @INVOKE
        def invoke(_,pc,callee,args0,out):
            events.append(['invoke',pc,callee,list(args0[:4])])
            if 'mapper_return'not in case:return 0
            out[0]=case['mapper_return'];return 1
        result=Result();status=lib.runtime_device_dispatch_reference((U*31)(*[int(v,16)for v in target['initial_frame']['x']]),read,write,invoke,None,C.byref(result))
        observed.append(dict(name=case['name'],status=status,result={n:int(getattr(result,n))for n,_ in Result._fields_},
            initial_object=before,object_RAM=state['object'].hex(),Device_shadow={hex(k):v.hex()for k,v in state['Device'].items()},
            events=events,observations_consumed=cursor,errors=errors))
    # Persist the complete independent C outcome before comparisons.
    save(args.output/'C-observed.json.gz',observed)
    checked=[]
    for case,target,c in zip(inputs['cases'],originals,observed,strict=True):
        assert not c['errors'],c
        assert c['initial_object']==target['initial_object'],('same-state lifecycle input',case['name'])
        assert c['events']==target['events'],('all ordered nonstack accesses/invokes',case['name'],c['events'],target['events'])
        assert c['object_RAM']==target['object_RAM']and c['Device_shadow']==target['Device_shadow'],('complete state',case['name'])
        assert c['observations_consumed']==target['observations_consumed']
        result=c['result'];missing=target['missing']
        assert result['stop']==int(target['frame']['pc'],16),(case['name'],result,target['frame']['pc'])
        if missing:
            assert c['status']==(5 if missing['kind']=='invoke'else 1)
            assert(result['missing'],result['missing_size'])==(missing['address'],missing['width'])
        else:
            assert c['status']==0 and result['value']==int(target['frame']['x'][0],16)
        assert result['reads']==sum(e[0]=='r'for e in c['events'])and result['writes']==sum(e[0]=='w'for e in c['events'])
        assert result['invokes']==sum(e[0]=='invoke'for e in c['events'])
        checked.append(dict(name=case['name'],command=case['command'],status=c['status'],value=hex(result['value']),stop=hex(result['stop']),
            instructions=target['retired_original_instructions'],Device_reads=c['observations_consumed'],writes=result['writes']))
    report=dict(status='PASS_COMPLETE_ASC_CONTROL_DISPATCH',cases=checked,
        new_original_instructions=sum(c['instructions']for c in checked),new_inputs=len(checked),
        covered_commands=sorted({c['command']for c in checked}),all23_table_commands_covered=set(range(1,24))<={c['command']for c in checked},
        C_scope='all ordered nonstack reads/writes/invoke arguments, method return/status and complete receiver/metadata/output/Device-shadow RAM',
        CPU_scope='complete original Frames/SIMD/stack saved; C does not emulate spill traffic or scratch GPR/NZCV',
        lifecycle='readback object fields -> register modifications -> apply -> base already-initialized apply -> metadata/noop/error -> finite-input strict stop',
        native_mapper='9CD18 strict target retained; separate explicit software return ABI covers failure and changed alias',
        native_Device='99E68 original runtime remains strict',old_leaf_cases_replayed=0,parent_guest_replay=0,main_runtime_guest_instructions=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

if __name__=='__main__':
    parser=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    parser.add_argument('--parent',type=Path,default=q/'ane-mmu-runtime-configuration')
    parser.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    parser.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-device-dispatch')
    parser.add_argument('--cached',action='store_true')
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if args.cached:compare(args,read_json(args.output/'experiment.json'),read_json(args.output/'original-targets.json.gz'))
    else:
        assert not(args.output/'original-targets.json.gz').exists(),'use --cached; do not replay saved inputs'
        inputs=experiment(args);save(args.output/'experiment.json',inputs)
        compare(args,inputs,targets(args,inputs))
