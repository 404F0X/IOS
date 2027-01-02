"""Check the retained Device method with explicit finite read32 inputs.

This leaf-method ABI is isolated from the native checkpoint. It supplies no
register value, device side effect or RAM to the paused reset machine.
"""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import mmu_runtime_configuration as m

U=C.c_uint64
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
class Result(C.Structure):
    _fields_=[('registers',U*31)]+[(name,U)for name in('stop','missing','missing_size','reads','writes')]+[('status',C.c_uint)]

OBJECT,BASE,RETURN=0x50bed8,0x2e0000000,0x99db8
READ_SITES={0x99e68:0x40,0x99e7c:0x40,0x99e94:0x40,0x99ea8:0x400,0x99ec4:0x80c}
GPRS=[getattr(A,'UC_ARM64_REG_X'+str(i))for i in range(31)]
CASES=(
    dict(name='preserve_unrelated_bits',fields=[4,1,10,1],samples=[0xa5d35a90,0x12be3456,0xff01cdef,0x0ace1357,0x10324876]),
    dict(name='original_field_and_byte_widths',fields=[0x1234fffe,0x82,0xdeadbe3f,0x85],samples=[0xffffffff,0x80000000,0xffffffff,0x400,0x9ffffffe]),
    dict(name='finite_reads_exhausted_after_three_writes',fields=[4,1,10,1],samples=[0x11111111,0x22222222,0x33333333]),
)


def run(args):
    p=m.pool;args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'original-targets.json').exists(),'consume saved targets instead of replaying them'
    source=p.read(args.parent/'source.json');pending=p.read(args.parent/'checks.json')['pending']
    assert pending==dict(pc='0x99e68',error=1,detail='0x2e0000040')
    words=[row for row in source['words']if 0x99e68<=int(row[0],16)<0x99ed4]
    assert [int(row[0],16)for row in words]==list(range(0x99e68,0x99ed4,4))
    inputs=dict(hypothesis='the recovered leaf method preserves original RMW masks, fresh reads, register outputs and strict finite-input exhaustion',
        scope='99e68 pending read through99ed0 RET to original99db8',
        profile='EXPLICIT_FINITE_READ32_LEAF_ABI',native_observation=False,
        device_effect_model=False,read_values='independent external observations, never inferred from preceding writes',
        object_ABI='explicit base/u32@20/u8@24/u32@28/u8@2d arguments, not a transferred runtime object',
        parent_checkpoint_modified=False,parent_guest_replay=0,runtime_guest_instructions=0,words=words,cases=CASES)
    p.write(args.output/'experiment.json',inputs)
    originals=[]
    for case in CASES:
        uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        for base in(0x99000,0x50b000,BASE):uc.mem_map(base,0x1000);uc.mem_write(base,b'\xcc'*0x1000)
        uc.mem_write(0x99e68,b''.join(bytes.fromhex(row[1])for row in words))
        page=bytearray(b'\xcc'*0x1000)
        for off,width,value in((8,8,BASE),(0x20,4,case['fields'][0]),(0x24,1,case['fields'][1]),(0x28,4,case['fields'][2]),(0x2d,1,case['fields'][3])):
            pos=OBJECT-0x50b000+off;page[pos:pos+width]=value.to_bytes(width,'little')
        uc.mem_write(0x50b000,bytes(page))
        initial=[0x1111000000000000+0x101*i for i in range(31)]
        initial[0],initial[8],initial[9],initial[30]=OBJECT,BASE,case['fields'][0],RETURN
        for reg,value in zip(GPRS,initial,strict=True):uc.reg_write(reg,value)
        uc.reg_write(A.UC_ARM64_REG_SP,0x78001000);uc.reg_write(A.UC_ARM64_REG_NZCV,0xa0000000)
        index=0;pcs=[];events=[];failure={}
        def code(machine,pc,size,_):
            nonlocal index
            pcs.append(pc)
            if pc in READ_SITES:
                address=BASE+READ_SITES[pc]
                if index==len(case['samples']):
                    failure.update(pc=pc,address=address,width=4);machine.emu_stop();return
                machine.mem_write(address,case['samples'][index].to_bytes(4,'little'));index+=1
        def read(machine,access,address,width,value,_):
            events.append(['r',machine.reg_read(A.UC_ARM64_REG_PC),address,width,int.from_bytes(machine.mem_read(address,width),'little')])
        def write(machine,access,address,width,value,_):
            events.append(['w',machine.reg_read(A.UC_ARM64_REG_PC),address,width,value])
        uc.hook_add(UC_HOOK_CODE,code);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
        uc.emu_start(0x99e68,RETURN,count=40)
        originals.append(dict(name=case['name'],initial_registers=initial,initial_object=page.hex(),
            registers=[uc.reg_read(reg)for reg in GPRS],pc=uc.reg_read(A.UC_ARM64_REG_PC),
            SP=uc.reg_read(A.UC_ARM64_REG_SP),NZCV=uc.reg_read(A.UC_ARM64_REG_NZCV),
            object_RAM=bytes(uc.mem_read(0x50b000,0x1000)).hex(),device_shadow=bytes(uc.mem_read(BASE,0x1000)).hex(),
            events=events,pcs=pcs,software_reads=index,missing=failure))
    p.write(args.output/'original-targets.json',originals)
    compare(args,inputs,originals)


def compare(args,inputs,originals):
    p=m.pool
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_suffix('.c').with_name('mmu_runtime_device.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,capture_output=True,text=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    lib.runtime_device_reference.argtypes=[C.POINTER(U),READ,WRITE,C.c_void_p,C.POINTER(Result)]
    checked=[]
    for case,target in zip(inputs['cases'],originals,strict=True):
        object_ram=bytearray.fromhex(target['initial_object']);device=bytearray(b'\xcc'*0x1000)
        events=[];errors=[];index=0
        @READ
        def read(_,pc,address,width,out):
            nonlocal index
            if BASE<=address<BASE+0x1000:
                if index==len(case['samples']):return 0
                value=case['samples'][index];index+=1;pos=address-BASE
                device[pos:pos+width]=value.to_bytes(width,'little')
            elif 0x50b000<=address and address+width<=0x50c000:
                pos=address-0x50b000;value=int.from_bytes(object_ram[pos:pos+width],'little')
            else:errors.append(['unexpected read',pc,address,width]);return 0
            out[0]=value;events.append(['r',pc,address,width,value]);return 1
        @WRITE
        def write(_,pc,address,width,value):
            if not BASE<=address<address+width<=BASE+0x1000:
                errors.append(['unexpected write',pc,address,width]);return 0
            pos=address-BASE;device[pos:pos+width]=value.to_bytes(width,'little')
            events.append(['w',pc,address,width,value]);return 1
        result=Result();registers=(U*31)(*target['initial_registers'])
        status=lib.runtime_device_reference(registers,read,write,None,C.byref(result))
        observed=dict(name=case['name'],status=status,result={name:getattr(result,name)for name in('stop','missing','missing_size','reads','writes','status')},
            registers=list(result.registers),events=events,errors=errors,device_shadow=device.hex())
        p.write(args.output/('C-'+case['name']+'.json'),observed)
        assert not errors,errors
        assert events[0]==['r',0x99e64,OBJECT+0x20,4,case['fields'][0]],'retained W9 producer witness'
        assert events[1:]==target['events'],('complete ordered reads/writes',case['name'],events,target['events'])
        assert list(result.registers)==target['registers'],'all31 GPR'
        assert result.stop==target['pc'] and target['SP']==0x78001000 and target['NZCV']==0xa0000000
        assert bytes(object_ram).hex()==target['object_RAM'] and device.hex()==target['device_shadow'],'complete object/shadow RAM'
        if target['missing']:
            assert status==1 and(result.missing,result.missing_size)==(target['missing']['address'],4)
        else:assert status==0 and not result.missing and not result.missing_size
        checked.append(dict(name=case['name'],retired_original_instructions=len(target['pcs'])-bool(target['missing']),
            Device_reads=index,Device_writes=result.writes,status=status,stop=hex(result.stop),
            all31_GPR_and_RAM_equal=True,ordered_reads_writes_equal=True))
    report=dict(status='PASS_ORIGINAL_ASC_CONFIGURATION_LEAF',cases=checked,profile=inputs['profile'],native_observation=False,
        runtime_guest_instructions=0,parent_guest_replay=0,parent_checkpoint_modified=False,
        unknown_native_register='PA501600040 at original99e68 remains strict',C_command=command)
    p.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-configuration'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-device'))
    p.add_argument('--cached',action='store_true',help='compare saved original outcomes after a C/checker fix')
    args=p.parse_args()
    if args.cached:compare(args,m.pool.read(args.output/'experiment.json'),m.pool.read(args.output/'original-targets.json'))
    else:run(args)
