"""Check only the two new complete-constructor ABI inputs up to their first gap."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import subprocess
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,
    UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
import provider_construct as p
from provider_construct_build import build


def nonstack(bus):
    return {a:v for a,v in bus.bytes.items()if not p.STACK<=a<p.STACK+p.STACK_SIZE}


def ordered(rows):
    return [(r[0],r[1],r[2]+n,v)for r in rows if r[0]in ('r','w')
        for n,v in enumerate(bytes.fromhex(r[4]))
        if not p.STACK<=r[2]+n<p.STACK+p.STACK_SIZE]


def oracle(args,branch,final,native):
    saved,bus,abi,arch,maps,frame=p.prepare(*args,branch)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in bus.code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xfff for a in bus.bytes}:admit(page)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    stage=final['initializer']['provider_construct']['stages'][0]
    initial,target=stage['initial_frame'],stage['final_frame']
    stop_pc,count=int(target['pc'],16),0
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop_pc:machine.emu_stop();return
        count+=1
        if pc not in arch.sites:return
        word,op=arch.sites[pc]
        if op in ('pacibsp','autibsp','retab'):
            pointer,modifier=machine.reg_read(regs[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif op in ('pacia','pacda','autia','autda'):
            pointer,modifier=machine.reg_read(regs[word&31]),machine.reg_read(regs[word>>5&31])
        else:pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if op in ('pacibsp','autibsp'):
            machine.reg_write(regs[30],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif op in ('pacia','pacda','autia','autda'):
            machine.reg_write(regs[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if op=='blraa':machine.reg_write(regs[30],pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        data=bus.read(address,width);admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(width*8))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read)
    uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,d:(admit(a,n)or True))
    for r,v in zip(regs,initial['x']):uc.reg_write(r,int(v,16))
    uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16))
    uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
    uc.emu_start(int(initial['pc'],16),stop_pc+4,count=1000)
    assert [hex(uc.reg_read(r))for r in regs]==target['x'],('GPR',branch)
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==target['pc']
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==target['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(target['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==target['q']
    assert nonstack(bus)==nonstack(native),(branch,'nonstack RAM')
    assert ordered(bus.accesses)==ordered(native.accesses),(branch,'ordered reads/writes')
    # Exercise the new absent read without installing it. For LDADD this is
    # the first read of the atomic, before a write or destination GPR commit.
    address,width=native.failed_beat
    bus.pc=stop_pc
    try:bus.read(address,width)
    except KeyError:pass
    else:raise AssertionError('first unknown input must remain absent')
    assert saved['frame']==final['initializer']['provider_construct']['paused_vm_frame']
    assert saved['initializer']['registry_vm']['paused_allocator_frame']==final['initializer']['provider_construct']['paused_allocator_frame']
    return count


def readable(args,branch,native,library):
    saved,bus,abi,arch,maps,frame=p.prepare(*args,branch)
    U=C.c_uint64
    R=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
    W=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
    H=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
    class Bus(C.Structure):_fields_=[('ctx',C.c_void_p),('read',R),('write',W),('auth',H)]
    failures=[]
    @R
    def read(ctx,pc,address,width,out):
        bus.pc=pc
        try:out[0]=int.from_bytes(bus.read(address,width),'little');return 1
        except KeyError as exc:failures.append(str(exc));return 0
    @W
    def write(ctx,pc,address,width,value):
        bus.pc=pc
        try:bus.write(address,value.to_bytes(width,'little'));return 1
        except KeyError as exc:failures.append(str(exc));return 0
    @H
    def auth(ctx,pc,pointer,modifier,out):
        bus.pc=pc
        try:out[0]=arch.operation(pc,int.from_bytes(bus.code[pc],'little'),pointer,modifier);return 1
        except KeyError as exc:failures.append(str(exc));return 0
    env=Bus(None,read,write,auth)
    fn=library.construct_post_allocation if branch=='post-allocation'else library.construct_static_metaclass
    fn.argtypes=[C.POINTER(Bus),U]
    assert fn(C.byref(env),p.OBJECT if branch=='post-allocation'else p.META)==0
    assert len(failures)==1 and bus.failed_beat==native.failed_beat
    assert nonstack(bus)==nonstack(native),(branch,'readable C RAM')
    assert ordered(bus.accesses)==ordered(native.accesses),(branch,'readable C ordered reads/writes')


def check(q):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts'
    kernel=artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho'
    payload=artifacts/'firmware/h16_ane_fw_leto_j7x.im4p.payload'
    output=q/'ane-provider-construct'
    build(kernel,payload,artifacts,q/'ane-program-variant/map',output)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output/'construct.so'),str(Path(__file__).with_name('provider_construct.c'))],
        check=True,env=dict(os.environ,TMPDIR=str(output)))
    library=C.CDLL(str(output/'construct.so'))
    args=(kernel,payload,artifacts,q/'ane-initializer-registry-vm/continued/checkpoint.json.gz',output/'map')
    rows=[]
    for branch in ('post-allocation','static-metaclass'):
        final,bus=p.execute(*args,branch,output/branch)
        count=oracle(args,branch,final,bus)
        readable(args,branch,bus,library)
        writes=[r for r in bus.accesses if r[0]=='w'and not p.STACK<=r[2]<p.STACK+p.STACK_SIZE]
        rows.append(dict(branch=branch,entry=final['initializer']['provider_construct']['stages'][0]['initial_frame']['pc'],
            stop=final['frame']['pc'],original_instructions=count,
            first_missing_read=[hex(bus.failed_beat[0]),bus.failed_beat[1]],
            nonstack_writes=writes,full_Frame_equal=True,
            readable_C_and_original_nonstack_RAM_and_ordered_reads_writes_equal=True,
            constructor_returned=False))
    receipt=json.loads((output/'map/source-receipt.json').read_text())
    report=dict(status='PASS',new_map_words=receipt['new_instructions'],branches=rows,
        paused_VM_and_allocator_Frames_retained=True,
        post_allocation_object_size=0xD8,metaclass_cold_storage_size=0x28,
        metaclass_static_constructor_returned=False,provider_full_constructor_returned=False,
        full_initializer_resumed=False,caller_with_partial_object_executed=False,
        PAC='retained explicit ANE software LAB profile and existing verified implementation',
        next='produce the metaclass through its real type allocator/registration lifecycle; first missing kalloc_type_view kt_flags at 7ae47c8')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',new_map_words=report['new_map_words'],
        branches=[{k:r[k]for k in ('branch','stop','original_instructions','first_missing_read')}for r in rows])))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q',type=Path,required=True)
    check(**vars(parser.parse_args()))
