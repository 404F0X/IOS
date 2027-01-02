"""One new provider component run per branch, original-word and readable C checks."""
import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import subprocess
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,
    UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
import provider as p
from provider_build import build


def memory_without_stack(bus):
    return {a:v for a,v in bus.bytes.items() if not p.STACK <= a < p.STACK+p.STACK_SIZE}


def ordered_bytes(rows):
    return [(r[0],r[1],r[2]+n,v) for r in rows if r[0] in ('r','w')
        for n,v in enumerate(bytes.fromhex(r[4]))
        if not p.STACK <= r[2]+n < p.STACK+p.STACK_SIZE]


def oracle(args,branch,final,native):
    saved,bus,abi,arch,maps,frame=p.prepare(*args,branch)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.ctl_set_tcg_buffer_size(16*1024**2)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:
                uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in bus.code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xfff for a in bus.bytes}:admit(page)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    stop_pc,count=0,0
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
        else:
            pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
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
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction)
    uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,d:(admit(a,n)or True))
    counts=[]
    for stage in final['initializer']['provider_component']['stages']:
        initial,target=stage['initial_frame'],stage['final_frame']
        for r,v in zip(regs,initial['x']):uc.reg_write(r,int(v,16))
        uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16))
        uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
        stop_pc,before=int(target['pc'],16),count
        admit(stop_pc,4)
        uc.emu_start(int(initial['pc'],16),stop_pc+4,count=1000)
        assert [hex(uc.reg_read(r))for r in regs]==target['x'],('GPR',branch)
        assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==target['pc']
        assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==target['sp']
        assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(target['nzcv'],16)
        assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==target['q']
        counts.append(dict(entry=initial['pc'],stop=target['pc'],instructions=count-before))
    if branch=='missing-object':
        bus.pc=p.B+0x857DA30
        try:bus.read(p.OBJECT,8)
        except KeyError:pass
        else:raise AssertionError('missing object read must fail')
    assert memory_without_stack(bus)==memory_without_stack(native),(branch,'non-stack RAM')
    assert ordered_bytes(bus.accesses)==ordered_bytes(native.accesses),(branch,'ordered reads/writes')
    assert final['initializer']['provider_component']['paused_vm_frame']==saved['frame']
    assert final['initializer']['provider_component']['paused_allocator_frame']==saved['initializer']['registry_vm']['paused_allocator_frame']
    return counts


def readable(args,branch,native,library):
    saved,bus,abi,arch,maps,frame=p.prepare(*args,branch)
    U=C.c_uint64
    R=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(U))
    W=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U)
    H=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
    class Bus(C.Structure):_fields_=[('ctx',C.c_void_p),('read',R),('write',W),('auth',H)]
    failures=[]
    @R
    def read(ctx,pc,address,out):
        bus.pc=pc
        try:out[0]=int.from_bytes(bus.read(address,8),'little');return 1
        except KeyError as exc:failures.append(str(exc));return 0
    @W
    def write(ctx,pc,address,value):
        bus.pc=pc
        try:bus.write(address,value.to_bytes(8,'little'));return 1
        except KeyError as exc:failures.append(str(exc));return 0
    @H
    def auth(ctx,pc,pointer,modifier,out):
        bus.pc=pc
        try:out[0]=arch.operation(pc,int.from_bytes(bus.code[pc],'little'),pointer,modifier);return 1
        except KeyError as exc:failures.append(str(exc));return 0
    env=Bus(None,read,write,auth)
    library.provider_vptr_suffix.argtypes=[C.POINTER(Bus),U]
    library.provider_cast_call.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),C.POINTER(U)]
    if branch=='vptr-suffix':assert library.provider_vptr_suffix(C.byref(env),p.OBJECT)==1
    result,next_pc=U(),U()
    ok=library.provider_cast_call(C.byref(env),p.DRIVER,0 if branch=='null'else p.OBJECT,C.byref(result),C.byref(next_pc))
    if branch=='missing-object':assert not ok and failures and bus.failed_beat==(p.OBJECT,8)
    else:
        assert ok and not failures
        assert result.value==(0 if branch=='null'else p.OBJECT)
        assert next_pc.value==(p.MISS if branch=='null'else p.NEXT)
    assert memory_without_stack(bus)==memory_without_stack(native),(branch,'readable C RAM')
    assert ordered_bytes(bus.accesses)==ordered_bytes(native.accesses),(branch,'readable C ordered reads/writes')
    return dict(readable_C_non_stack_RAM_and_ordered_reads_writes_equal=True,
                strict_missing_input=bool(failures))


def check(q):
    root=Path(__file__).resolve().parents[2]
    artifacts=root.parent/'recovered-artifacts'
    kernel=artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho'
    payload=artifacts/'firmware/h16_ane_fw_leto_j7x.im4p.payload'
    output=q/'ane-provider'
    map_directory=output/'map'
    build(payload,artifacts,q/'ane-program-variant/map',output/'provider-source.json',map_directory)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output/'provider.so'),str(Path(__file__).with_name('provider.c'))],check=True,
        env=dict(os.environ,TMPDIR=str(output)))
    library=C.CDLL(str(output/'provider.so'))
    args=(kernel,payload,artifacts,q/'ane-initializer-registry-vm/continued/checkpoint.json.gz',map_directory)
    branches=[]
    for branch in ('null','missing-object','vptr-suffix'):
        final,bus=p.execute(*args,branch,output/branch)
        counts=oracle(args,branch,final,bus)
        c=readable(args,branch,bus,library)
        branches.append(dict(branch=branch,pc=final['frame']['pc'],stages=counts,
            original_words=sum(s['instructions']for s in counts),
            full_Frame_equal=True,non_stack_RAM_and_ordered_reads_writes_equal=True,
            **c,admissions=bus.provider_admissions,relocations=bus.provider_relocations))
    report=dict(status='PASS',target_map_words=46,branches=branches,
        paused_ANE_VM_and_allocator_Frames_retained=True,
        architecture='retained ANE software LAB PAC configuration; existing PAC implementation',
        published_field=hex(p.DRIVER+0x1F0),provider_storage_bytes=8,
        full_initializer_resumed=False,complete_IOService_object=False,
        next='nonnull caller BL enters target callee at 8eb1308; eight-byte component output does not satisfy full object ABI')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',map_words=46,
        branches=[dict(branch=b['branch'],pc=b['pc'],original_words=b['original_words'])for b in branches],
        readable_C_and_original_words_equal=True)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q',required=True,type=Path)
    check(**vars(parser.parse_args()))
