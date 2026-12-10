"""One original-word/C comparison of only the new own-ANE PE/topology path."""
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
from initializer_registry_topology import prepare_topology,B,PE_STATE,TOPO_INFO,BOOTARGS,DT,STACK
from initializer_registry_vm import read_checkpoint
from initializer_registry_thread_discover import THREAD


def check(kernel,payload,artifact_root,source_checkpoint,target_maps,retained,output):
    saved,bus,abi,arch,maps,image,fixture=prepare_topology(kernel,payload,artifact_root,source_checkpoint,target_maps)
    final=read_checkpoint(retained[-1]/'checkpoint.json.gz')
    expected={int(row['address'],16)+n:v for row in final['ram']
              for n,v in enumerate(bytes.fromhex(row['data']))}
    stages=[];native=[]
    for directory in retained:
        cp=read_checkpoint(directory/'checkpoint.json.gz')
        stages+=cp['initializer']['registry_topology']['stages']
        with gzip.open(directory/'effects.json.gz','rt')as f:native+=json.load(f)['accesses']
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.ctl_set_tcg_buffer_size(16*1024**2)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in bus.code.items():admit(pc,4);uc.mem_write(pc,word)
    for address in expected:admit(address)
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    stop_pc,executed=0,0
    def instruction(machine,pc,width,user):
        nonlocal executed
        if pc==stop_pc:machine.emu_stop();return
        executed+=1
        word=int.from_bytes(bus.code[pc],'little')
        if pc in arch.provider.read_sites:
            value=arch.provider.operation(pc,word,0,0)
            machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.sites:return
        _,operation=arch.sites[pc]
        if operation in ('pacibsp','autibsp','retab'):
            pointer,modifier=machine.reg_read(A.UC_ARM64_REG_X30),machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation in ('pacia','pacda','autia','autda'):
            pointer,modifier=machine.reg_read(registers[word&31]),machine.reg_read(registers[word>>5&31])
        else:
            pointer,modifier=machine.reg_read(registers[word>>5&31]),machine.reg_read(registers[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if operation in ('pacibsp','autibsp'):
            machine.reg_write(A.UC_ARM64_REG_X30,value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif operation in ('pacia','pacda','autia','autda'):
            machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if operation=='blraa':machine.reg_write(A.UC_ARM64_REG_X30,pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width)
        admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read)
    uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,d:(admit(a,n)or True))
    counts=[]
    for stage in stages:
        initial,target=stage['initial_frame'],stage['final_frame']
        for register,value in zip(registers,initial['x']):uc.reg_write(register,int(value,16))
        uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16))
        uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
        stop_pc=int(target['pc'],16);before=executed
        uc.emu_start(int(initial['pc'],16),stop_pc+4,count=1000000)
        assert [hex(uc.reg_read(r))for r in registers]==target['x'],('GPR',target['pc'])
        assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==target['pc']
        assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==target['sp']
        assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(target['nzcv'],16)
        assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==target['q']
        counts.append(dict(entry=initial['pc'],stop=target['pc'],original_words=executed-before))
    assert bus.bytes==expected,'complete own persistent ANE RAM'
    flatten=lambda rows:[(r[1],r[2]+n,v)for r in rows if r[0]=='w'for n,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(bus.accesses)==flatten(native),'ordered write beats'
    assert final['initializer']['registry_topology']['paused_vm_frame']==saved['frame']
    assert final['initializer']['registry_topology']['paused_PE_frame']==read_checkpoint(retained[0]/'checkpoint.json.gz')['initializer']['registry_topology']['paused_PE_frame']
    output.mkdir(parents=True,exist_ok=False)
    so=output/'topology.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
                    str(Path(__file__).with_name('initializer_registry_topology.c'))],check=True,env=dict(os.environ,TMPDIR=str(output)))
    c=C.CDLL(str(so));U=C.c_uint64
    c.topology_pe_publication.argtypes=[C.c_void_p,C.c_size_t,U,C.POINTER(U)]
    c.topology_dt_cpus.argtypes=[C.c_void_p,C.c_size_t,C.POINTER(U)]
    get=lambda a,n:int.from_bytes(bus.read(a,n),'little')
    args=bus.read(BOOTARGS,0x480);values=(U*6)()
    assert c.topology_pe_publication(args,len(args),BOOTARGS,values)==0
    fields=[(PE_STATE,4),(B+0x7ad5568,8),(B+0x7ad53d8,8),
            (B+0x7ad53e0,8),(B+0x7ad53e8,8),(B+0x7ad53f0,4)]
    assert list(values)==[get(a,n)for a,n in fields]
    dt=bus.read(DT,get(B+0x7ad53e0,8));cpus=(U*2)()
    assert c.topology_dt_cpus(dt,len(dt),cpus)==0
    cpu_base=int(fixture['cpus'],16)
    assert get(TOPO_INFO+4,4)==1 and get(TOPO_INFO+8,4)==0
    assert get(cpu_base,4)==0 and get(cpu_base+4,4)==cpus[1]
    max_writes=[r for r in native if r[0]=='w'and r[1]==B+0x815b984 and r[2]==TOPO_INFO+8]
    assert len(max_writes)==1
    assert final['frame']['pc']==hex(B+0x7fc537c)
    report=dict(status='PASS',original_words=executed,stages=counts,full_Frame_own_RAM_and_ordered_writes_equal=True,
        readable_C_PE_publication_and_original_DT_CPU_decode=True,template_cpu_count=cpus[0],
        target_registered_attempts=1,target_cpu_rows_produced=1,max_cpu_id_writer=max_writes[0],
        first_cpu_phys_id=cpus[1],paused_PE_frame_retained=True,paused_VM_frame_retained=True,
        preemption_after=get(THREAD+0x1a8,4),stop=dict(pc=final['frame']['pc'],word='0xd53ef80e',
        operation='MRS X14,S3_6_C15_C8_0 before GENTER',service_selector=hex(int(final['frame']['x'][16],16))),
        SPTM_registration_completed=False,topology_returned=False,ANE_allocator_resumed=False,
        old_770_word_and_seed_checks_reexecuted=False,fixture=fixture)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k not in ('fixture','stages')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output'):p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    p.add_argument('--retained',type=Path,action='append',required=True)
    check(**vars(p.parse_args()))
