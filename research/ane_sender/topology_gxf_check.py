"""Nine newly completed target words, strict-default gate and readable C."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import subprocess
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
from topology_gxf import (prepare_gxf,TopologyGXF,lab_context,GXFBoundary,
    STATUS_PC,STATUS_WORD,GENTER_PC,GENTER_WORD,CALLER_RETURN)
from initializer_got_runtime import run_maps
from initializer_registry_thread import frame_json
from initializer_registry_vm import read_checkpoint
from ap_pauth import authenticate48


def check(kernel,payload,artifact_root,source_checkpoint,target_maps,retained,output,lab_daif):
    saved,bus,abi,strict,maps,image,frame=prepare_gxf(kernel,payload,artifact_root,source_checkpoint,target_maps)
    initial=frame_json(frame);ram=dict(bus.bytes)
    strict_result=run_maps(bus,strict,frame,abi,maps,boundary=GENTER_PC)
    assert frame.error==3 and frame.pc==STATUS_PC and frame.detail==STATUS_WORD
    assert frame_json(frame)==initial and bus.bytes==ram
    assert strict.state['stop']['reason']=='NEED_EXPLICIT_OWN_AP_GXF_WORLD_CONTEXT'
    frame.error=frame.detail=0
    arch=TopologyGXF(strict.previous,frame,lab_context(bus,strict.previous,daif=lab_daif))
    final=read_checkpoint(retained/'checkpoint.json.gz')
    expected=final['frame']
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in bus.code.items():admit(pc,4);uc.mem_write(pc,word)
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    for register,value in zip(registers,initial['x']):uc.reg_write(register,int(value,16))
    uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16))
    uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|5)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
    visited=[]
    def instruction(machine,pc,width,user):
        if pc==GENTER_PC:machine.emu_stop();return
        visited.append(pc);word=int.from_bytes(bus.code[pc],'little')
        if pc==STATUS_PC:
            machine.reg_write(registers[14],arch.operation(pc,word,0,0))
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif pc in arch.sites:
            assert arch.sites[pc][1]=='retab'
            pointer=machine.reg_read(A.UC_ARM64_REG_X30);modifier=machine.reg_read(A.UC_ARM64_REG_SP)
            machine.reg_write(A.UC_ARM64_REG_PC,arch.operation(pc,word,pointer,modifier))
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width)
        admit(address,width);machine.mem_write(address,data)
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,d:(admit(a,n)or True))
    uc.emu_start(STATUS_PC,GENTER_PC+4,count=100)
    actual=dict(x=[hex(uc.reg_read(r))for r in registers],pc=hex(uc.reg_read(A.UC_ARM64_REG_PC)),
        sp=hex(uc.reg_read(A.UC_ARM64_REG_SP)),nzcv=hex(uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15),
        q=b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex())
    assert actual==expected and len(visited)==9
    for n,v in enumerate(actual['x']):frame.x[n]=int(v,16)
    frame.sp=int(actual['sp'],16);frame.nzcv=int(actual['nzcv'],16);frame.pc=GENTER_PC
    try:arch.operation(GENTER_PC,GENTER_WORD,0,0)
    except GXFBoundary:pass
    else:raise AssertionError('absent destination must stop GENTER')
    assert arch.state==final['architecture']['topology_gxf']['state']
    assert bus.bytes==ram=={int(r['address'],16)+n:v for r in final['ram']for n,v in enumerate(bytes.fromhex(r['data']))}
    assert saved['initializer']['registry_topology']['paused_PE_frame']==final['initializer']['registry_topology']['paused_PE_frame']
    assert saved['initializer']['registry_topology']['paused_vm_frame']==final['initializer']['registry_topology']['paused_vm_frame']

    output.mkdir(parents=True,exist_ok=False)
    so=output/'topology_gxf.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('topology_gxf.c'))],check=True,env=dict(os.environ,TMPDIR=str(output)))
    c=C.CDLL(str(so));U=C.c_uint64
    RD=C.CFUNCTYPE(C.c_int,U,C.c_void_p,C.c_uint)
    AUTH=C.CFUNCTYPE(C.c_int,U,U,C.POINTER(U))
    def read_saved(address,pointer,width):
        try:data=bytes(ram[address+n]for n in range(width))
        except KeyError:return 0
        C.memmove(pointer,data,width);return 1
    config,key=arch.previous._context(GENTER_PC,'APIB')
    def auth(pointer,modifier,out):
        value,matched=authenticate48(pointer,modifier,key['lo'],key['hi'],algorithm=config['algorithm'],version=config['version'])
        if matched:out[0]=value
        return int(matched)
    rd_cb,auth_cb=RD(read_saved),AUTH(auth)
    regs=(U*31)(*(int(v,16)for v in initial['x']));sp=U(int(initial['sp'],16));nzcv=U(int(initial['nzcv'],16));values=(U*7)()
    c.topology_gxf_prefix.argtypes=[C.POINTER(U),C.POINTER(U),C.POINTER(U),C.c_uint,U,C.c_uint32,RD,AUTH,C.POINTER(U)]
    assert c.topology_gxf_prefix(regs,C.byref(sp),C.byref(nzcv),1,lab_daif,GENTER_WORD,rd_cb,auth_cb,values)==0
    assert list(regs)==[int(v,16)for v in actual['x']] and sp.value==int(actual['sp'],16)and nzcv.value==int(actual['nzcv'],16)
    request=arch.state['pending_request']
    assert list(values)==[int(request['physical_pstate'],16),int(request['link_virtual_pstate'],16),
        int(request['saved_exception_return_pc'],16),int(request['proposed_ESR_GL1'],16),14,
        request['requested_cpu_phys_id'],CALLER_RETURN]
    # Restore the pending architecture record without executing or replacing it.
    _,restored_bus,_,restored,_,_,restored_frame=prepare_gxf(kernel,payload,artifact_root,
        retained/'checkpoint.json.gz',target_maps)
    assert restored.state==arch.state and frame_json(restored_frame)==actual
    assert restored_bus.bytes==ram
    report=dict(status='PASS',new_original_words=len(visited),visited=[hex(v)for v in visited],
        strict_default=dict(pc=hex(STATUS_PC),word=hex(STATUS_WORD),reason=strict.state['stop']['reason'],RAM_Frame_unchanged=True),
        full_Frame_RAM_equal=True,readable_C_full_prefix_and_request_fields_equal=True,
        same_AP_CPU_PAuth_EL1_context_verified=True,zero_instruction_pending_state_restore='PASS',
        pending_request=request,architecture_transition_committed=False,SPTM_registration_completed=False,
        topology_returned=False,ANE_allocator_resumed=False,old_22162_word_checks_reexecuted=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k not in ('pending_request','visited')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','retained','output'):p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    p.add_argument('--lab-daif',required=True,type=lambda v:int(v,0))
    check(**vars(p.parse_args()))
