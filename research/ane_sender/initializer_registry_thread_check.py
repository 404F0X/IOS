"""Only new AP thread/SMR continuation: saved native output vs original words/C."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from initializer_registry_thread import prepare_thread,frame_json
from initializer_got_runtime import run_maps,worker
from initializer_registry_thread_discover import B,CPU,THREAD,TEMPLATE,SMR
from initializer_registry_discover import SLOT
from ap_pauth import lab_profile


def check(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,output,sign_oracle,auth_oracle):
    source,bus,abi,arch,maps,fx,inputs,top=prepare_thread(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory)
    assert 'registry_thread' not in source['initializer']
    saved=json.loads((output/'checkpoint.json').read_text())
    trace=json.loads((output/'trace.json').read_text())
    final_ram={int(r['address'],16)+k:v for r in saved['ram'] for k,v in enumerate(bytes.fromhex(r['data']))}
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    pages=set()
    def admit(a,n=1):
        for p in range(a&~0xFFF,(a+n-1&~0xFFF)+0x1000,0x1000):
            if p not in pages:uc.mem_map(p,0x1000);pages.add(p)
    for a in sorted({a&~0xFFF for a in bus.bytes}):admit(a)
    for a,b in bus.code.items():admit(a,4);uc.mem_write(a,b)
    admit(0x7FFF0000,4)
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    def set_frame(f):
        for r,v in zip(regs,f['x']):uc.reg_write(r,int(v,16))
        uc.reg_write(UC_ARM64_REG_SP,int(f['sp'],16))
        uc.reg_write(UC_ARM64_REG_PSTATE,int(f['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(f['q'])[n*16:n*16+16],'little'))
    def assert_frame(f):
        assert [hex(uc.reg_read(r)) for r in regs]==f['x']
        assert hex(uc.reg_read(UC_ARM64_REG_PC))==f['pc']
        assert hex(uc.reg_read(UC_ARM64_REG_SP))==f['sp']
        assert (uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15==int(f['nzcv'],16)
        assert all(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(f['q'])[n*16:n*16+16] for n in range(32))
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr;auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile();executed=[];sysregs={};stop_pc=0
    msr={B+0x7FC5A44:(0xD518D080,'tpidr_el1',0),
         B+0x7FC5A54:(0xD51BD042,'tpidr_el0',2),B+0x7FC5A5C:(0xD51BD061,'tpidrro_el0',1)}
    def instruction(u,pc,size,user):
        if pc==stop_pc:u.emu_stop();return
        executed.append(hex(pc));word=int.from_bytes(bus.code[pc],'little')
        if pc in msr:
            expected,name,r=msr[pc];assert word==expected
            sysregs[name]=u.reg_read(regs[r]);u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc in (B+0x85C08EC,B+0x8730A04):
            assert word==0xD538D088
            u.reg_write(regs[8],sysregs['tpidr_el1']);u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.format_sites:return
        expected,op=arch.format_sites[pc];assert expected==word and op in ('pacibsp','retab')
        key=config['keys']['APIB'];pointer=u.reg_read(UC_ARM64_REG_X30);modifier=u.reg_read(UC_ARM64_REG_SP)
        value=(sign if op=='pacibsp' else auth)(pointer,modifier,key['lo'],key['hi'],0,0)
        if op=='pacibsp':u.reg_write(UC_ARM64_REG_X30,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        else:u.reg_write(UC_ARM64_REG_PC,value)
    def read(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);data=bus.read(a,n);admit(a,n);u.mem_write(a,data)
    def write(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);bus.write(a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda u,t,a,n,v,d:(admit(a,n) or True))
    stages=saved['initializer']['registry_thread']['stages'];total_per_stage=[]
    for stage in stages:
        before=stage['initial_frame'];after=stage['final_frame']
        if before['pc']==after['pc']:
            assert before==after and stage['result']['stop']=='unmapped-function-entry';continue
        set_frame(before);stop_pc=int(after['pc'],16);count=len(executed)
        uc.emu_start(int(before['pc'],16),stop_pc+4,count=10000)
        assert_frame(after);total_per_stage.append(dict(label=stage['label'],instructions=len(executed)-count))
    assert bus.bytes==final_ram
    assert sysregs=={k:int(v,16) for k,v in saved['architecture']['ap_thread']['registers'].items()}
    native_writes=[r for r in trace['accesses'] if r[0]=='w'];writes=[r for r in bus.accesses if r[0]=='w']
    flatten=lambda rows:[(r[1],r[2]+k,v) for r in rows for k,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(writes)==flatten(native_writes)
    assert all(SLOT+k not in bus.bytes for k in range(8))
    assert saved['initializer']['consumer_frame']==source['initializer']['consumer_frame']
    # Independently readable C validates complete boot-thread byte production,
    # the early-domain pointer arithmetic and actual enter-state mutations.
    so=output/'registry-thread-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',str(Path(__file__).with_name('initializer_registry_thread.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()));lib.ap_boot_thread.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p]
    template=next(bytes.fromhex(i['image_bytes']) for i in inputs if int(i['address'],16)==TEMPLATE)
    template_buf=C.create_string_buffer(template);thread_buf=C.create_string_buffer(0x578)
    lib.ap_boot_thread(template_buf,CPU,thread_buf)
    expected_thread=bytearray(thread_buf.raw);expected_thread[0x1A8:0x1AC]=(1).to_bytes(4,'little')
    assert bytes(final_ram[THREAD+k] for k in range(0x578))==bytes(expected_thread)
    lib.ap_smr_early_percpu.argtypes=[C.c_uint64,C.c_int16];lib.ap_smr_early_percpu.restype=C.c_uint64
    assert lib.ap_smr_early_percpu(SMR,0)==int.from_bytes(bytes(final_ram[SMR+16+k] for k in range(8)),'little')
    lib.ap_smr_enter.argtypes=[C.POINTER(C.c_uint32),C.c_uint64,C.POINTER(C.c_uint64)]
    preempt=C.c_uint32(0);read_seq=C.c_uint64(0);lib.ap_smr_enter(C.byref(preempt),2,C.byref(read_seq))
    assert preempt.value==int.from_bytes(bytes(final_ram[THREAD+0x1A8+k] for k in range(4)),'little')==1
    assert read_seq.value==int.from_bytes(bytes(final_ram[SMR+32+k] for k in range(8)),'little')==2
    # Single new STLUR translation is on the late-allocation branch, outside
    # this cold case. Check its one-word architectural RAM effect separately.
    unit=worker.WorkerMemory(payload.read_bytes());unit.put(0x100000,b'\xCC'*32)
    unit.code=dict(bus.code);f=abi.Frame();f.pc=B+0x8730A80;f.x[0]=0x123456789ABCDEF0;f.x[19]=0x100000;f.sp=0x200000;f.nzcv=5
    unit_before=frame_json(f)
    result=run_maps(unit,arch,f,abi,[(map_directory,maps[0][1])],boundary=B+0x8730A84)
    assert not f.error and f.pc==B+0x8730A84,result
    # No instruction hook supplies this store's result: Unicorn executes it.
    set_frame(unit_before);admit(0x100000,32);uc.mem_write(0x100000,b'\xCC'*32)
    # Switch backing RAM only for the independent one-word check.
    main_bytes=bus.bytes;bus.bytes={0x100000+k:0xCC for k in range(32)}
    stop_pc=B+0x8730A84;uc.emu_start(B+0x8730A80,stop_pc+4,count=2)
    assert_frame(frame_json(f));assert unit.bytes==bus.bytes
    bus.bytes=main_bytes
    report=dict(status='PASS',cases=2,new_executed_instructions=len(executed)-1,
        per_stage=total_per_stage,native_writes=len(native_writes),
        oracle='saved new native path vs Unicorn original words + existing QEMU C LAB sign/auth: all GPR/SIMD/SP/PC/NZCV/full RAM/ordered write bytes; independent C thread/early-SMR/enter; one new STLUR word vs Unicorn',
        stop_pc=saved['frame']['pc'],missing_runtime_pool_hash='0xfffffe000abf7888',
        actual_tpidr_el1=hex(THREAD),actual_CpuDatap=hex(CPU),preemption_count=1,early_smr_callback_returned=True,
        cold_dependency_prelude=True,late_smr_allocation_callback_executed=False,
        native_main_case_reexecuted=False,old_plane_279_instructions_reexecuted=False,
        new_map_words=54,new_ISA_semantics=1,new_STLUR_unit_words=1)
    (output/'oracle-trace.json').write_text(json.dumps(dict(executed=executed,accesses=bus.accesses),indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','output','sign-oracle','auth-oracle'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
