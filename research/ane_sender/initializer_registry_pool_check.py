"""New bootstrap producer only: original words/C vs retained native outputs."""
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from initializer_registry_pool import prepare_pool,lab_apda_profile,APDA_SITES,META,HASH,TYPED_SITE
from initializer_registry_thread import frame_json
from initializer_got_runtime import run_maps,worker
from initializer_registry_thread_discover import B,THREAD,SMR
from initializer_registry_discover import SLOT
from ap_pauth import lab_profile

def ram(cp):return {int(r['address'],16)+k:v for r in cp['ram'] for k,v in enumerate(bytes.fromhex(r['data']))}

def check(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,output,sign_oracle,auth_oracle):
    source,bus,abi,arch,maps,fx=prepare_pool(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,True)
    strict=json.loads((output/'strict-checkpoint.json').read_text())
    lab=json.loads((output/'lab-checkpoint.json').read_text())
    final=json.loads((output/'allocator-checkpoint.json').read_text())
    trace=json.loads((output/'allocator-trace.json').read_text())
    meta=final['initializer']['registry_pool'];allocator=meta['allocator_bootstrap']
    assert source['frame']==meta['lookup_frame'] and source['frame']['pc']==hex(B+0x85C0920)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    pages=set()
    def admit(a,n=1):
        for p in range(a&~0xFFF,(a+n-1&~0xFFF)+0x1000,0x1000):
            if p not in pages:uc.mem_map(p,0x1000);pages.add(p)
    for p in sorted({a&~0xFFF for a in ram(final)}):admit(p)
    for a,b in bus.code.items():admit(a,4);uc.mem_write(a,b)
    registers=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    def set_frame(f):
        for r,v in zip(registers,f['x']):uc.reg_write(r,int(v,16))
        uc.reg_write(UC_ARM64_REG_SP,int(f['sp'],16));uc.reg_write(UC_ARM64_REG_PSTATE,int(f['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(f['q'])[n*16:n*16+16],'little'))
    def assert_frame(f):
        assert [hex(uc.reg_read(r)) for r in registers]==f['x']
        assert hex(uc.reg_read(UC_ARM64_REG_PC))==f['pc']
        assert hex(uc.reg_read(UC_ARM64_REG_SP))==f['sp']
        assert (uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15==int(f['nzcv'],16)
        assert all(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(f['q'])[n*16:n*16+16] for n in range(32))
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr;auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile();apda=lab_apda_profile();executed=[];stop_pc=0;strict_seen=False
    def instruction(u,pc,size,user):
        nonlocal strict_seen
        if pc==stop_pc:u.emu_stop();return
        if pc==B+0x857D8A4:
            assert_frame(strict['frame']);assert bus.bytes==ram(strict);strict_seen=True
        executed.append(hex(pc));word=int.from_bytes(bus.code[pc],'little')
        if pc in APDA_SITES:
            assert APDA_SITES[pc]==word
            value=sign(u.reg_read(registers[16]),u.reg_read(registers[17]),apda['lo'],apda['hi'],0,0)
            u.reg_write(registers[16],value);u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc==B+0x8085170:
            assert word==0xD538D099
            u.reg_write(registers[25],int(source['architecture']['ap_thread']['registers']['tpidr_el1'],16))
            u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.format_sites:return
        expected,op=arch.format_sites[pc];assert expected==word and op in ('pacibsp','retab','pacia','blraa'),(hex(pc),op)
        key=config['keys']['APIB' if op in ('pacibsp','retab') else 'APIA']
        if op in ('pacibsp','retab'):
            pointer=u.reg_read(UC_ARM64_REG_X30);modifier=u.reg_read(UC_ARM64_REG_SP)
        elif op=='pacia':
            pointer=u.reg_read(registers[word&31]);modifier=u.reg_read(registers[word>>5&31])
        else:
            pointer=u.reg_read(registers[word>>5&31]);modifier=u.reg_read(registers[word&31])
        value=(sign if op in ('pacibsp','pacia') else auth)(pointer,modifier,key['lo'],key['hi'],0,0)
        if op=='pacibsp':u.reg_write(UC_ARM64_REG_X30,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        elif op=='pacia':u.reg_write(registers[word&31],value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        elif op=='blraa':u.reg_write(UC_ARM64_REG_X30,pc+4);u.reg_write(UC_ARM64_REG_PC,value)
        else:u.reg_write(UC_ARM64_REG_PC,value)
    def read(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);data=bus.read(a,n);admit(a,n);u.mem_write(a,data)
    def write(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);bus.write(a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda u,t,a,n,v,d:(admit(a,n) or True))
    stack=meta['explicit_inputs']['stack'];bus.put(int(stack['address'],16),b'\xCC'*stack['size'])
    set_frame(meta['initial_frame']);stop_pc=int(lab['frame']['pc'],16)
    uc.emu_start(int(meta['initial_frame']['pc'],16),stop_pc+4,count=100000)
    assert strict_seen;assert_frame(lab['frame']);assert bus.bytes==ram(lab)
    constructor_words=len(executed)
    stack=allocator['explicit_inputs']['stack'];bus.put(int(stack['address'],16),b'\xCC'*stack['size'])
    set_frame(allocator['initial_frame']);stop_pc=int(final['frame']['pc'],16)
    uc.emu_start(int(allocator['initial_frame']['pc'],16),stop_pc+4,count=100000)
    assert_frame(final['frame']);assert bus.bytes==ram(final)
    flatten=lambda rows:[(r[1],r[2]+k,v) for r in rows if r[0]=='w' for k,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(bus.accesses)==flatten(trace['accesses'])
    assert bus.pool_storage_admissions==trace['storage_admissions']
    assert all(HASH+k not in bus.bytes and SLOT+k not in bus.bytes for k in range(8))
    assert final['initializer']['consumer_frame']==source['initializer']['consumer_frame']
    count=int.from_bytes(bytes(bus.bytes[THREAD+0x1A8+k] for k in range(4)),'little')
    assert count==2 and int.from_bytes(bytes(bus.bytes[SMR+32+k] for k in range(8)),'little')==2
    main_words=len(executed);main_accesses=list(bus.accesses)
    so=output/'registry-pool-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',str(Path(__file__).with_name('initializer_registry_pool.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()))
    lib.pool_metaclass_fields.argtypes=[C.c_void_p,C.c_uint64]
    event=next(e for e in final['architecture']['events'] if e.get('pc')==hex(B+0x857D8A4) and e.get('operation')=='pacda')
    shape=C.create_string_buffer(0x28);lib.pool_metaclass_fields(shape,int(event['result'],16))
    for a,n in ((0,8),(0x10,8),(0x20,8)):
        assert bytes(bus.bytes[META+a+k] for k in range(n))==shape.raw[a:a+n]
    lib.pool_expansion_alloc_flags.argtypes=[C.c_uint32];lib.pool_expansion_alloc_flags.restype=C.c_uint32
    flags=int.from_bytes(bytes.fromhex(json.loads((output/'discovery.json').read_text())['metaclass_expansion_typed_site']['image_bytes'])[0x28:0x2C],'little')
    assert lib.pool_expansion_alloc_flags(flags)==int(allocator['constructor_frame']['x'][1],16)==0x8004
    lib.pool_kalloc_sizes_and_first_name.argtypes=[C.c_void_p,C.c_void_p];lib.pool_kalloc_sizes_and_first_name.restype=C.c_size_t
    sizes=(C.c_uint32*22)();name=C.create_string_buffer(32)
    assert lib.pool_kalloc_sizes_and_first_name(sizes,name)==9
    assert bytes(sizes)==bytes(bus.bytes[B+0xAC14AB8+k] for k in range(88))
    name_address=int(allocator['initial_frame']['sp'],16)-0x40-0xF0+0x50
    assert bytes(bus.bytes[name_address+k] for k in range(10))==name.raw[:10]==b'kalloc.16\0'
    # Exact newly lifted ADD-extended UXTH word: exercise truncation and u64 wrap.
    unit=worker.WorkerMemory(payload.read_bytes());unit.code=dict(bus.code);f=abi.Frame()
    f.pc=B+0x8085314;f.x[8]=0xFFFFFFFFFFFF8001;f.x[21]=0xF0F000000001FFFF;f.sp=0x200000;f.nzcv=0xA
    before=frame_json(f);run_maps(unit,arch,f,abi,[(map_directory,maps[0][1])],boundary=B+0x8085318)
    assert not f.error and f.x[0]==0x8000
    set_frame(before);stop_pc=B+0x8085318;uc.emu_start(B+0x8085314,stop_pc+4,count=2)
    assert_frame(frame_json(f));assert not unit.bytes
    report=dict(status='PASS',cases=3,new_executed_instructions=main_words,constructor_instructions=constructor_words,
        allocator_instructions=main_words-constructor_words,new_native_writes=sum(r[0]=='w' for r in trace['accesses']),
        oracle='saved native vs Unicorn original words: strict PACDA boundary snapshot; explicit LAB APDA by existing QEMU C signer; all GPR/SIMD/SP/PC/NZCV/full RAM/ordered write bytes/storage definedness; readable C metadata/flags/22 size classes/name; exact ADD UXTH word',
        strict_stop=strict['frame']['pc'],typed_zone_stop=lab['frame']['pc'],resource_stop=final['frame']['pc'],
        missing_zone_lock='0xfffffe000ab61080',lookup_preemption_count=1,current_preemption_count=2,SMR_read_sequence=2,
        lookup_pc=meta['lookup_frame']['pc'],original_AP_initializer_pc=final['initializer']['consumer_frame']['pc'],
        hash_published=False,gIODTPlane_published=False,new_map_words=858,new_ISA_semantics=1,
        new_architecture_sites=['857d8a4 PACDA X16,X17 (optional LAB)','8085170 MRS X25,TPIDR_EL1'],
        native_main_case_reexecuted=False,old_279_and_483_cases_reexecuted=False)
    (output/'oracle-trace.json').write_text(json.dumps(dict(executed=executed,accesses=main_accesses),indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','output','sign-oracle','auth-oracle'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
