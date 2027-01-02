"""Only new permanent-zone/allocator/digest words versus retained native output."""
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from initializer_registry_permanent import prepare_permanent,ZONE_ARRAY,ZONE,BLOCK
from initializer_registry_pool import lab_apda_profile,HASH
from initializer_registry_thread_discover import B,THREAD,SMR
from initializer_registry_discover import SLOT
from ap_pauth import lab_profile

def ram(cp):return {int(r['address'],16)+k:v for r in cp['ram'] for k,v in enumerate(bytes.fromhex(r['data']))}
def val(memory,a,n=8):return int.from_bytes(bytes(memory[a+k] for k in range(n)),'little')
def data(memory,a,n):return bytes(memory[a+k] for k in range(n))

def check(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,
          random_map_directory,output,sign_oracle,auth_oracle):
    source,bus,abi,arch,maps,fx=prepare_permanent(kernel,payload,artifact_root,source_checkpoint,map_directory,
        registry_map_directory,vm_map_directory,random_map_directory)
    final=json.loads((output/'checkpoint.json').read_text());target=ram(final)
    trace=json.loads((output/'trace.json').read_text());meta=final['initializer']['registry_permanent']
    assert source['frame']==meta['paused_allocator_frame'] and source['frame']['pc']==hex(B+0x8085184)
    assert len(meta['stages'])==3 and meta['zone_defaults_lock_written'] and meta['constructor_returned']
    inputs=meta['explicit_inputs']
    for r in inputs['image_storage']:bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    stack=inputs['stack'];bus.put(int(stack['address'],16),bytes.fromhex(stack['initial'])*stack['size'])
    initial=dict(bus.bytes)
    # Independent named-data C model; it receives the same initial storage.
    so=output/'permanent-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        str(Path(__file__).with_name('initializer_registry_permanent.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()))
    class Result(C.Structure):_fields_=[(n,C.c_uint64) for n in ('count','used','preemption','zone','stats','context','missing_pc','missing_address')]
    r=Result(count=val(initial,B+0xAB60F06,2),used=val(initial,B+0xABE4490,2),preemption=val(initial,THREAD+0x1A8,4))
    zones=C.create_string_buffer(data(initial,ZONE_ARRAY,38*0xC0),38*0xC0)
    security=C.create_string_buffer(data(initial,B+0x79D69A8,38*4),38*4)
    lib.permanent_zone_construct.argtypes=[C.c_void_p,C.c_void_p]+[C.c_uint64]*5+[C.POINTER(Result)]
    lib.permanent_zone_construct.restype=C.c_int
    assert lib.permanent_zone_construct(zones,security,B,B+0x70528E2,1,0xE200000044000020,0,C.byref(r))==0
    assert (r.count,r.used,r.preemption,r.zone,r.stats)==(38,1,2,ZONE,B+0xAC167D8)
    context=C.create_string_buffer(24)
    lib.permanent_expand_prefix.argtypes=[C.c_void_p]+[C.c_uint64]*3+[C.c_void_p,C.POINTER(Result)]
    assert lib.permanent_expand_prefix(zones,B,THREAD,int(meta['stages'][1]['initial_frame']['sp'],16),context,C.byref(r))==0
    assert zones.raw==data(target,ZONE_ARRAY,38*0xC0)
    assert security.raw==data(target,B+0x79D69A8,38*4)
    assert context.raw==data(target,r.context,24)
    assert (r.count,r.used,r.preemption)==(val(target,B+0xAB60F06,2),val(target,B+0xABE4490,2),val(target,THREAD+0x1A8,4))
    assert val(target,B+0xABE4398)==0 and data(initial,THREAD+0xC0,2)==data(target,THREAD+0xC0,2)
    digest=C.create_string_buffer(112);seed=C.create_string_buffer(64)
    lib.permanent_digest_prefix.argtypes=[C.c_void_p,C.c_void_p,C.POINTER(Result),C.c_uint64]
    lib.permanent_digest_prefix(digest,seed,C.byref(r),B)
    random_sp=int(meta['stages'][2]['initial_frame']['sp'],16)
    digest_address=random_sp-0x120+0x30;seed_address=random_sp-0x120+0xA0
    assert digest.raw==data(target,digest_address,112) and seed.raw==data(target,seed_address,64)
    assert (hex(r.missing_pc),hex(r.missing_address))==(final['frame']['pc'],hex(B+0x7AD54B0))
    assert val(target,B+0xABEA7E0,1)==0 and B+0x7AD54B0 not in target

    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX);pages=set()
    def admit(a,n=1):
        for p in range(a&~0xFFF,((a+n-1)&~0xFFF)+0x1000,0x1000):
            if p not in pages:uc.mem_map(p,0x1000);pages.add(p)
    for a in {v&~0xFFF for v in target}:admit(a)
    for a,b in bus.code.items():admit(a,4);uc.mem_write(a,b)
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    def set_frame(f):
        for a,b in zip(regs,f['x']):uc.reg_write(a,int(b,16))
        uc.reg_write(UC_ARM64_REG_SP,int(f['sp'],16));uc.reg_write(UC_ARM64_REG_PSTATE,int(f['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(f['q'])[n*16:n*16+16],'little'))
    def assert_frame(f):
        for n,(reg,expected) in enumerate(zip(regs,f['x'])):
            assert hex(uc.reg_read(reg))==expected,('X'+str(n),hex(uc.reg_read(reg)),expected,f['pc'])
        assert hex(uc.reg_read(UC_ARM64_REG_PC))==f['pc']
        assert hex(uc.reg_read(UC_ARM64_REG_SP))==f['sp']
        assert uc.reg_read(UC_ARM64_REG_PSTATE)>>28&15==int(f['nzcv'],16)
        assert all(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(f['q'])[n*16:n*16+16] for n in range(32))
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr;auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile();apda=lab_apda_profile();executed=[];pauth=[];stop_pc=0;stages=[]
    def instruction(u,pc,size,user):
        if pc==stop_pc:u.emu_stop();return
        executed.append(hex(pc));word=int.from_bytes(bus.code[pc],'little')
        if pc in arch.provider.read_sites:
            assert arch.provider.read_sites[pc]==word
            u.reg_write(regs[word&31],int(source['architecture']['ap_thread']['registers']['tpidr_el1'],16))
            u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.sites:return
        expected,op=arch.sites[pc];assert expected==word
        kind='APIB' if op in ('pacibsp','autibsp','retab') else 'APDA' if op in ('pacda','autda') else 'APIA'
        key=apda if kind=='APDA' else config['keys'][kind]
        if op in ('pacibsp','autibsp','retab'):
            pointer=u.reg_read(UC_ARM64_REG_X30);modifier=u.reg_read(UC_ARM64_REG_SP)
        elif op in ('pacia','pacda','autia','autda'):
            pointer=u.reg_read(regs[word&31]);modifier=u.reg_read(regs[word>>5&31])
        else:
            pointer=u.reg_read(regs[word>>5&31]);modifier=u.reg_read(regs[word&31])
        value=(sign if op in ('pacibsp','pacia','pacda') else auth)(pointer,modifier,key['lo'],key['hi'],0,0)
        pauth.append(dict(pc=hex(pc),operation=op,pointer=hex(pointer),modifier=hex(modifier),result=hex(value),key_name=kind))
        if op in ('pacibsp','autibsp'):u.reg_write(UC_ARM64_REG_X30,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        elif op in ('pacia','pacda','autia','autda'):u.reg_write(regs[word&31],value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        elif op=='blraa':u.reg_write(UC_ARM64_REG_X30,pc+4);u.reg_write(UC_ARM64_REG_PC,value)
        else:u.reg_write(UC_ARM64_REG_PC,value)
    def read(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);value=bus.read(a,n);admit(a,n);u.mem_write(a,value)
    def write(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);bus.write(a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda u,t,a,n,v,d:(admit(a,n) or True))
    for n,stage in enumerate(meta['stages']):
        late=meta['random_initial_storage']
        if late['before_stage']==n:bus.put(int(late['address'],16),bytes.fromhex(late['data']))
        set_frame(stage['initial_frame']);stop_pc=int(stage['final_frame']['pc'],16);start=len(executed)
        uc.emu_start(int(stage['initial_frame']['pc'],16),stop_pc+4,count=100000)
        assert_frame(stage['final_frame']);stages.append(dict(entry=stage['initial_frame']['pc'],stop=hex(stop_pc),instructions=len(executed)-start))
    assert bus.bytes==target
    flatten=lambda rows:[(r[1],r[2]+k,v) for r in rows if r[0]=='w' for k,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(bus.accesses)==flatten(trace['accesses'])
    expected_events=[{k:e[k] for k in ('pc','operation','pointer','modifier','result','key_name')}
        for e in trace['pauth'][len(source['architecture']['events']):]]
    assert pauth==expected_events
    relocation=next(r for r in trace['relocations'] if r['record']['auth'])
    key=config['keys']['APIA'];field=int(relocation['field'],16)
    assert field==BLOCK+16 and int(relocation['modifier'],16)==field
    assert sign(relocation['record']['target'],field,key['lo'],key['hi'],0,0)==int(relocation['value'],16)
    assert final['initializer']['consumer_frame']==source['initializer']['consumer_frame']
    assert final['initializer']['registry_pool']['lookup_frame']==source['initializer']['registry_pool']['lookup_frame']
    assert val(target,THREAD+0x1A8,4)==1 and val(target,SMR+32)==2
    assert all(HASH+k not in target and SLOT+k not in target for k in range(8))
    preemption=[int.from_bytes(bytes.fromhex(r[4]),'little') for r in trace['accesses'] if r[0]=='w' and r[2]==THREAD+0x1A8]
    assert preemption==[3,2,3,2,1]
    report=dict(status='PASS',cases=2,new_executed_instructions=len(executed),stages=stages,
        new_native_writes=sum(r[0]=='w' for r in trace['accesses']),
        oracle='retained native versus Unicorn original words; all GPR/SIMD/SP/PC/NZCV/full RAM/ordered write bytes; independent QEMU C QARMA PAC per executed site plus full-field block relocation; independent readable C 38 defaults/permanent geometry/self/stats/lock/expander/digest IV/seed-buffer clearing',
        constructor_return='0xfffffe0008731b84',reserved_defaults_lock_writer='0xfffffe000808a4a8',zone=hex(ZONE),
        actual_preemption_writes=preemption,SMR_sequence=2,stop_pc=final['frame']['pc'],missing_SPTMArgs_slot=hex(B+0x7AD54B0),
        hash_published=False,gIODTPlane_published=False,original_initializer_pc=source['initializer']['consumer_frame']['pc'],
        new_map_words=17,new_ISA_semantics=0,native_case_reexecuted=False,old_279_483_779_cases_reexecuted=False,
        reused_target_maps=['apfs-map-entry-zone','apfs-zone-early-random'],VM_RAM_phase_thread_PAC_token_imported=False)
    (output/'oracle-trace.json').write_text(json.dumps(dict(executed=executed,pauth=pauth,accesses=bus.accesses),indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','vm-map-directory',
              'random-map-directory','output','sign-oracle','auth-oracle'):p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
