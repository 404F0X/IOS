"""Only the new own-ANE-Bus seed path; retained native versus original words/C."""
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from initializer_registry_seed import prepare_seed,COUNTER_PC,COUNTER_WORD,ARGS_DEST,SLOT
from initializer_registry_permanent_check import ram,val,data
from initializer_registry_pool import lab_apda_profile,HASH
from initializer_registry_thread import frame_json
from initializer_got_runtime import run_maps
from initializer_registry_thread_discover import B,THREAD,SMR
from ap_pauth import lab_profile

def check(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,
          random_map_directory,core_map_directory,allocator_map_directory,retained,output,sign_oracle,auth_oracle):
    source,bus,abi,arch,maps,fx=prepare_seed(kernel,payload,artifact_root,source_checkpoint,map_directory,
        registry_map_directory,vm_map_directory,random_map_directory,core_map_directory,None,allocator_map_directory)
    final=json.loads((retained/'checkpoint-checkpoint.json').read_text());target=ram(final)
    trace=json.loads((retained/'checkpoint-trace.json').read_text());meta=final['initializer']['registry_seed']
    assert source['frame']==meta['paused_random_frame']
    for r in meta['explicit_inputs']:bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    initial=dict(bus.bytes);output.mkdir(parents=True,exist_ok=True)
    # Independent readable algorithms consume the explicit entropy/counter ABI.
    so=output/'seed-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        str(Path(__file__).with_name('initializer_registry_seed.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()))
    class Result(C.Structure):_fields_=[(n,C.c_ubyte*size) for n,size in (('digest',32),('key',32),('value',32),('random',8))]
    randoms=[bytes.fromhex(r[4]) for r in trace['accesses'] if r[0]=='r' and r[1]==B+0x8138654]
    r=Result();outputs=C.create_string_buffer(8*len(randoms));entropy=C.create_string_buffer(bytes.fromhex(meta['entropy']))
    lib.ane_seed_sequence.argtypes=[C.c_void_p,C.c_uint64,C.c_uint,C.POINTER(Result),C.c_void_p]
    lib.ane_seed_sequence(entropy,0x123456789ABC,len(randoms),C.byref(r),outputs)
    assert outputs.raw==b''.join(randoms) and len(randoms)==5
    assert bytes(r.digest)==data(target,B+0xABEA7E1,32)
    assert bytes(r.key)==data(target,B+0xAB2F598,32) and bytes(r.value)==data(target,B+0xAB2F5D8,32)
    assert val(target,B+0xAB2F618)==len(randoms)+1
    assert data(target,ARGS_DEST+0x74,64)==b'\0'*64
    assert data(target,0x7A7B30,64)==b'\0'*64 and data(target,0x7A7AC0,112)==b'\0'*112
    # Publisher/consumer C helpers operate on a separate copy, with their ABI explicit.
    READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64)
    WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64)
    model=dict(initial)
    @READ
    def cr(ctx,a,p,n):C.memmove(p,data(model,a,n),n);return 0
    @WRITE
    def cw(ctx,a,p,n):model.update({a+k:v for k,v in enumerate(C.string_at(p,n))});return 0
    class API(C.Structure):_fields_=[('context',C.c_void_p),('read',READ),('write',WRITE)]
    api=API(None,cr,cw)
    lib.zone_random_publish.argtypes=[C.POINTER(API),C.c_uint64,C.c_uint64]
    lib.zone_random_consume.argtypes=[C.POINTER(API),C.c_uint64,C.c_uint64,C.c_uint]
    assert lib.zone_random_publish(C.byref(api),B,0x770000)==0
    publisher=ram(json.loads((retained/'publisher-checkpoint.json').read_text()))
    assert data(model,ARGS_DEST,0x188)==data(publisher,ARGS_DEST,0x188) and val(model,SLOT)==val(publisher,SLOT)
    assert lib.zone_random_consume(C.byref(api),B,0x7A7B30,64)==64
    assert data(model,0x7A7B30,64)==bytes(range(1,65)) and data(model,ARGS_DEST+0x74,64)==b'\0'*64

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
        for n in range(32):assert uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(f['q'])[n*16:n*16+16],('Q',n,f['pc'])
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr;auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile();apda=lab_apda_profile();pauth=[];executed=0;stop_pc=0;stages=[];counter_samples=0;dczva=[]
    def instruction(u,pc,size,user):
        nonlocal executed,counter_samples
        if pc==stop_pc:u.emu_stop();return
        executed+=1;word=int.from_bytes(bus.code[pc],'little')
        if (pc,word)==(COUNTER_PC,COUNTER_WORD):
            assert counter_samples==0;counter_samples+=1;u.reg_write(regs[word&31],0x123456789ABC);u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if (pc,word)==(B+0x7FC0C48,0xD50B7423):
            a=u.reg_read(UC_ARM64_REG_X3)&~63;bus.pc=pc;bus.write(a,b'\0'*64);admit(a,64);u.mem_write(a,b'\0'*64)
            dczva.append(dict(pc=hex(pc),address=hex(a),granule=64));u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc in arch.provider.read_sites:
            assert arch.provider.read_sites[pc]==word;u.reg_write(regs[word&31],int(source['architecture']['ap_thread']['registers']['tpidr_el1'],16))
            u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.sites:return
        expected,op=arch.sites[pc];assert expected==word
        kind='APIB' if op in ('pacibsp','autibsp','retab') else 'APDA' if op in ('pacda','autda') else 'APIA';key=apda if kind=='APDA' else config['keys'][kind]
        if op in ('pacibsp','autibsp','retab'):pointer=u.reg_read(UC_ARM64_REG_X30);modifier=u.reg_read(UC_ARM64_REG_SP)
        elif op in ('pacia','pacda','autia','autda'):pointer=u.reg_read(regs[word&31]);modifier=u.reg_read(regs[word>>5&31])
        else:pointer=u.reg_read(regs[word>>5&31]);modifier=u.reg_read(regs[word&31])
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
        set_frame(stage['initial_frame']);stop_pc=int(stage['final_frame']['pc'],16);start=executed
        uc.emu_start(int(stage['initial_frame']['pc'],16),stop_pc+4,count=1000000)
        assert_frame(stage['final_frame']);stages.append(dict(entry=stage['initial_frame']['pc'],stop=hex(stop_pc),instructions=executed-start))
        if stop_pc==COUNTER_PC and counter_samples==0:
            assert bus.bytes==ram(json.loads((retained/'strict-counter-checkpoint.json').read_text()))
        if stop_pc==B+0x808571C:
            assert bus.bytes==ram(json.loads((retained/'random-return-checkpoint.json').read_text()))
    assert bus.bytes==target
    flatten=lambda rows:[(r[1],r[2]+k,v) for r in rows if r[0]=='w' for k,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(bus.accesses)==flatten(trace['accesses'])
    keys=('pc','operation','pointer','modifier','result','key_name')
    assert pauth==[{k:e[k] for k in keys} for e in trace['pauth'][len(source['architecture']['events']):]]
    for relocation in trace['relocations']:
        record=relocation['record']
        if not record['auth']:assert record['target']==int(relocation['value'],16);continue
        key=config['keys']['APIA'];field=int(relocation['field'],16);modifier=int(relocation['modifier'],16)
        assert modifier==(field if field==B+0x79C4000 else ((field&0xFFFFFFFFFFFF)|(record['diversity']<<48)) if record['addrdiv'] else record['diversity'])
        assert sign(record['target'],modifier,key['lo'],key['hi'],0,0)==int(relocation['value'],16)
    assert counter_samples==1 and val(target,THREAD+0x1A8,4)==1 and val(target,SMR+32)==2
    assert final['initializer']['consumer_frame']==source['initializer']['consumer_frame']
    assert final['initializer']['registry_pool']['lookup_frame']==source['initializer']['registry_pool']['lookup_frame']
    assert all(HASH+k not in target for k in range(8))
    # Exercise only the three newly implemented SIMD words with a rich new input.
    f=abi.Frame();f.pc=B+0x8085834;f.sp=0x10000;f.nzcv=10;f.x[8]=0xFF81037E55AA00F0;C.memset(C.addressof(f.q),0xA5,C.sizeof(f.q))
    set_frame(frame_json(f));stop_pc=B+0x8085840;before=executed
    uc.emu_start(f.pc,stop_pc+4,count=4)
    result=run_maps(bus,arch,f,abi,[(allocator_map_directory,maps[1][1])],boundary=stop_pc)
    assert f.error==0 and f.pc==stop_pc;assert_frame(frame_json(f))
    assert bytes(f.q[0])==int(f.x[8]).bit_count().to_bytes(2,'little')+b'\0'*14 and f.nzcv==10
    report=dict(status='PASS',new_original_instructions=before,new_SIMD_unit_instructions=executed-before,
        PAuth_operations=len(pauth),stages=stages,random_outputs=[v.hex() for v in randoms],
        new_native_writes=sum(r[0]=='w' for r in trace['accesses']),Frame_bytes=C.sizeof(abi.Frame),Env_bytes=C.sizeof(abi.Env),
        comparisons='retained native / original words: all GPR/SIMD/SP/PC/NZCV, full own RAM, ordered write bytes; QEMU C QARMA actual sites/fixups; readable C publisher/seed consumption/SHA256/five HMAC-DRBG outputs and state; three new SIMD words rich input',
        LAB_counter_samples=counter_samples,DCZVA=dczva,strict_without_counter_pc=hex(COUNTER_PC),real_RETAB_return=hex(B+0x808571C),
        stop_pc=final['frame']['pc'],missing_address=hex(B+0x79D3B40),preemption=1,SMR_sequence=2,
        core_words=2146,allocator_words=1164,new_private_SIMD_words=3,VM_RAM_or_tokens_imported=False,old_checks_reexecuted=False,native_seed_case_reexecuted=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','vm-map-directory',
              'random-map-directory','core-map-directory','allocator-map-directory','retained','output','sign-oracle','auth-oracle'):p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
