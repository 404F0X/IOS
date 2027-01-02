"""New program-resource boundaries and finite segment ABIs versus original words/C."""
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from program_surface import prepare,inputs,STORAGE,STACK,B
from initializer_registry_permanent_check import ram,data,val
from initializer_registry_thread import frame_json
from initializer_got_runtime import run_maps
from initializer_registry_pool import lab_apda_profile
from ap_pauth import lab_profile

def check(kernel,payload,artifact_root,source_checkpoint,output,sign_oracle,auth_oracle,resume=False):
    prior=json.loads((output/'checks.json').read_text()) if resume else {}
    completed={c['case'] for c in prior.get('cases',[])}
    source,bus,abi,arch,maps,fx=prepare(kernel,payload,artifact_root,source_checkpoint,output)
    f,meta=inputs(source,bus,abi);initial=dict(bus.bytes)
    final=json.loads((output/'checkpoint.json').read_text());target=ram(final)
    retained=json.loads((output/'trace.json').read_text());native_meta=final['initializer']['program_surface']
    assert native_meta['initial_frame']==frame_json(f)
    libpath=output/'program-readable.so'
    if not resume or not libpath.exists():
        subprocess.run(['cc','-shared','-fPIC','-std=c11','-O2','-Wall','-Wextra','-Werror',
            str(Path(__file__).with_name('program_surface.c')),'-o',str(libpath)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(libpath.resolve()))
    class Arguments(C.Structure):_fields_=[(n,C.c_uint64) for n in ('driver','memory_descriptor','out_command','out_iova','mapper','one')]
    lib.ane_program_map_arguments.argtypes=[C.c_uint64]*4+[C.POINTER(Arguments)]
    a=Arguments();lib.ane_program_map_arguments(f.x[0],f.x[1],STORAGE+0x100,f.x[4],C.byref(a))
    assert list(f.x[:6])==[getattr(a,n) for n,_ in a._fields_]
    prefix=C.create_string_buffer(b'\xCC'*0xD0,0xD0)
    lib.ane_program_map_prefix.argtypes=[C.c_void_p,C.c_uint64]
    lib.ane_program_map_prefix(prefix,val(initial,B+0xAB4D000))
    prefix_sp=int(meta['initial_frame']['sp'],16)-0xD0
    for offset,n in ((0x68,8),(0x28,8),(0x24,4),(0x58,16),(0x30,32)):
        assert prefix.raw[offset:offset+n]==data(target,prefix_sp+offset,n)

    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX);pages=set()
    def admit(address,n=1):
        for page in range(address&~0xFFF,((address+n-1)&~0xFFF)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in bus.code.items():admit(pc,4);uc.mem_write(pc,word)
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr;auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile();apda=lab_apda_profile();executed=0;stop=0;pac=[]
    def instruction(u,pc,size,user):
        nonlocal executed
        if pc==stop:u.emu_stop();return
        executed+=1;word=int.from_bytes(bus.code[pc],'little')
        if arch.provider.read_sites.get(pc)==word:
            u.reg_write(regs[word&31],arch.provider.registers['tpidr_el1']);u.reg_write(UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.sites:return
        expected,op=arch.sites[pc];assert expected==word
        kind='APIB' if op in ('pacibsp','autibsp','retab') else 'APDA' if op in ('pacda','autda') else 'APIA'
        key=apda if kind=='APDA' else config['keys'][kind]
        if op in ('pacibsp','autibsp','retab'):pointer=u.reg_read(UC_ARM64_REG_X30);modifier=u.reg_read(UC_ARM64_REG_SP)
        elif op in ('pacia','pacda','autia','autda'):pointer=u.reg_read(regs[word&31]);modifier=u.reg_read(regs[word>>5&31])
        else:pointer=u.reg_read(regs[word>>5&31]);modifier=u.reg_read(regs[word&31])
        value=(sign if op in ('pacibsp','pacia','pacda') else auth)(pointer,modifier,key['lo'],key['hi'],0,0)
        pac.append(dict(pc=hex(pc),operation=op,pointer=hex(pointer),modifier=hex(modifier),result=hex(value),key_name=kind))
        if op in ('pacibsp','autibsp'):u.reg_write(UC_ARM64_REG_X30,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        elif op in ('pacia','pacda','autia','autda'):u.reg_write(regs[word&31],value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        elif op=='blraa':u.reg_write(UC_ARM64_REG_X30,pc+4);u.reg_write(UC_ARM64_REG_PC,value)
        else:u.reg_write(UC_ARM64_REG_PC,value)
    def read(u,t,address,n,value,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);v=bus.read(address,n);admit(address,n);u.mem_write(address,v)
    def write(u,t,address,n,value,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);bus.write(address,(value&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda u,t,address,n,v,d:(admit(address,n) or True))
    flatten=lambda rows:[(r[1],r[2]+k,v) for r in rows if r[0]=='w' for k,v in enumerate(bytes.fromhex(r[4]))]
    keys=('pc','operation','pointer','modifier','result','key_name')
    results=list(prior.get('cases',[]))
    def oracle(label,start,expected,expected_memory,expected_accesses,expected_pac,case_memory):
        nonlocal stop,pac
        if label in completed:return
        bus.bytes=dict(case_memory);bus.accesses=[];pac=[]
        for address in {a&~0xFFF for a in expected_memory}:admit(address)
        for reg,value in zip(regs,start['x']):uc.reg_write(reg,int(value,16))
        uc.reg_write(UC_ARM64_REG_SP,int(start['sp'],16));uc.reg_write(UC_ARM64_REG_PSTATE,int(start['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(start['q'])[n*16:n*16+16],'little'))
        stop=int(expected['pc'],16);admit(stop,4);before=executed
        uc.emu_start(int(start['pc'],16),stop+4,count=100000)
        assert [hex(uc.reg_read(reg)) for reg in regs]==expected['x'],(label,'GPR')
        assert hex(uc.reg_read(UC_ARM64_REG_PC))==expected['pc'] and hex(uc.reg_read(UC_ARM64_REG_SP))==expected['sp']
        assert uc.reg_read(UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
        assert b''.join(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32)).hex()==expected['q']
        assert bus.bytes==expected_memory,(label,'full RAM')
        assert flatten(bus.accesses)==flatten(expected_accesses),(label,'ordered writes')
        assert pac==[{k:e[k] for k in keys} for e in expected_pac],(label,'PAuth')
        results.append(dict(case=label,instructions=executed-before,entry=start['pc'],pc=expected['pc'],
            ordered_writes=sum(r[0]=='w' for r in expected_accesses)))
        (output/'checks.json').write_text(json.dumps(dict(status='IN_PROGRESS',cases=results),indent=2)+'\n')
    oracle('same own-Bus actual DMA-map prefix',meta['initial_frame'],native_meta['final_frame'],target,
        retained['accesses'],retained['pauth'],initial)
    assert final['frame']['pc']==hex(B+0x8EA7B98) and 0x29E118 not in target
    assert target[0x220245]==target[0x220244]==0
    def fixture(pc):
        bus.bytes=dict(initial);bus.accesses=[]
        g=abi.Frame();g.pc=pc;g.sp=STACK+0x7F00;g.x[:]=[0x100+n for n in range(31)];g.x[30]=0x7FFF0000
        C.memset(C.addressof(g.q),0xA5,C.sizeof(g.q));return g
    def native_case(label,g,end=None,strict=None):
        if label in completed:return None
        start=frame_json(g);memory=dict(bus.bytes);begin=len(arch.events)
        result=run_maps(bus,arch,g,abi,maps,boundary=end)
        if strict is not None:assert g.error==1 and (g.pc,g.detail)==strict,(label,hex(g.pc),g.error,hex(g.detail))
        else:assert g.error==0 and g.pc==end,(label,result)
        observed=dict(bus.bytes);accesses=list(bus.accesses);events=list(arch.events[begin:])
        oracle(label,start,frame_json(g),observed,accesses,events,memory)
        return observed
    # These are explicit closed-service call ABIs, not synthesized objects.
    g=fixture(B+0x8EA7A60)
    native_case('actual OSValueObject shared-surface-params factory',g,strict=(B+0x8EA7A78,B+0xACBA178))
    g=fixture(B+0xA182EC4);g.x[0],g.x[1],g.x[2]=0x6F002000,0x1357,0x6F003000
    native_case('actual IOSurface root/task lookup ABI',g,strict=(B+0xA182F98,0x6F002400))
    g=fixture(B+0x8F0656C);g.x[19],g.x[20]=0x6F004000,0x280000
    bus.put(0x6F004018,(0x1357).to_bytes(4,'little'))
    native_case('actual command surface-ID caller, finite external ID',g,strict=(B+0x8F06578,0x2900CA))
    g=fixture(B+0xA1739E4);g.x[0]=0x6F005000;bus.put(g.x[0]+0x30,(0x6F006000).to_bytes(8,'little'))
    m=native_case('complete IOSurface memory-descriptor getter, finite object ABI',g,end=0x7FFF0000)
    surface=C.create_string_buffer(b'\0'*0x30+(0x6F006000).to_bytes(8,'little'))
    lib.ane_program_memory_descriptor.argtypes=[C.c_void_p];lib.ane_program_memory_descriptor.restype=C.c_uint64
    if m is not None:assert g.x[0]==lib.ane_program_memory_descriptor(surface)==0x6F006000
    for bits,pc in ((32,B+0x8653970),(64,B+0x8656DC0)):
        g=fixture(pc);g.x[1],g.x[2],g.x[3],g.x[4]=0x123456789ABCD000,0x100001000,STORAGE+0x400,2
        m=native_case('complete OutputHost'+str(bits)+' finite existing IOVM segment',g,end=0x7FFF0000)
        buffer=C.create_string_buffer(b'\xCC'*0x100,0x100);fn=getattr(lib,'ane_program_output'+str(bits))
        fn.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p,C.c_uint32]
        if m is not None:
            assert fn(0x123456789ABCD000,0x100001000,buffer,2)==g.x[0]==1
            assert buffer.raw==data(m,STORAGE+0x400,0x100)
    lib.ane_program_map_output.argtypes=[C.c_uint32,C.c_void_p,C.c_void_p,C.c_uint64,C.c_void_p,C.c_void_p]
    for variant in (0x6F,0x70):
        g=fixture(B+0x8EA7F3C);g.x[26],g.x[21],g.x[24]=0x6F007000,STORAGE+0x100,0x6F008000
        bus.put(g.x[26],variant.to_bytes(4,'little'))
        bus.put(g.sp+0x58,(0x89ABCDEF).to_bytes(4,'little'));bus.put(g.sp+0x30,(0x123456789ABCD000).to_bytes(8,'little'))
        bus.put(g.sp+0x18,(STORAGE+0x110).to_bytes(8,'little'))
        m=native_case('actual 32/64 IOVM address publication, variant '+hex(variant),g,end=B+0x8EA7F5C)
        a32=C.c_uint32(0x89ABCDEF);a64=C.c_uint64(0x123456789ABCD000);iova=C.c_uint64();command=C.c_uint64()
        lib.ane_program_map_output(variant,C.byref(a32),C.byref(a64),0x6F008000,C.byref(iova),C.byref(command))
        if m is not None:assert (iova.value,command.value)==(val(m,STORAGE+0x100),val(m,STORAGE+0x110))
    report=dict(status='PASS',cases=results,new_original_instructions_this_invocation=executed,
        previously_completed_cases_skipped=len(completed),
        comparisons='all GPR/SIMD/SP/PC/NZCV, full own RAM, ordered write bytes; independent QEMU C QARMA; readable C exact call arguments/stack locals/getter/OutputHost32+64/IOVM address publication',
        main_checkpoint=str(output/'checkpoint.json'),main_stop_pc=hex(B+0x8EA7B98),missing_variant_address='0x29e118',
        actual_IOVM_service='IODMACommand::genIOVMSegments via authenticated command vtable+0xb8',
        actual_output_functions=dict(host32=hex(B+0x8653970),host64=hex(B+0x8656DC0)),
        external_segment_ABI_is_test_input=True,actual_program_IOVA_produced=False,ANEH_program_supplied=False,
        AFPPLoaded_published=False,old_seed_or_AFPP_checks_reexecuted=False,new_ISA_semantics=0)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output','sign-oracle','auth-oracle'):p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--resume',action='store_true',help='reuse already recorded successful new cases after a harness interruption')
    check(**vars(p.parse_args()))
