"""New boundary-entry data connection, retaining all unimplemented services.

Three explicitly supplied entry Frames share bytes. They are not a fabricated
successful vm_swap_put / map_create_upl / vnode_pageout execution.
"""
import ast
import ctypes as C
import hashlib
import json
import pathlib
import struct
import sys
import types
import unicorn as uc
from unicorn import arm64_const as A
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import P,OUT,B,raw,read
from adapter import load_abi,run

U=C.c_uint64
OLD=P/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
def bounded_unicorn(*a,**kw):
    em=uc.Uc(*a,**kw);em.ctl_set_tcg_buffer_size(16*1024**2);return em
bounded_uc=types.SimpleNamespace(**vars(uc));bounded_uc.Uc=bounded_unicorn
ns=dict(C=C,U=U,json=json,pathlib=pathlib,hashlib=hashlib,struct=struct,
        uc=bounded_uc,A=A,Cs=Cs,CS_ARCH_ARM64=CS_ARCH_ARM64,CS_MODE_ARM=CS_MODE_ARM)
for file,names in (('runtime.py',{'SoftwarePAC','StrictImage'}),('engine.py',{'Bus','Arch','Original'})):
    exec(compile(ast.Module(body=[n for n in ast.parse((OLD/file).read_text()).body if isinstance(n,ast.ClassDef) and n.name in names],type_ignores=[]),str(OLD/file)+':existing-engines','exec'),ns)
ABI=load_abi(str(P))
receipt=json.loads((OUT/'source-receipt.json').read_text())
code={int(w[0],16):read(int(w[0],16),4) for fn in receipt['functions'] for w in fn['words']}
assert all(code[int(w[0],16)].hex()==w[1] for fn in receipt['functions'] for w in fn['words'])
SOC,UPL,THREAD,CSEG,BUFFER=0x55000,0x50000,0x60000,0x75000,0x80000
SP,RETURN=0x34000,0x90000
CALLBACK=B+0x80b9964
LOCK=B+0xab5b3a0;DONE=B+0xab5b390;RUNNING=B+0xab9aa98
lib=C.CDLL(str(OUT/'readable.so'))
lib.swapout_context_fields.argtypes=[C.c_void_p,U,U]
lib.swapfile_publish_iodone.argtypes=[C.c_void_p,U]
lib.swapout_completion_fields.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]

def fixture(running):
    pac=ns['SoftwarePAC']({k:hashlib.sha256(('explicit lifetime test '+k).encode()).digest() for k in ('ia','ib','da','db')})
    bus=ns['Bus'](ns['StrictImage'](raw,0x8000,{},pac));bus.code=code
    soc=bytearray(b'\xa5'*0x40);soc[:12]=bytes(12)
    bus.declare(SOC,soc)
    upl=bytearray(0x90);struct.pack_into('<I',upl,0x10,1);bus.declare(UPL,upl)
    thread=bytearray(0x700);struct.pack_into('<I',thread,0x4a0,0x12345678);struct.pack_into('<I',thread,0x1a8,3);bus.declare(THREAD,thread)
    cseg=bytearray(0x100);struct.pack_into('<Q',cseg,0x70,BUFFER);bus.declare(CSEG,cseg)
    stack=bytearray(b'\xa5'*0x8000)
    struct.pack_into('<I',stack,SP-0x30000+0x14,0x4000)
    struct.pack_into('<I',stack,SP-0x30000+0x1c,0x4000)
    struct.pack_into('<Q',stack,SP-0x30000+0x30,UPL)
    struct.pack_into('<I',stack,SP-0x30000+0x3c,0)
    bus.declare(0x30000,stack)
    globals_page=bytearray(4096);struct.pack_into('<I',globals_page,0x390,7);bus.declare(B+0xab5b000,globals_page)
    running_page=bytearray(4096);running_page[0xa98]=running;bus.declare(B+0xab9a000,running_page)
    f=ABI.Frame()
    for j in range(31):f.x[j]=0xabc000+j*0x100
    for j in range(32):f.q[j][:]=bytes([j])*16
    f.sp=SP;f.pc=B+0x80b8d48;f.x[28]=SOC;f.x[21]=CSEG;f.x[29]=SP+0x70
    f.x[30]=RETURN;f.nzcv=9
    return bus,ns['Arch'](pac,{'tpidr_el1':THREAD}),f

def regs(f):
    return dict(x=list(f.x),q=[bytes(q).hex() for q in f.q],sp=int(f.sp),pc=int(f.pc),nzcv=int(f.nzcv))
def beats(bus):return [r for r in bus.log if r[0] in ('r','w')]
def value(bus,address,n=8):return int.from_bytes(bus.read_backing(address,n),'little')
def save(name,bus,f):
    (OUT/(name+'.json')).write_text(json.dumps(dict(frame=regs(f),memory={hex(a):bytes(d).hex() for a,d in bus.regions.items()},accesses=beats(bus)),indent=2))

results=[]
for running in (0,1):
    nb,na,nf=fixture(running);ob,oa,of=fixture(running)
    original=ns['Original'](ob,oa,of,code)
    phase_results=[]
    model_soc=C.create_string_buffer(bytes(nb.regions[SOC]),0x40)
    model_upl=C.create_string_buffer(bytes(nb.regions[UPL]),0x90)
    for phase in ('context-writer','upl-publisher','deallocate-real-callback'):
        if phase=='context-writer':
            boundary=B+0x80b72c0
        elif phase=='upl-publisher':
            # New explicit post-vm_map_create_upl entry, not an injected return.
            for f in (nf,of):
                f.pc=B+0x8500c54;f.sp=SP;f.x[29]=SP+0x70
                f.x[0]=0;f.x[19]=0x10000;f.x[20]=0x4000;f.x[21]=0x70000
                f.x[22]=0;f.x[23]=SOC+0x28;f.x[24]=0
            boundary=B+0x84fbd4c
        else:
            # Independent public UPL-release API invocation after an external
            # completed-I/O handoff; the missing vnode_pageout is not executed.
            for f in (nf,of):
                f.pc=B+0x80f96a8;f.sp=SP;f.x[0]=UPL;f.x[30]=RETURN
            boundary=B+(0x8047c54 if not running else 0x802ca00)
        for f in (nf,of):f.error=f.detail=0
        stop=run(nb,na,nf,RETURN,artifact_root=P,run_root=OUT)
        original_stop=original.run([boundary],limit=2000)
        assert original_stop is None,original_stop
        assert nf.pc==of.pc==boundary,(phase,hex(nf.pc),stop)
        assert regs(nf)==regs(of),(phase,'registers')
        assert nb.regions==ob.regions,(phase,'memory')
        assert beats(nb)==beats(ob),(phase,'ordered memory beats')
        if phase=='context-writer':
            signed=value(nb,SOC+0x30)
            assert na.pac.auth(signed,0xd507,'ia')==CALLBACK
            assert value(nb,SOC+0x28)==SOC and value(nb,SOC+0x38,4)==0
            lib.swapout_context_fields(model_soc,SOC,signed)
            assert model_soc.raw==bytes(nb.regions[SOC])
            assert list(nf.x[:5])==[BUFFER,SOC+0x20,0x4000,CSEG,SOC]
        elif phase=='upl-publisher':
            assert value(nb,UPL+0x50)==SOC+0x28
            lib.swapfile_publish_iodone(model_upl,SOC+0x28)
            assert model_upl.raw==bytes(nb.regions[UPL])
            assert list(nf.x[:6])==[0x70000,UPL,0,0x10000,0x4000,0]
        else:
            assert value(nb,UPL+0x10,4)==0 and value(nb,UPL+8)==0
            assert value(nb,SOC+4,4)==1 and value(nb,SOC+8,4)==0
            assert value(nb,DONE,4)==8 and value(nb,LOCK)==0x32345678
            assert value(nb,THREAD+0x1a8,4)==4
            count=C.c_uint32(7);lib.swapout_completion_fields(model_soc,0,C.byref(count))
            assert model_soc.raw==bytes(nb.regions[SOC]) and count.value==8
            if running:
                assert nf.x[0]==LOCK-8 and nf.x[1]==THREAD
            else:
                assert na.pac.auth(nf.x[0],0,'ia')==B+0x80b860c
                assert nf.x[1]==nf.x[2]==0
        phase_results.append(dict(phase=phase,pc=hex(nf.pc),x=[hex(v) for v in nf.x[:7]],sp=hex(nf.sp),lr=hex(nf.x[30]),native_stop=stop,original_registers_memory_beats_equal=True))
        save(f'running-{running}-{phase}',nb,nf)
    results.append(dict(thread_running=running,phases=phase_results,
                        soc_done=value(nb,SOC+4,4),soc_error=value(nb,SOC+8,4),
                        done_count=value(nb,DONE,4),spin_lock=hex(value(nb,LOCK)),
                        thread_preemption_count=value(nb,THREAD+0x1a8,4)))
report=dict(new_words=142,reused_deallocate_words=99,
            fixture='explicit boundary-entry Frames and ordinary UPL/SOC/CSEG/stack/thread/global bytes; '
                    'one shared Bus/Frame per engine and real target PACIA-produced io_done; '
                    'no vm_swap_put, vm_map_create_upl or vnode_pageout success is supplied',
            cases=results)
(OUT/'result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
