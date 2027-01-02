"""Independent IOService-plane key, initialized-object and publication ABIs."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import unicorn as uc
from unicorn import arm64_const as ar
import apfs_name_select_check as select
from apfs_hash_setup_check import B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import compressed, load, memory, save
from mmu_runtime_device_mapper_check import Read, Write, Action
from mmu_runtime_environment_check import Invoke

RAW_BASE=B+0x7004000
PLANE=B+0x18d10000
GLOBAL=B+0xaba4290
SYMBOLS=tuple(B+0x18d20000+i*0x100 for i in range(5))
STACK,SP=0x9800000,0x9803000
OUT=(HERE.parents[1]/LIVE/'apfs-plane').resolve()
GPR=[getattr(ar,'UC_ARM64_REG_X'+str(i)) for i in range(29)]+[ar.UC_ARM64_REG_FP,ar.UC_ARM64_REG_LR]
STAGES={'keys':(B+0x861a2a0,B+0x85fde68),
        'initialized-object':(B+0x85fe04c,B+0x85fe064),
        'publication':(B+0x861a2c8,B+0x861a2d0)}


def publication(actor):
    """Read the separately published explicit factory-result plane."""
    assert actor in ('target','C')
    row=load(OUT/f'{actor}.json.gz')
    cells=memory(row['blocks'])
    address=int.from_bytes(bytes(cells[GLOBAL+i] for i in range(8)),'little')
    assert address==PLANE
    return address,bytes(cells[address+i] for i in range(0x40))


def base(entry):
    x=[0x100+i for i in range(31)];x[30]=0x110000
    return dict(entry=entry,sp=SP,registers=x,blocks=[
        dict(address=STACK,data=(b'\xcc'*0x4000).hex()),
        dict(address=B+0xab4d000,data=(0x123456789abcdef0).to_bytes(8,'little').hex()),
        dict(address=PLANE,data=(b'\xa5'*0x40).hex()),
        dict(address=GLOBAL,data=bytes(8).hex())],
        symbol_services=[dict(value=s) for s in SYMBOLS],
        provenance='Independent software ABI; explicit external symbol identities and initialized object backing; opaque caller return PAC')


def cstring(read,address):
    data=bytearray()
    while True:
        byte=read(address+len(data),1)[0]
        if not byte:return bytes(data).decode()
        data.append(byte)


def original(k,c,end):
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    mapped=set();trace=[];calls=[];helpers=[];failure=[];pages=[]
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def map_page(page):
        if page in mapped:return
        machine.mem_map(page,0x1000);mapped.add(page)
        if RAW_BASE<=page and page+0x1000<=RAW_BASE+len(k.raw):
            machine.mem_write(page,k.raw[page-RAW_BASE:page-RAW_BASE+0x1000]);pages.append(page)
    for b in c['blocks']:
        data=bytes.fromhex(b['data'])
        for page in range(b['address']&~0xfff,(b['address']+len(data)+0xfff)&~0xfff,0x1000):map_page(page)
        machine.mem_write(b['address'],data)
    def unmapped(_,access,address,size,value,opaque):
        if RAW_BASE<=address and address+size<=RAW_BASE+len(k.raw):
            for page in range(address&~0xfff,(address+size+0xfff)&~0xfff,0x1000):map_page(page)
            return True
        failure.append([access,address,size]);return False
    def hook(_,pc,size,opaque):
        if pc==end:machine.emu_stop();return
        trace.append(pc)
        if pc==B+0x85c191c:
            i=len(calls);assert i<len(c['symbol_services'])
            name=machine.reg_read(ar.UC_ARM64_REG_X0)
            calls.append(dict(pc=pc,return_pc=machine.reg_read(ar.UC_ARM64_REG_LR),
                              key=cstring(machine.mem_read,name),value=c['symbol_services'][i]['value']))
            machine.reg_write(ar.UC_ARM64_REG_X0,calls[-1]['value'])
            machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR));return
        if pc in (B+0x8125fcc,B+0x7fc68c0):helpers.append(pc)
        word=int.from_bytes(machine.mem_read(pc,4),'little')
        if word==0xd503237f:machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif word==0xd65f0fff:machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))
    machine.hook_add(uc.UC_HOOK_MEM_UNMAPPED,unmapped)
    machine.hook_add(uc.UC_HOOK_CODE,hook)
    for reg,v in zip(GPR,c['registers']):machine.reg_write(reg,v)
    machine.reg_write(ar.UC_ARM64_REG_SP,c['sp'])
    machine.emu_start(c['entry'],end,count=100000)
    assert not failure,failure
    assert machine.reg_read(ar.UC_ARM64_REG_PC)==end
    blocks=[dict(address=b['address'],data=bytes(machine.mem_read(b['address'],len(bytes.fromhex(b['data'])))).hex()) for b in c['blocks']]
    words=[]
    for pc in sorted(set(trace)-{B+0x85c191c}):
        raw=bytes(machine.mem_read(pc,4));instruction=next(decoder.disasm(raw,pc))
        words.append([pc,raw.hex(),instruction.mnemonic,instruction.op_str])
    return dict(stop=end,frame=dict(x=[machine.reg_read(r) for r in GPR],sp=machine.reg_read(ar.UC_ARM64_REG_SP)),
                blocks=blocks,symbol_calls=calls,helpers=helpers,trace=trace,source_words=words,
                kernel_pages=sorted(pages),instructions=len(trace))


def reference(lib,k,c):
    cells=memory(c['blocks']);calls=[];errors=[]
    def read_bytes(a,n):
        if all(a+j in cells for j in range(n)):return bytes(cells[a+j] for j in range(n))
        assert RAW_BASE<=a and a+n<=RAW_BASE+len(k.raw),hex(a)
        return k.raw[a-RAW_BASE:a-RAW_BASE+n]
    @Read
    def read(_,pc,a,n,out):
        try:out[0]=int.from_bytes(read_bytes(a,n),'little');return 1
        except Exception as error:errors.append(str(error));return 0
    @Write
    def write(_,pc,a,n,v):
        if not all(a+j in cells for j in range(n)):errors.append([pc,a,n]);return 0
        cells.update(enumerate(v.to_bytes(n,'little'),a));return 1
    @Action
    def action(*args):errors.append('unexpected architectural service');return 0
    @Invoke
    def invoke(_,ptr,out):
        q=ptr.contents;r=out.contents;i=len(calls)
        assert q.target==B+0x85c191c and i<len(c['symbol_services'])
        calls.append(dict(pc=q.target,return_pc=q.return_pc,key=cstring(read_bytes,q.arguments[0]),
                          value=c['symbol_services'][i]['value']))
        r.value=calls[-1]['value'];r.stop=q.return_pc;r.status=0;r.returned=1;return 1
    bus=Bus(None,read,read,write,action);x=(U*31)(*c['registers']);sp=U(c['sp']);r=Result()
    lib.apfs_plane_reference(C.byref(bus),c['entry'],x,C.byref(sp),invoke,None,C.byref(r))
    assert not errors and not r.status,(errors,r.status,hex(r.stop))
    blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j] for j in range(len(bytes.fromhex(b['data'])))).hex()) for b in c['blocks']]
    return dict(stop=r.stop,frame=dict(x=list(x),sp=sp.value),blocks=blocks,symbol_calls=calls)


def stage(out,name,k,c,lib,end):
    folder=out/name;folder.mkdir(parents=True,exist_ok=True)
    compressed(folder/'input.json.gz',c)
    pair={'target':original(k,c,end),'C':reference(lib,k,c)}
    for actor,row in pair.items():compressed(folder/f'{actor}.json.gz',row)
    t,g=pair['target'],pair['C']
    assert t['stop']==g['stop']==end
    assert t['symbol_calls']==g['symbol_calls']
    tm,gm=(memory(pair[a]['blocks']) for a in ('target','C'))
    assert all(tm[a]==gm[a] for a in tm if not STACK<=a<STACK+0x4000)
    assert t['frame']['sp']==g['frame']['sp']
    print(name,t['instructions'],hex(end),flush=True)
    return pair


def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True);k=KC(args.kernel)
    so=out/'plane.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-shared','-fPIC',str(HERE/'apfs_plane.c'),'-o',str(so)],check=True)
    lib=C.CDLL(str(so.resolve()))
    lib.apfs_plane_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),Invoke,C.c_void_p,C.POINTER(Result)]
    start,end=STAGES['keys'];c=base(start)
    keys=stage(out,'keys',k,c,lib,end)
    expected=['IOService','IOServiceParentLinks','IOServiceChildLinks','IOServiceName','IOServiceLocation']
    actual=[call['key'] for call in keys['target']['symbol_calls']]
    assert actual==expected,actual
    assert keys['target']['helpers'].count(B+0x8125fcc)==5
    assert keys['target']['helpers'].count(B+0x7fc68c0)==6
    for row in keys.values():
        x=row['frame']['x'];assert [x[i] for i in (19,20,21,22,24)]==list(SYMBOLS)
    # Explicit initialized-object success ABI; no constructor/registration execution.
    start,end=STAGES['initialized-object'];c=base(start)
    for i,s in zip((19,20,21,22,24),SYMBOLS):c['registers'][i]=s
    c['registers'][23]=PLANE
    c['provenance']='Independent initialized-object success ABI with explicit object and symbol inputs; stop before registry lock'
    initialized=stage(out,'initialized-object',k,c,lib,end)
    for row in initialized.values():
        m=memory(row['blocks']);assert row['frame']['x'][0]==B+0xaba21a0
        assert bytes(m[PLANE+i] for i in range(0x10))==b'\xa5'*0x10
        assert bytes(m[PLANE+i] for i in range(0x10,0x38))==b''.join(s.to_bytes(8,'little') for s in SYMBOLS)
    # A separate factory-return input publishes this explicit plane.
    start,end=STAGES['publication'];c=base(start);c['registers'][0]=PLANE
    expected_object=b'\xa5'*0x10+b''.join(s.to_bytes(8,'little') for s in SYMBOLS)+b'\xa5'*8
    next(b for b in c['blocks'] if b['address']==PLANE)['data']=expected_object.hex()
    c['provenance']='Independent IOService initialize publication ABI; explicit makePlane factory return X0, not an executed registry success'
    published=stage(out,'publication',k,c,lib,end)
    for actor,row in published.items():
        compressed(out/f'{actor}.json.gz',row)
        m=memory(row['blocks']);assert int.from_bytes(bytes(m[GLOBAL+i] for i in range(8)),'little')==PLANE
    save(out/'checks.json',dict(status='PASS_APFS_PLANE',keys=actual,
        plane=PLANE,bytes=0x40,global_address=GLOBAL,external_symbol_identities=list(SYMBOLS),
        original_strlcpy_calls=5,original_strlen_calls=6,
        independent_abis=list(STAGES),registry_lock_executed=False,registry_success_supplied=False,
        references=['XNU IOService.cpp:455','XNU IORegistryEntry.cpp:201']))
    print('PASS_APFS_PLANE',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=OUT)
    run(p.parse_args())
