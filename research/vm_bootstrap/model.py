"""Restore the accepted Bus without importing old fixture/check execution."""
import ast,ctypes as C,gzip,hashlib,json,pathlib,struct,sys,types
import unicorn as uc
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from adapter import load_abi,run
U=C.c_uint64
D=P/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
def bounded(*a,**kw):
    engine=uc.Uc(*a,**kw);engine.ctl_set_tcg_buffer_size(16*1024**2);return engine
unicorn=types.SimpleNamespace(**vars(uc));unicorn.Uc=bounded
ns=dict(C=C,U=U,json=json,pathlib=pathlib,hashlib=hashlib,struct=struct,uc=unicorn,A=A,
    Cs=Cs,CS_ARCH_ARM64=CS_ARCH_ARM64,CS_MODE_ARM=CS_MODE_ARM)
for name,wanted in [('runtime.py',{'SoftwarePAC','StrictImage'}),('engine.py',{'Bus','Arch','Original'})]:
    exec(compile(ast.Module(body=[n for n in ast.parse((D/name).read_text()).body
        if isinstance(n,ast.ClassDef)and n.name in wanted],type_ignores=[]),str(D/name),'exec'),ns)
# Reuse the accepted RCPC2 original-word handlers without importing their
# historical fixtures or invoking any old check. Unicorn lacks STLURB.
for file,name in [('spec_check.py','OriginalRCPC2'),('empty_registry_check.py','OriginalLoggingRCPC2')]:
    path=pathlib.Path(__file__).resolve().parents[1]/'apfs_pageout'/file
    scope=dict(ns=ns,B=B)
    exec(compile(ast.Module(body=[n for n in ast.parse(path.read_text()).body
        if isinstance(n,ast.ClassDef)and n.name==name],type_ignores=[]),str(path)+':accepted-ISA-only','exec'),scope)
    ns['Original']=scope[name]
class OriginalArchitecturalW(ns['Original']):
    def writereg(self,name,value):
        # Unicorn's Python W-register setter retains the old upper X bits.
        # Hook-emulated instructions still obey architectural Wn zeroing.
        if name.startswith('w')and name[1:].isdigit():
            return super().writereg('x'+name[1:],value&0xffffffff)
        return super().writereg(name,value)
ns['Original']=OriginalArchitecturalW
ABI=load_abi(str(P));RETURN=0x90000;THREAD=0x60000;STACK=0x3b0000
BASE=pathlib.Path(__file__).resolve().parents[4]
SOURCE=BASE/'apfs-early-vm-inventory/early-vm-cram-state.json.gz'
with gzip.open(SOURCE,'rt')as stream:saved=json.load(stream)
code={int(w[0],16):bytes.fromhex(w[1])for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']for w in fn['words']}

def regs(f):return dict(x=list(f.x),q=[bytes(q).hex()for q in f.q],sp=f.sp,pc=f.pc,nzcv=f.nzcv)
def restore_frame(f,row):
    for j,v in enumerate(row['x']):f.x[j]=v
    for j,v in enumerate(row['q']):f.q[j][:]=bytes.fromhex(v)
    f.sp=row['sp'];f.pc=row['pc'];f.nzcv=row['nzcv'];f.error=f.detail=0
def val(bus,address,width=8):return int.from_bytes(bus.read_backing(address,width),'little')

def restore(data=saved):
    pac=ns['SoftwarePAC']({k:hashlib.sha256(('explicit lifetime test '+k).encode()).digest()for k in ('ia','ib','da','db')})
    pac.tokens={(k,m,t):p for k,m,t,p in data['software_pac_tokens']}
    image=ns['StrictImage'](raw,0x8000,{},pac)
    for header in (0x951720,0x6fa010):
        other=ns['StrictImage'](raw,header,{},pac)
        image.segments.extend(s for s in other.segments if s not in image.segments)
    image.overlay={int(k,16):v for k,v in data['image_overlay'].items()}
    bus=ns['Bus'](image);bus.code=code
    bus.regions={int(k,16):bytearray.fromhex(v)for k,v in data['memory'].items()}
    bus.uninitialized=set(data['uninitialized'])
    # Runtime max_mem is assigned by arm_vm_init from its rounded/capped
    # mem_size, which originates in boot_args->memSize/physBase.
    # Neither that invocation nor a diagnostic mem_size ABI exists in this
    # saved component. Image BSS is storage, not its physical-boot output.
    # Mark this future read unavailable; no memory byte is changed.
    required=B+0xaba2ac0
    if not any(required+j in image.overlay for j in range(8)) and bus.locate(required,8)[0]is None:
        bus.uninitialized.update(range(required,required+8))
    arch=ns['Arch'](pac,data['architecture_registers']);f=ABI.Frame();restore_frame(f,data['frame'])
    return bus,arch,f

def producer():
    b,a,f=restore()
    assert val(b,THREAD+0x1a8,4)==3 and val(b,B+0x7ad2798)==0x17000
    b.declare(STACK,bytes(0x10000))
    f.pc=B+0x8733e94;f.sp=STACK+0xf000;f.x[0]=f.x[1]=0;f.x[30]=RETURN
    return b,a,f

def consumer(state):
    """Replay only the real caller's global-load/argument block before BL.

    No RAM/PAC identity or cached pointer is imported from the old input.
    The retained pre-callee Frame has the same SP and callee-saved registers
    as this earlier caller block. That block has no prior stores to replay.
    """
    b,a,f=state
    row=saved['paused_submap_constructor_frame'];sp=row['sp']
    base,data=next((int(k,16),bytes.fromhex(v))for k,v in saved['memory'].items()
        if int(k,16)<=sp<int(k,16)+len(v)//2)
    assert b.read_backing(sp,0x110)==data[sp-base:sp-base+0x110]
    restore_frame(f,row);f.pc=B+0x8732308
    return state

def checkpoint(name,state,**extra):
    b,a,f=state;data={k:v for k,v in saved.items()if k not in ('frame','memory','image_overlay',
        'software_pac_tokens','architecture_registers','uninitialized','stop')}
    data.update(frame=regs(f),memory={hex(k):bytes(v).hex()for k,v in b.regions.items()},
        image_overlay={hex(k):v for k,v in b.image.overlay.items()},uninitialized=sorted(b.uninitialized),
        software_pac_tokens=[list(k)+[v]for k,v in a.pac.tokens.items()],architecture_registers=a.registers,
        source_checkpoint=str(SOURCE),stop=dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail)),
        kernel_map_initializer_abi=dict(entry=hex(B+0x8733e94),stack=hex(STACK),stack_size=0x10000,
            start=0,end=0,diagnostic_only_arguments=True,upstream_vm_page_bootstrap_not_executed=True),**extra)
    data['unprovided_boot_resources']=[dict(name='max_mem',legacy_label='mem_size',address=hex(B+0xaba2ac0),width=8,
        producer='arm_vm_init(memory_size, boot_args*)',source='max_mem=mem_size, after boot_args rounding/optional cap and segment discovery')]
    path=OUT/(name+'.json.gz')
    with gzip.open(path,'wt')as stream:json.dump(data,stream,separators=(',',':'))
    return path

def compare(label,n,o,end):
    nb,na,nf=n;ob,oa,of=o
    first_n=len(nb.log);first_o=len(ob.log)
    old=ns['Original'](ob,oa,of,code)
    result=run(nb,na,nf,end,artifact_root=P,run_root=OUT)
    checkpoint('current-native-state',n,segment=label)
    original=old.run({end},limit=1000000)
    assert regs(nf)==regs(of),('Frame',result,original,hex(of.pc))
    assert (nf.error,nf.detail)==(of.error,of.detail),('stop',result,original)
    assert nb.regions==ob.regions and nb.image.overlay==ob.image.overlay,'RAM'
    assert nb.uninitialized==ob.uninitialized,'defined bytes'
    ne=[row for row in nb.log[first_n:]if row[0]in('r','w')]
    oe=[row for row in ob.log[first_o:]if row[0]in('r','w')]
    assert ne==oe,'ordered effects'
    with gzip.open(OUT/'native-effects.jsonl.gz','at')as stream:
        stream.write(json.dumps(dict(label=label,effects=ne),separators=(',',':'))+'\n')
    return dict(label=label,native=result,original=original,original_instructions=old.instruction_counter,
        full_frame_ram_ordered_effects_equal=True,last_access=nb.raw_access[-6:])
