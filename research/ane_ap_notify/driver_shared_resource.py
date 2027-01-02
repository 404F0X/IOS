"""New strict AP factory/interior ABIs; never resume the main AP/firmware Bus."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import unicorn as uc
from unicorn import arm64_const as ar
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rebind_21g93 import KC
from sptm.owner_pac import qarma,authenticate48
from mmu_runtime_callbacks_check import save,load
from mmu_runtime_device_mapper_check import compressed

B=0xfffffe0000000000;MASK=(1<<64)-1
STACK,SP,RETURN=0x800000,0x800700,0x110000
DRIVER,WRAPPER,DEST,OUTPUT,ARRAY=0xfffffe0012300000,0xfffffe0012310000,0xfffffe0012320000,0xfffffe0012330000,0xfffffe0012340000
WINDOWS=((0x8ea7410,0x8ea7b0c),(0xa1739e4,0xa1739f0),(0x7fc0a50,0x7fc0b2c))
GPR=[getattr(ar,'UC_ARM64_REG_X'+str(i))for i in range(29)]+[ar.UC_ARM64_REG_FP,ar.UC_ARM64_REG_LR]
KEYS={'IA':(0x1032547698badcfe,0xdcfe98ba54761032),
      'DA':(0x8899aabbccddeeff,0x0123456789abcdef)}
# APIA matches ap_pauth.lab_profile. APDA is an explicit independent finite key
# profile for this new component, not a claim to be a native KC key.
PROFILE=dict(kind='explicit software AP LAB',algorithm='qarma5',version='base',
    va_bits=48,tbi=False,keys={k:list(v)for k,v in KEYS.items()},
    APIA_source='research/ane_sender/ap_pauth.py:lab_profile',
    APDA_source='new explicitly declared finite component input',native=False,
    return_PAC='opaque caller-return ABI; PACIBSP/RETAB not native validated')

def blend(pointer,kind):return(pointer&((1<<48)-1))|(kind<<48)
def sign(pointer,modifier,key='DA'):
    return qarma.sign_canonical48(pointer,modifier,*KEYS[key],algorithm='qarma5',version='base')
def auth(word,pointer,modifier):
    if word==0xdac147f1:return(pointer&((1<<48)-1))|((0xffff<<48)if pointer&(1<<55)else 0)
    if word==0xdac10230:return sign(pointer,modifier,'IA')
    combined=word&0xfffffc00==0xd73f0800
    key='IA'if combined else'DA'
    value,matched=authenticate48(pointer,modifier,*KEYS[key],algorithm='qarma5',version='base')
    if combined and not matched:raise KeyError('combined IA authentication failed')
    return value

def cases():
    def base(name,entry):
        return dict(name=name,entry=B+entry,registers=[0]*30+[RETURN],sp=SP,
            blocks=[dict(address=STACK,data=bytes([0xcc])*0x2000)],
            provenance='new independent finite function/interior ABI; no native allocation/map history',
            PAC=copy.deepcopy(PROFILE),Device=[],successful_callee_services=0)
    def block(c,a,n):c['blocks'].append(dict(address=a,data=bytes([0xcc])*n))
    def put(c,a,n,v):
        r=next(r for r in c['blocks']if r['address']<=a and a+n<=r['address']+len(r['data']))
        p=a-r['address'];r['data']=r['data'][:p]+v.to_bytes(n,'little')+r['data'][p+n:]
    def live(c):
        x=c['registers'];x[19]=DRIVER;x[20]=0x4657494d;x[21]=0xe00002bd
        x[22]=DRIVER+0xe120;x[23]=0x1234567800040000;x[25]=WRAPPER;x[29]=SP+0xf0
        return x
    def frame(c):
        for off,n,v in[(0x30,8,DRIVER+0xe120),(0x3c,4,1),(0x40,8,OUTPUT),(0x4c,4,1),
            (0x58,8,0),(0x68,8,0),(0x70,8,0),(0x80,8,0)]:put(c,SP+off,n,v)
    result=[]
    c=base('full-entry-native-trace',0x8ea7410);c['registers'][:8]=[DRIVER,0x1234567800040000,OUTPUT,1,0x4657494d,1,0,0]
    put(c,SP,8,0);put(c,SP+8,2,0x100);result.append(c)
    c=base('wrapper-native-meta',0x8ea7a60);result.append(c)
    c=base('post-wrapper-native-IOSurface',0x8ea74ac);x=live(c);x[0]=WRAPPER;x[28]=1;x[22]=0
    put(c,x[29]+0x10,8,0);put(c,x[29]+0x19,1,1);result.append(c)
    c=base('cleanup-empty-native-trace',0x8ea7674);live(c);frame(c);result.append(c)
    c=base('cleanup-resource-native-vptr',0x8ea7674);live(c);frame(c);put(c,SP+0x80,8,WRAPPER);result.append(c)
    c=base('CPU-map-native-descriptor',0x8ea77e8);live(c);frame(c);block(c,DRIVER,0xf000)
    put(c,DRIVER+0xb4,1,0);put(c,SP+0x68,8,WRAPPER);result.append(c)
    for alias in(False,True):
        c=base('publish72-'+('alias'if alias else'copy'),0x8ea78a0);live(c);frame(c)
        for a,n in[(DRIVER,0xf000),(WRAPPER,0x20),(OUTPUT,8)]:block(c,a,n)
        if not alias:block(c,DEST,0x48)
        pointer=SP+0x50 if alias else DEST
        put(c,WRAPPER+0x10,8,sign(pointer,blend(WRAPPER+0x10,0x70f1)))
        put(c,DRIVER+0x478,8,ARRAY)
        # All72 bytes are explicit new live-record ABI, including high64 values.
        for j,v in enumerate((0x1234567800040000,0xfffffe0088880000,0xabcdef0012340000,
                0xfffffe0099990000,0xfffffe00aaaa0000,0xfffffe00bbbb0000,
                0xfffffe00cccc0000,0x100000000|0x4657494d,0x89abcdef01234567)):
            put(c,SP+0x50+j*8,8,v)
        result.append(c)
    return result

def encode(c):return dict(c,blocks=[dict(address=r['address'],data=r['data'].hex())for r in c['blocks']])

def original(c,words,decoded):
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pages=set();memory={}
    if 'unicorn_cpu_model' in c:machine.ctl_set_cpu_model(c['unicorn_cpu_model'])
    def mapped(a,n):
        for page in range(a&~0xfff,(a+n+0xfff)&~0xfff,4096):
            if page not in pages:machine.mem_map(page,4096);pages.add(page)
    for pc,raw in words.items():mapped(pc,4);machine.mem_write(pc,raw)
    for r in c['blocks']:
        mapped(r['address'],len(r['data']));machine.mem_write(r['address'],r['data'])
        memory.update((r['address']+j,b)for j,b in enumerate(r['data']))
    mapped(RETURN,4)
    for reg,v in zip(GPR,c['registers']):machine.reg_write(reg,v)
    machine.reg_write(ar.UC_ARM64_REG_SP,c['sp']);machine.reg_write(ar.UC_ARM64_REG_NZCV,c.get('initial_nzcv',0x20000000))
    if 'initial_q' in c:
        simd=bytes.fromhex(c['initial_q']);assert len(simd)==32*16
        for j in range(32):machine.reg_write(ar.UC_ARM64_REG_Q0+j,int.from_bytes(simd[j*16:j*16+16],'little'))
    accesses=[];events=[];trace=[];strict=[];pending=[];architecture=[];stop=[0];status=[0];before=[None]
    def snapshot():return dict(x=[machine.reg_read(r)for r in GPR],sp=machine.reg_read(ar.UC_ARM64_REG_SP),
        pc=machine.reg_read(ar.UC_ARM64_REG_PC),nzcv=machine.reg_read(ar.UC_ARM64_REG_NZCV)>>28,
        q=b''.join(machine.reg_read(ar.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32)).hex())
    def halt(pc,kind,address=0,width=0):
        stop[0]=pc;status[0]=kind;strict.append([kind,pc,address,width]);machine.emu_stop()
    def insn(_,pc,width,user):
        if pc==RETURN:stop[0]=pc;machine.emu_stop();return
        before[0]=snapshot()
        if pc in c.get('boundaries',[]):halt(pc,4,pc);return
        if pc not in words:
            lr=machine.reg_read(ar.UC_ARM64_REG_LR)
            pending.append(dict(pc=lr-4,target=pc,arguments=[machine.reg_read(r)for r in GPR[:8]],
                return_pc=lr,sp=machine.reg_read(ar.UC_ARM64_REG_SP)))
            halt(pc,4,pc);return
        trace.append(pc);raw=words[pc];word=int.from_bytes(raw,'little');op,operands=decoded[pc]
        if op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='autibsp'and c.get('opaque_return_pac',False):machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))
        elif op=='mrs':
            values=c.get('architecture',{})
            name=operands.split(',')[1].strip()
            if name not in values:halt(pc,3,word);return
            value=values[name];machine.reg_write(GPR[word&31],value)
            architecture.append(dict(kind=8,pc=pc,operand=word,value=value));machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op in('autda','xpacd','blraa','pacia'):
            rd=(word>>5&31)if op=='blraa'else(word&31)
            rm=(word&31)if op=='blraa'else(word>>5&31)
            ptr=machine.reg_read(GPR[rd]);modifier=0 if op=='xpacd'else machine.reg_read(GPR[rm])
            try:value=auth(word,ptr,modifier)
            except KeyError:halt(pc,3,ptr,8);return
            events.append(dict(pc=pc,word=word,pointer=ptr,modifier=modifier,value=value))
            if op=='blraa':machine.reg_write(ar.UC_ARM64_REG_LR,pc+4);machine.reg_write(ar.UC_ARM64_REG_PC,value)
            else:machine.reg_write(GPR[rd],value);machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='brk':halt(pc,4,0xc472)
    def read(_,access,a,n,value,user):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if any(a+j not in memory for j in range(n)):halt(pc,1,a,n);return
        data=bytes(memory[a+j]for j in range(n));accesses.append(['r',pc,a,n,data.hex()]);machine.mem_write(a,data)
    def write(_,access,a,n,value,user):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if any(a+j not in memory for j in range(n)):halt(pc,2,a,n);return
        data=(value&((1<<(n*8))-1)).to_bytes(n,'little');memory.update((a+j,b)for j,b in enumerate(data));accesses.append(['w',pc,a,n,data.hex()])
    def missing(_,access,a,n,value,user):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if access==uc.UC_MEM_FETCH_UNMAPPED:
            lr=machine.reg_read(ar.UC_ARM64_REG_LR)
            pending.append(dict(pc=lr-4,target=pc,arguments=[machine.reg_read(r)for r in GPR[:8]],return_pc=lr,sp=machine.reg_read(ar.UC_ARM64_REG_SP)))
            halt(pc,4,pc)
        else:halt(pc,1 if access==uc.UC_MEM_READ_UNMAPPED else 2,a,n)
        return False
    machine.hook_add(uc.UC_HOOK_CODE,insn);machine.hook_add(uc.UC_HOOK_MEM_READ,read)
    machine.hook_add(uc.UC_HOOK_MEM_WRITE,write);machine.hook_add(uc.UC_HOOK_MEM_INVALID,missing)
    try:machine.emu_start(c['entry'],0,count=10000)
    except uc.UcError:
        if not status[0]:raise
    assert stop[0],c['name']
    return dict(status=status[0],stop=stop[0],strict=strict,pending=pending,events=events,accesses=accesses,
        frame=snapshot(),strict_before_frame=before[0],instructions=len(trace),trace=trace,architecture_events=architecture,
        blocks=[dict(address=r['address'],data=bytes(memory[r['address']+j]for j in range(len(r['data']))).hex())for r in c['blocks']],
        Device=[],target_saved_before_C=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-driver-shared-resource'))
    a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
    assert not(a.output/'targets.json.gz').exists(),'saved inputs are immutable; checker consumes cached targets'
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for lo,hi in WINDOWS:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];words[pc]=raw;i=next(cs.disasm(raw,pc));decoded[pc]=(i.mnemonic,i.op_str)
    save(a.output/'experiment.json',dict(hypothesis='full factory C with genuine strict external lifecycle; exact72-byte record publication and cleanup',
        expected='original-word persistent RAM/access/PAC/strict boundary matches C',
        native_bus_modified=False,successful_allocation_map_or_callee_services=0,old_inputs_replayed=0))
    save(a.output/'source.json',dict(build='21G93',kernel=str(a.kernel),windows=WINDOWS,
        words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],PAC=PROFILE,
        record_size_correction='0x48=72 bytes from8EA78E4, not decimal48',
        native_AP865E3B8_stop_preserved=True))
    inputs=cases();compressed(a.output/'inputs.json.gz',[encode(c)for c in inputs]);targets={}
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        target=load(path)if path.exists()else original(c,words,decoded)
        if not path.exists():compressed(path,target)
        targets[c['name']]=target
    compressed(a.output/'targets.json.gz',targets)
    print({name:dict(stop=hex(t['stop']),status=t['status'],instructions=t['instructions'])for name,t in targets.items()})
if __name__=='__main__':main()
