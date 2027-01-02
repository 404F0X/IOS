"""Resume saved actual IOMalloc allocation calls, not their accepted prefixes."""
from __future__ import annotations
import argparse,copy,sys
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as ar
from iomalloc_type import load,save,B,GPR
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'))
from rebind_21g93 import KC
WINDOWS=((0x8026c54,0x8026e40),(0x8088eb0,0x8089050))
CALLEES={B+x for x in(0x8026e40,0x8089050,0x8089564,0x7fc6720,0x8736d80,0x815e44c,0x8732c68)}
def cases(q):
    def actual(name,directory,parent_name):
        parent=q/directory;target=load(parent/(parent_name+'-target.json.gz'))
        initial=next(c for c in load(parent/'inputs.json.gz')if c['name']==parent_name)
        old_c=load(parent/'C'/(parent_name+'-C-target.json.gz'))['result']
        pending=old_c['typed']['pending']if directory=='ane-driver-handshake-typed'else old_c['pending']
        assert pending['target']==target['stop']
        return dict(name=name,entry=target['stop'],registers=target['registers'],sp=target['sp'],
            blocks=copy.deepcopy(target['final_blocks']),pending_call=pending,
            stack_ranges=[[r['address'],r['address']+len(bytes.fromhex(r['data']))]for r in initial['blocks']if r['address']==0x800000],
            architecture={},parent_target=str(parent/(parent_name+'-target.json.gz')),
            parent_check=str(parent/'checks.json'),new_inputs=[],
            provenance='resume exact saved allocation callee Frame/RAM; accepted caller instructions are not reexecuted')
    ap=actual('AP-fallback-needs-heap-header','ane-driver-handshake-typed','constructor-explicit-zero-zone-fallback')
    zone=actual('typed-zone-needs-thread-preemption','typed-iomalloc-type','wrapper-8004-private')
    inherited=next(c for c in load(q/'typed-iomalloc-type/inputs.json.gz')if c['name']=='wrapper-8004-private')['mrs'][0]
    zone['architecture']={'tpidr_el1':dict(value=inherited['value'],origin='same parent Bus TPIDR observation, no foreign register bank')}
    component=copy.deepcopy(zone);component['name']='typed-zone-explicit-preemption-needs-cache'
    component['blocks'].append(dict(address=inherited['value']+0x1a8,data=bytes(4).hex()))
    component['new_inputs']=[dict(address=inherited['value']+0x1a8,width=4,value=0,
        origin='explicit additional software thread-state function ABI; native thread initialization is not claimed')]
    return [ap,zone,component]
def run(c,words):
    m=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pages=set()
    def mapped(a,data):
        for p in range(a&~4095,(a+len(data)+4095)&~4095,4096):
            if p not in pages:m.mem_map(p,4096);pages.add(p)
        m.mem_write(a,data)
    for a,data in words.items():mapped(a,data)
    for r in c['blocks']:mapped(r['address'],bytes.fromhex(r['data']))
    for reg,value in zip(GPR,c['registers']):m.reg_write(reg,value)
    m.reg_write(ar.UC_ARM64_REG_SP,c['sp'])
    accesses=[];events=[];trace=[];calls=[];stopped={}
    def halt(pc,status,missing=0,width=0):stopped.update(stop=pc,status=status,missing=missing,width=width);m.emu_stop()
    def backed(a,n):return any(r['address']<=a and a+n<=r['address']+len(bytes.fromhex(r['data']))for r in c['blocks'])
    def code(_,pc,n,user):
        if pc in CALLEES:
            calls.append(dict(target=pc,arguments=[m.reg_read(r)for r in GPR[:5]],return_pc=m.reg_read(GPR[30])))
            halt(pc,4);return
        raw=words.get(pc)
        if raw is None:halt(pc,4,pc);return
        word=int.from_bytes(raw,'little')
        if word in(0xd538d088,0xd538d089):
            if 'tpidr_el1'not in c['architecture']:halt(pc,3,word,8);return
            value=c['architecture']['tpidr_el1']['value'];events.append(dict(kind=8,pc=pc,operand=word,value=value))
            m.reg_write(GPR[word&31],value);m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif word in(0xd503237f,0xd50323ff):m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif word==0xd65f0fff:m.reg_write(ar.UC_ARM64_REG_PC,m.reg_read(GPR[30]))
        trace.append(pc)
    def read(_,access,a,n,v,user):
        pc=m.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(a,n):halt(pc,1,a,n);return
        accesses.append(['r',pc,a,n,bytes(m.mem_read(a,n)).hex()])
    def write(_,access,a,n,v,user):
        pc=m.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(a,n):halt(pc,2,a,n);return
        accesses.append(['w',pc,a,n,(v&((1<<(8*n))-1)).to_bytes(n,'little').hex()])
    def invalid(_,access,a,n,v,user):halt(m.reg_read(ar.UC_ARM64_REG_PC),1,a,n);return False
    m.hook_add(uc.UC_HOOK_CODE,code);m.hook_add(uc.UC_HOOK_MEM_READ,read);m.hook_add(uc.UC_HOOK_MEM_WRITE,write);m.hook_add(uc.UC_HOOK_MEM_INVALID,invalid)
    try:m.emu_start(c['entry'],0,count=2000)
    except uc.UcError:
        if not stopped:raise
    assert stopped,('unmodeled target',c['name'])
    return dict(**stopped,accesses=accesses,events=events,trace=trace,instructions=len(trace),calls=calls,
        registers=[m.reg_read(r)for r in GPR],sp=m.reg_read(ar.UC_ARM64_REG_SP),
        final_blocks=[dict(address=r['address'],data=bytes(m.mem_read(r['address'],len(bytes.fromhex(r['data'])))).hex())for r in c['blocks']],
        parent_target=c['parent_target'],new_inputs=c['new_inputs'],target_saved_before_C=True,
        PAC='same explicit parent PAC-opaque caller-return ABI; no native key inference')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,default=Path('../..'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));a=p.parse_args()
    out=a.q/'typed-iomalloc-allocator';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'accepted new inputs cached; do not replay'
    k=KC(a.kernel);words={pc:k.word(pc)[0]for lo,hi in WINDOWS for pc in range(B+lo,B+hi,4)}
    for pc in CALLEES:words[pc]=k.word(pc)[0]
    save(out/'source.json',dict(build='21G93',kernel=str(a.kernel),words=[[hex(pc),w.hex()]for pc,w in words.items()],windows=WINDOWS,
        hypothesis='saved AP fallback and typed-zone actual calls enter kalloc_ext/zalloc_ext; absent heap/thread/zone inventory strictly blocks, while an explicit software preemption field permits the real increment writer',
        source='XNU10063.141.1 kalloc.c:2390; zalloc.c:6834',native_values_supplied=False,allocation_success_services=0))
    inputs=cases(a.q);save(out/'inputs.json.gz',inputs);targets={}
    for c in inputs:
        path=out/(c['name']+'-target.json.gz');t=load(path)if path.exists()else run(c,words)
        if not path.exists():save(path,t)
        targets[c['name']]=t
    save(out/'targets.json.gz',targets)
    print({n:dict(status=t['status'],stop=hex(t['stop']),missing=hex(t['missing']),instructions=t['instructions'])for n,t in targets.items()})
if __name__=='__main__':main()
