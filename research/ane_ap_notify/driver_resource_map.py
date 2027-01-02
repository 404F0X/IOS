"""Save only new IOVM/tracing/factory-composition original-word ABIs."""
from __future__ import annotations
import argparse,copy
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from driver_shared_resource import B,STACK,SP,RETURN,DRIVER,WRAPPER,OUTPUT,WINDOWS,PROFILE,KC,original,encode
from mmu_runtime_callbacks_check import save,load
from mmu_runtime_device_mapper_check import compressed

GUARD=0xfffffe0012400000
THREAD=0xfffffe0012410000

def cases():
    def base(name,entry):
        return dict(name=name,entry=B+entry,registers=[0]*30+[RETURN],sp=SP,
            blocks=[dict(address=STACK,data=bytes([0xcc])*0x2000)],PAC=copy.deepcopy(PROFILE),
            architecture={},Device=[],successful_callee_services=0,
            provenance='new finite software function/interior ABI, own source fields and bank, no native allocation/map result')
    def field(c,address,width,value):c['blocks'].append(dict(address=address,data=value.to_bytes(width,'little')))
    def trace(c,emit=0,enable=0,thread=0):
        c['architecture']['tpidr_el1']=thread
        field(c,B+0xab34e2c,4,emit);field(c,B+0xaba4430,4,enable)
    def guard(c):field(c,B+0x7c26e40,8,GUARD);field(c,GUARD,8,0xaabbccddeeff1234)
    def mapping(c,variant):
        c['registers'][:6]=[DRIVER,WRAPPER,OUTPUT,OUTPUT+0x100,0xfffffe0012420000,0]
        guard(c);trace(c);field(c,DRIVER+0xe118,4,variant)
    rows=[]
    c=base('trace-missing-bank',0x84197d8);c['registers'][0]=0x061b005d;rows.append(c)
    c=base('trace-disabled-null-current',0x84197d8);c['registers'][0]=0x061b005d;trace(c,0,1);rows.append(c)
    c=base('trace-disabled-with-thread',0x84197d8);c['registers'][0]=0x061b005e;trace(c,1,0,THREAD)
    field(c,THREAD+0x498,8,0x12345678abcdef01);rows.append(c)
    c=base('trace-missing-thread-id',0x84197d8);trace(c,thread=THREAD);rows.append(c)
    c=base('trace-enabled-strict-emitter',0x84197d8);c['registers'][0]=0x061b005e;trace(c,1,1)
    c['boundaries']=[B+0x841a554];rows.append(c)
    c=base('map-native-guard',0x8ea7b0c);c['registers'][:6]=[DRIVER,WRAPPER,OUTPUT,OUTPUT+0x100,0xfffffe0012420000,0];rows.append(c)
    c=base('map-real-trace-secondary-association',0x8ea7b0c);mapping(c,0xc0);rows.append(c)
    c=base('map-real-trace-primary-stock',0x8ea7b0c);mapping(c,0x6f);rows.append(c)
    c=base('map-real-trace-secondary-stock',0x8ea7b0c);mapping(c,0xc0)
    field(c,DRIVER+0x360,8,c['registers'][4]);rows.append(c)
    c=base('post-stock-descriptor-flags-native-command',0x8ea7bdc)
    x=c['registers'];x[0]=0xfffffe0012430000;x[19]=DRIVER;x[23]=WRAPPER;x[25]=0;x[26]=DRIVER+0xe118;x[27]=OUTPUT
    field(c,DRIVER+0x358,8,0xfffffe0012420000);field(c,WRAPPER+0x40,2,0x8042);rows.append(c)
    c=base('factory-real-disabled-trace-to-metadata',0x8ea7410)
    c['registers'][:8]=[DRIVER,0x1234567800040000,OUTPUT,1,0x4657494d,1,0,0];trace(c)
    # Function's real stack arguments are contained in this new private stack.
    block=c['blocks'][0];data=bytearray(block['data']);data[SP-STACK:SP-STACK+8]=bytes(8)
    data[SP-STACK+8:SP-STACK+10]=(0x100).to_bytes(2,'little');block['data']=bytes(data);rows.append(c)
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-driver-resource-map'))
    a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
    assert not(a.output/'targets.json.gz').exists(),'new inputs only; saved targets are immutable'
    k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    windows=WINDOWS+((0x8ea7b0c,0x8ea8034),(0x84197d8,0x84197fc),(0x841a514,0x841a554),
        (0x841abe8,0x841ac08),(0x86685f0,0x8668608))
    for lo,hi in windows:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    save(a.output/'experiment.json',dict(hypothesis='real disabled kernel_debug plus complete strict IOVM helper and same-Bus factory composition',
        source_inputs='explicit independent software thread/gate/guard/variant/descriptor fields, no allocator/map results',
        native_bus_modified=False,old_inputs_replayed=0,successful_callee_services=0))
    save(a.output/'source.json',dict(build='21G93',kernel=str(a.kernel),windows=windows,PAC=PROFILE,
        words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],
        public_sources=['xnu-xnu-10063.141.1/bsd/kern/kdebug.c:740-764','xnu-xnu-10063.141.1/iokit/Kernel/IODMACommand.cpp:142-162,393-442,1268-1274']))
    inputs=cases();compressed(a.output/'inputs.json.gz',[encode(c)for c in inputs]);targets={}
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        target=load(path)if path.exists()else original(c,words,decoded)
        if not path.exists():compressed(path,target)
        targets[c['name']]=target
    compressed(a.output/'targets.json.gz',targets)
    print({name:dict(status=t['status'],stop=hex(t['stop']),words=t['instructions'])for name,t in targets.items()})
if __name__=='__main__':main()
