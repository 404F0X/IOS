"""Run the actual factory caller on fully native-allocated cold resource pools."""
from __future__ import annotations
import argparse
import ctypes as C
import os
import subprocess
import types
from pathlib import Path
import factory_receiver as factory
import resource_pool_native as pools

pool, client, thread, heap = factory.pool, factory.client, factory.thread, factory.heap
STACK, SP, RETURN = 0x7D500000, 0x7D50FF00, 0x7D510000


class NativeFactory:
    stage = factory.Receiver.stage

    def __init__(self,args):
        self.args,self.out,self.rows,self.inputs=args,args.output,[],[]
        self.saved,self.bus,self.arch,self.pending,_=pools.restore_checkpoint(
            args.payload,args.artifact_root,args.parent)
        assert self.saved['check']['class_consumer_complete']
        assert self.saved['check']['allocation_return_services']==0
        assert self.saved['check']['base_constructor_return_services']==0
        self.abi=pool.load_abi(args.artifact_root)
        build=types.FunctionType(factory.build.__code__,
            dict(factory.build.__globals__,FACTORY=factory.FACTORY+pools.NATIVE))
        self.code,self.words,self.raw,self.image=build(
            args.payload,args.artifact_root,args.base_map,self.out/'map')
        assert all(self.bus.code[p]==self.code[p]for p in self.bus.code.keys()&self.code.keys())
        self.bus.code=self.code
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        previous=self.bus.write
        def write(address,data):
            if (self.bus.pc,address,len(data)) in ((0x50E1C,0x508878,8),(0x510D8,0x508878,8)):
                for a in range(address,address+len(data)):
                    if a not in self.bus.bytes:self.bus.bytes[a]=0xCC
            return previous(address,data)
        self.bus.write=write

    def frame(self,pc):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending))
        f.pc,f.sp,f.x[30]=pc,SP,RETURN
        f.error=f.detail=0
        return f

    def save(self,frame,receiver,extra):
        check=dict(status='PASS_FACTORY_RETURN'if not frame.error else'PASS_STRICT_FACTORY_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),
            receiver=hex(receiver),full_factory_returned=not frame.error and frame.pc==0x3D2B4,
            pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
            allocation_return_services=0,base_constructor_return_services=0,
            old_Bus_RAM_imported=False,parent_guest_replayed=0,inputs=self.inputs,stages=self.rows,**extra)
        pool.write(self.out/'checkpoint.json',dict(
            lifecycle='REAL_FACTORY_ON_NATIVE_ALLOCATED_COLD_RESOURCE_POOLS',
            source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            frame=pool.frame_json(frame),frame_error=int(frame.error),frame_detail=hex(frame.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),software_DAIF=hex(self.arch.daif),
            receiver=hex(receiver),check=check))
        pool.write(self.out/'checks.json',check)
        return check


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json')
    parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=pools.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json')
    bus.bytes=client.unpack(saved['ram_overlay'])
    bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch.daif=int(saved['software_DAIF'],16)
    abi=pool.load_abi(artifact_root)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    out=args.output
    out.mkdir(parents=True,exist_ok=True)
    assert not(out/'checks.json').exists(),'completed new-input result exists'
    pool.write(out/'experiment.json',dict(
        hypothesis='the actual3d2a0 caller can construct the factory receiver beyond its old registry-guard boundary using complete native base/allocator pools and the real callback registration history',
        expected='true allocation ofc8a8, base323c4/32e04 on guard1 actually produced by ancestor, native lock callbacks and new class/region resources; strict unknown config/hardware input',
        reject='import old receiver RAM, seed initialized registry guard, supply allocation/base-return services, or claim pending configuration constructor completed',
        parent='ane-resource-pool-native; inherited explicit software bootstrap region/guard/thread only'))
    n=NativeFactory(args)
    bus=n.bus
    assert all(STACK+i not in bus.bytes for i in range(0x10000))
    bus.put(STACK,b'\xCC'*0x10000)
    assert pool.value(bus,0x50858C,1)==1 and pool.value(bus,0x508730)==0x1E190
    pool.write(out/'source.json',dict(words=n.words,UUID=n.image['uuid'],
        caller='3d2a0 supplies5072676d,20,100',constructor='50e08/62acc ->85650',
        registry_guard='ancestor actualbc78 before callback33098; never supplied here',
        parent_configuration_constructor='still paused; full Frame and independent stack remain in parent',
        allocators='real940b4/93ac8',new_return_services=0))
    # Model just this new allocation, from the accepted actual heap contents.
    base,size=heap.REGION+heap.RUNTIME_BYTES,heap.SIZE-heap.RUNTIME_BYTES
    model=(C.c_ubyte*size).from_buffer_copy(bytes(bus.bytes[base+i]for i in range(size)))
    head=C.c_uint64(pool.value(bus,heap.METHOD+0x90))
    so=out/'reference.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('method_heap_lifetime.c'))],check=True)
    reference=C.CDLL(str(so.resolve())).method_heap_lifetime_allocate
    reference.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64]
    reference.restype=C.c_uint64
    expected=reference(model,base,size,C.byref(head),0xC8A8)
    f=n.stage('actual-caller-and-native-receiver-allocation',n.frame(0x3D2A0),0x62AF0)
    if f.error:n.save(f,0,dict(independent_C_first_allocation=False));return
    receiver=int(f.x[0])
    assert receiver==expected
    assert bytes(bus.bytes[base+i]for i in range(size))==bytes(model)
    assert pool.value(bus,heap.METHOD+0x90)==head.value
    f=n.stage('real-constructor-and-complete-factory-caller',f,0x3D2B4)
    if(f.error,f.pc,f.detail)==(1,0x85698,0x5096D8):
        assert 0x5096D8 not in bus.bytes
        section=next(s for s in pool.image_sections(n.raw)if int(s['address'],16)<=0x5096D8<int(s['address'],16)+int(s['size'],16))
        assert int(section['flags'],16)&255==1
        bus.put(0x5096D8,bytes(1))
        n.inputs.append(dict(address='0x5096d8',size=1,value=0,
            role='new cold class-first-use guard; actual856a8 publishes1; existing class table is not reset'))
        f=n.stage('complete-real-base-registry-and-factory-continuation',f,0x3D2B4)
    assert pool.value(bus,0x50858C,1)==1
    assert pool.value(bus,0x508730)==0x1E190 and pool.value(bus,0x508738)==0x1E1C8
    # The pending config constructor stack belongs to the parent and stays live.
    old=client.unpack(n.saved['ram_overlay'])
    config_stack=n.saved['check']['pending_config_live_stack']
    stack_base,stack_size=int(config_stack['base'],16),config_stack['size']
    assert all(bus.bytes[a]==old[a]for a in range(stack_base,stack_base+stack_size))
    extra=dict(independent_C_first_allocation=True,first_allocation_full_region_bytes=size,
        ancestor_registry_guard_and_callbacks_preserved=True,pending_config_stack_preserved=True,
        configuration_constructor_complete=False)
    if not f.error:extra['singleton']=hex(pool.value(bus,0x508878))
    check=n.save(f,receiver,extra)
    print(__import__('json').dumps({k:v for k,v in check.items()if k not in('stages','inputs')},indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-resource-pool-native'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-factory-native-chain')]:
        parser.add_argument('--'+name,type=Path,default=Path(default))
    run(parser.parse_args())
