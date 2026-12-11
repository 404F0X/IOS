"""Construct the real firmware outer-factory receiver on the accepted cold Bus.

The saved8570c Frame has no constructed X19 receiver.  A new invocation of the
actual3d2a0 caller supplies its own constant arguments and real method allocator;
the old Frame remains an independent strict history.
"""
from __future__ import annotations
import argparse,ctypes as C,inspect,os,subprocess
from pathlib import Path
import resource_pool as pool
import resource_pool_client as client
import resource_pool_thread as thread
import method_heap as heap

STACK,SP,RETURN=0x7D100000,0x7D10FF00,0x7D110000
FACTORY=((0x3D2A0,0x3D2B4),(0x50E08,0x5114C),(0x62ACC,0x62B58),
         (0x85650,0x8579C),(0x8597C,0x85E04),(0x2B064,0x2B2D4),
         (0x22F70,0x23364),(0x32E04,0x3305C),(0xBC60,0xBC80))


def build(payload,artifacts,base_map,output):
    source=inspect.getsource(heap.build)
    old="if instruction.mnemonic == 'movi' and op in ('v0.2d, #0000000000000000','v1.2d, #0000000000000000'):\n                register=int(op[1]);body=f'memset(s->q[{register}],0,16);break;'"
    new="if instruction.mnemonic == 'movi' and op in ('v0.2d, #0000000000000000','v1.2d, #0000000000000000','v0.16b, #1','v0.8b, #1'):\n                register=int(op[1]);byte=1 if '#1' in op else 0;width=8 if '.8b' in op else 16\n                body=f'memset(s->q[{register}],0,16);memset(s->q[{register}],{byte},{width});break;'"
    source=source.replace('    extra="""',"    source=source.replace("+repr(old)+','+repr(new)+")\n    extra=\"\"\"",1)
    source=source.replace('semaphore.WINDOWS+EXTRA)','semaphore.WINDOWS+EXTRA+FACTORY)')
    namespace=dict(heap.__dict__,FACTORY=FACTORY)
    exec(compile(source,__file__+':reused-builder','exec'),namespace)
    return namespace['build'](payload,artifacts,base_map,output)


class Receiver:
    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[]
        assert(self.out/'experiment.json').exists()
        self.saved,self.bus,self.arch,self.pending,_=heap.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.abi=pool.load_abi(args.artifact_root)
        self.code,self.words,self.raw,self.image=build(args.payload,args.artifact_root,args.base_map,self.out/'map')
        assert all(self.bus.code[p]==self.code[p]for p in self.bus.code.keys()&self.code.keys())
        self.bus.code=self.code
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')

    def stage(self,name,frame,boundary):
        path=self.out/(name+'.json.gz');initial=pool.frame_json(frame)
        if path.exists():
            saved=pool.read(path);assert saved['initial_frame']==initial
            self.bus.bytes=client.unpack(saved['ram_overlay']);self.rows.append(saved['check'])
            self.arch.daif=int(saved['DAIF'],16)
            return pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
        ram=dict(self.bus.bytes);target=self.out/(name+'-target.json.gz');daif=self.arch.daif
        if target.exists():
            saved=pool.read(target);assert saved['initial_frame']==initial and client.unpack(saved['initial_ram'])==ram
            self.bus.bytes=client.unpack(saved['ram_overlay']);frame=pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
            accesses=saved['accesses'];self.arch.daif=int(saved['DAIF'],16)
        else:
            self.bus.accesses=[];frame.error=frame.detail=0;self.engine.frame=frame
            stop=self.engine.run(boundary);accesses=list(self.bus.accesses)
            saved=dict(initial_frame=initial,initial_ram=pool.pack_overlay({},ram),frame=pool.frame_json(frame),
                error=int(frame.error),detail=hex(frame.detail),result=stop,DAIF=hex(self.arch.daif),
                ram_overlay=pool.pack_overlay({},self.bus.bytes),accesses=accesses)
            pool.write(target,saved)
        assert frame.error or frame.pc==boundary
        end_daif=self.arch.daif;self.arch.daif=daif
        check=thread.original(self.bus,self.arch,initial,ram,pool.frame_json(frame),dict(self.bus.bytes),accesses,self.out/(name+'-pcs.gz'))
        assert self.arch.daif==end_daif
        check.update(name=name,status='PASS_STRICT_BOUNDARY'if frame.error else'PASS',pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail))
        saved['check']=check;pool.write(path,saved);self.rows.append(check)
        print(name,check['instructions'],hex(frame.pc),int(frame.error),hex(frame.detail),flush=True)
        return frame

    def admit(self,address,data,reason):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),data=data.hex()if len(data)<32 else'CC backing',reason=reason))

    def consumption(self,lib):
        """Compare only this new constructor's two mutex/five semaphore pops."""
        before=client.unpack(self.saved['ram_overlay']);bus=self.bus
        read=lambda a,n=8:int.from_bytes(bytes(before[a+j]for j in range(n)),'little')
        pop=lib.resource_pool_client_pop
        pop.argtypes=[C.c_uint32,C.c_uint32,C.c_uint32,C.c_void_p,C.c_void_p,C.POINTER(C.c_uint32)]
        pop.restype=C.c_uint64;queues=[];results=[]
        for global_address,removed in ((0x508758,2),(0x508760,5)):
            resource=read(global_address);queue=read(resource+0x50);cells=read(queue+0x18)
            capacity=read(queue,4);reader=read(queue+0x10,4);writer=read(queue+0x14,4)
            data=bytes(before[cells+j]for j in range(capacity*9));returned=[]
            for _ in range(removed):
                after=(C.c_ubyte*len(data))();next_reader=C.c_uint32()
                returned.append(pop(capacity,reader,writer,data,after,C.byref(next_reader)))
                reader=next_reader.value;data=bytes(after)
            assert data==bytes(bus.bytes[cells+j]for j in range(len(data)))
            assert(reader,writer)==(pool.value(bus,queue+0x10,4),pool.value(bus,queue+0x14,4))
            queues.append(dict(global_pointer=hex(global_address),reader=reader,writer=writer,
                available=sum(data[j*9]for j in range(capacity)),new_pops=removed,returned=[hex(v)for v in returned]))
            results.append(returned)
        classes=[]
        for slot,stride,count,mutex in ((1,144,20,results[0][0]),(2,16,25,results[0][1])):
            a=0x5088D8+slot*0x38;backing=pool.value(bus,a+0x30)
            assert pool.value(bus,a,1)==1 and pool.value(bus,a+8)==mutex
            assert(pool.value(bus,a+0x24,4),pool.value(bus,a+0x28,4))==(count,stride)
            assert bytes(bus.bytes[backing+j]for j in range(stride*(count+1)))==bytes(stride*(count+1))
            assert pool.value(bus,mutex)==0
            classes.append(dict(slot=slot,stride=stride,count=count,mutex=hex(mutex),
                backing=hex(backing),cleared_bytes=stride*(count+1),regions=[pool.value(bus,a+0x10),pool.value(bus,a+0x18)]))
        regions=[]
        for index,count,semaphore in zip(range(2,7),(20,0,25,0,0),results[1]):
            a=0x509D08+index*0x18
            assert(pool.value(bus,a),pool.value(bus,a+8),pool.value(bus,a+16,1))==(semaphore,count,1)
            assert pool.value(bus,semaphore)==0
            regions.append(dict(handle=index,count=count,semaphore=hex(semaphore)))
        for a,n in ((0x5088D8,0x38),(0x509D08,0x30),(0x508728,0x20)):
            assert bytes(before[a+j]for j in range(n))==bytes(bus.bytes[a+j]for j in range(n))
        return dict(independent_C_new_resource_pops=True,queues=queues,classes=classes,regions=regions,
            previous_class_and_regions_preserved=True,callback_registry_globals_preserved=True)

    def save(self,frame,receiver,extra):
        check=dict(status='PASS_REAL_RECEIVER_PREFIX_WITH_STRICT_CONTINUATION',
            new_original_instructions=sum(r['instructions']for r in self.rows),
            receiver=hex(receiver),allocation_size=0xC8A8,actual_caller='3d2a0',factory='50e08/62acc',
            actual_caller_return='3d2b4',base_constructor_return='50e4c',
            constructor='50e24/85650',allocation_return_services_used=0,
            caller_arguments=dict(tag='5072676d',class_count=20,third_argument=100),
            old_caller_X19=hex(self.pending.x[19]),old_inputs_reexecuted=0,inputs=self.inputs,
            pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),stages=self.rows,**extra)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='FRESH_REAL_OUTER_FACTORY_RECEIVER_ON_COLD_HEAP_BUS',frame=pool.frame_json(frame),
            frame_error=int(frame.error),frame_detail=hex(frame.detail),ram_overlay=pool.pack_overlay({},self.bus.bytes),
            software_DAIF=hex(self.arch.daif),receiver=hex(receiver),check=check))
        pool.write(self.out/'checks.json',check)
        return check


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=heap.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay']);bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch.daif=int(saved['software_DAIF'],16)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    experiment=dict(hypothesis='real3d2a0 arguments and native940b4 allocation construct the missing outer receiver, then85650 produces class/region state on the existing cold Bus',
        expected='actual allocation c8a8 and target constructor writes to a legitimate receiver; strict unknown boot/config/registry input remains paused',
        component_ABI='NEW_CALL_OF_NATIVE3d2a0_CALLER_WITH_INDEPENDENT_SOFTWARE_STACK',
        parent='accepted method_heap checkpoint; no parent guest replay or other Bus RAM',
        retained_ABIs=['software RTKit thread and DAIF80','software region78000000+180000','LAB guardd9cb0','ancestor finite resource allocation/base services, no new allocation-return service'],
        new_possible_cold_input='5096d8 zero only after preserving native missing read; target S_ZEROFILL first-use class guard',
        forbidden='replace original8570c X19, import old singleton RAM, reset resource pools, invent config or registry guard')
    pool.write(args.output/'experiment.json',experiment)
    r=Receiver(args);bus=r.bus
    pool.write(r.out/'original-unbound-outer-caller.json.gz',dict(frame=pool.frame_json(r.pending),error=int(r.pending.error),detail=hex(r.pending.detail),
        ram_overlay=pool.pack_overlay({},bus.bytes),source_checkpoint=str(args.parent/'checkpoint.json'),reason='X19=113 is inherited callsite ABI, not a constructed receiver'))
    r.admit(STACK,b'\xCC'*0x10000,'new software stack for actual3d2a0 caller; no receiver allocation service')
    pool.write(r.out/'source.json',dict(words=r.words,target_UUID=r.image['uuid'],native_caller=['3d2a0 MOV W0,676d','3d2a4 MOV W1,14','3d2a8 MOVK W0,5072,LSL16','3d2ac MOV W2,64','3d2b0 BL50e08'],
        real_allocation='62ae0 MOVW0,c8a8;62aec BL940b4',constructors=['50e24','85650'],
        publishers=['50e1c singleton508878','510d8 singleton508878'],inputs=experiment))
    f=pool.restore_frame(r.abi,pool.frame_json(r.pending));f.pc=0x3D2A0;f.sp=SP;f.x[30]=RETURN;f.error=f.detail=0
    first=pool.value(bus,heap.METHOD+0x90);remaining=C.c_uint64(pool.value(bus,first)&~7)
    so=r.out/'reference.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));lib.method_heap_pop.argtypes=[C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64,C.POINTER(C.c_uint64)];lib.method_heap_pop.restype=C.c_uint64
    lib.factory_receiver_count.argtypes=[C.c_uint32];lib.factory_receiver_count.restype=C.c_uint32
    f=r.stage('actual-native-caller-and-real-receiver-allocation',f,0x62AF0)
    if f.error:r.save(f,0,dict(independent_C_allocation=False));return
    receiver=int(f.x[0]);header=C.c_uint64();expected=lib.method_heap_pop(first,C.byref(remaining),0xC8A8,C.byref(header))
    assert receiver==expected and pool.value(bus,receiver-8)==header.value and pool.value(bus,first)==remaining.value|1
    progress=dict(independent_C_allocation=True,real_allocator_return=hex(receiver),complete_factory_return=False)
    f=r.stage('native-base-constructor-first-use-guard',f,0x85700)
    if(f.error,f.pc,f.detail)==(1,0x85698,0x5096D8):
        pool.write(r.out/'native-class-first-use-guard-frame.json',dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail)))
        section=next(s for s in pool.image_sections(r.raw)if int(s['address'],16)<=0x5096D8<int(s['address'],16)+int(s['size'],16))
        assert int(section['flags'],16)&255==1
        r.admit(0x5096D8,bytes(1),'new cold component first-use class guard; target S_ZEROFILL, native missing Frame retained')
        f=r.stage('actual-first-class-for-valid-receiver',f,0x85700)
    if f.error:r.save(f,receiver,progress);return
    assert pool.value(bus,receiver)==0xD83E0 and pool.value(bus,receiver+0x40,4)==0x5072676D
    assert pool.value(bus,receiver+0x10,4)==lib.factory_receiver_count(100)==100
    progress.update(first_class_index=pool.value(bus,receiver+0x18),native_receiver_vptr='d83e0')
    f=r.stage('actual-second-class-and-real-85714-receiver-write',f,0x85718)
    if f.error:r.save(f,receiver,progress);return
    progress.update(second_class_index=pool.value(bus,receiver+0x20),original_outer_caller_pc_reached=True)
    f=r.stage('actual-base-constructor-continuation',f,0x50E4C)
    if(f.error,f.pc,f.detail)==(2,0x2B064,0x2B064):
        f=r.stage('actual-inner-constructor-and-native-object-registry',f,0x50E4C)
    progress.update(r.consumption(lib))
    if(f.error,f.pc,f.detail)==(1,0xBC64,0x50858C):
        progress.update(base_constructor_complete=False,inner_constructor='8597c ->2b064 ->22f70 ->323c4 ->32e04 ->bc60',
            inner_receiver=hex(f.x[20]),native_registry_node=hex(f.x[19]),
            dependency='native object-registry first-use guard50858c; existing callback registry508728/730/738/740 must retain its initialization history',
            native_guard_writer='bc74 MOVW0,1;bc78 STRB; first-use32e50..5c clears four existing registry globals',
            outer_receiver_field8='unproduced until85768; inner constructor is paused',singleton508878='not yet published')
        pool.write(r.out/'native-object-registry-boundary.json.gz',dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},bus.bytes),missing='50858c',full_native_boot_registry_history_known=False))
    r.save(f,receiver,progress)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-method-heap'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-factory-receiver')]:
        parser.add_argument('--'+name,type=Path,default=Path(default))
    run(parser.parse_args())
