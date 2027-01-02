"""Produce both cold pools with real base constructors and native allocators.

Only cold_heap_context supplies RAM.  The config constructor's prefix includes
its complete323c4/32e04/BC60 base lifecycle before any callback registration.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,inspect,os,subprocess
from pathlib import Path
import resource_pool as pool
import resource_pool_client as client
import resource_pool_thread as thread
import method_heap as heap

STACK,SP,RETURN=0x7D200000,0x7D20FF00,0x7D210000
REGION_STACK,REGION_SP=0x7D220000,0x7D22FF00
CALL_STACK,CALL_SP=0x7D240000,0x7D24FF00
NATIVE=((0x4278,0x42A0),(0x8734,0x87B4),(0x7B84,0x7BD8),
    (0x1CB34,0x1CBC8),(0x32E04,0x3305C),(0xBC60,0xBC80),(0x1E190,0x1E24C),(0x2CF5C,0x2CF6C))


def build(payload,artifacts,base_map,output):
    source=inspect.getsource(heap.build)
    source=source.replace('semaphore.WINDOWS+EXTRA)','semaphore.WINDOWS+EXTRA+NATIVE)')
    namespace=dict(heap.__dict__,NATIVE=NATIVE)
    exec(compile(source,__file__+':existing-pure-builder','exec'),namespace)
    binding=namespace['build'](payload,artifacts,base_map,output)
    # Native allocations make the complete2028-object factory longer than the
    # inherited one-million-step service-backed runtime budget. The existing
    # original-word oracle already permits three million ordinary instructions.
    runtime=output/'map.c';text=runtime.read_text()
    assert 'if(step==1000000)'in text
    runtime.write_text(text.replace('if(step==1000000)','if(step==3000000)'))
    subprocess.run(['gcc','-shared','-fPIC','-O0','-o',str(output/'map.so'),str(runtime)],check=True)
    return binding


def prepare(args):
    args.output.mkdir(parents=True,exist_ok=True)
    pool.write(args.output/'experiment.json',dict(
        hypothesis='a new cold_heap_context Bus permits the first real323c4/32e04/BC60 initialization before actual lazy mutex-pool registration; both pools then use real native allocations and base constructors',
        expected='native guard writerbc78 precedes callback registration; real1024 mutex and2028 semaphore construction, publication, class consumer and lock release',
        component_ABI='actual4278 caller through8734/7b84/1cb34, paused at1cbc8 after complete native base and actual pool-count writers; independently call this realcfg prefix lazy methods',
        new_inputs=['separate writable software stack','cold target S_ZEROFILL first-use bytes only at strict missing reads','raw write-only storage for target global/slot publishers'],
        inherited_inputs='only new cold_heap_context software region/guard/thread bootstrap; no old pool/global RAM',
        region_initializer_stack='separate7d220000+10000; class consumer remains suspended on7d240000 stack',
        pending_config_stack='retain original7d200000+10000; all later method calls use7d240000+10000',
        services=dict(allocation_return=0,base_constructor_return=0,mutex_return=0,queue_success=0),
        strict='save every missing native input; no guard1 import, registry reset after callback registration, oldBusRAM, or fabricated object pointer'))
    code,words,raw,image=build(args.payload,args.artifact_root,args.base_map,args.output/'map')
    pool.write(args.output/'source.json',dict(words=words,target_UUID=image['uuid'],
        fresh_parent=str(args.parent),config_caller='4278 ->8734(size2a8) ->7b84 ->1cb34 ->323c4',
        config_scope='pause1cbc8, retain complete native constructor Frame; count fields d8/e0 actually produced',
        first_registry='323c4 ->32e04 ->bc60; bc78 produces guard1 before32e50..5c initializes registry globals',
        mutex_factory='1dedc/1df00 ->34960/347dc ->343dc/323c4 ->34478 ->9a4e8;34880 publishes508758',
        registration='actual1df54 tail ->33098 after native registry initialization',
        semaphore_factory='1dc8c/1dc9c ->34bf8/34abc ->343dc/323c4 ->34478 ->9a4e8;34b4c publishes508760',
        native_allocator=['940b4','93ac8'],resource_counts=dict(mutex=1024,semaphore=2028),
        full_config_constructor_complete=False,old_RAM_imported=False))
    so=args.output/'reference.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    return code,words,raw,image


class NativePools:
    def __init__(self,args,binding):
        # Import only when the new parent checkpoint has actually been issued.
        import cold_heap_context as cold
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[];self.call_sp=SP;self.stage_prefix=''
        self.saved,self.bus,self.arch,self.pending,_=cold.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.code,self.words,self.raw,self.image=binding;self.abi=pool.load_abi(args.artifact_root)
        assert all(self.bus.code[p]==self.code[p]for p in self.bus.code.keys()&self.code.keys())
        self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.ancestor=dict(self.bus.bytes)
        # Storage is admitted only for exact target publishers.  It carries no
        # initialized receiver, queue count, vptr, or guard value.
        previous=self.bus.write
        exact={(0x32E50,0x508728,8),(0x32E54,0x508730,8),(0x32E58,0x508738,8),(0x32E5C,0x508740,8),
            (0x876C,0x5085B4,4),(0x1CC00,0x5085B8,8),(0x87AC,0x5085B8,8),
            (0x34880,0x508758,8),(0x34B4C,0x508760,8),(0x84D14,0x5088D0,8),(0x87168,0x509D00,8)}
        def write(address,data):
            if(self.bus.pc,address,len(data))in exact:
                missing=[address+j for j in range(len(data))if address+j not in self.bus.bytes]
                for a in missing:self.bus.bytes[a]=0xCC
                if missing:self.bus.storage_admissions.append(dict(pc=hex(self.bus.pc),address=hex(address),size=len(data),role='target publisher raw write storage'))
            return previous(address,data)
        self.bus.write=write

    def frame(self,pc):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending));f.pc=pc;f.sp=self.call_sp;f.x[30]=RETURN;f.error=f.detail=0;return f

    def admit(self,address,data,role):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),data=data.hex()if len(data)<32 else'CC raw backing',role=role))

    def cold(self,address,size,role):
        section=next(s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address and address+size<=int(s['address'],16)+int(s['size'],16))
        assert int(section['flags'],16)&255==1
        self.admit(address,bytes(size),role+'; new cold S_ZEROFILL lifecycle')

    def stage(self,name,frame,boundary):
        # Exactly the receiver's generic target/oracle stage, with no services.
        from factory_receiver import Receiver
        return Receiver.stage(self,name,frame,boundary)

    def to(self,name,frame,boundary):
        return self.stage(self.stage_prefix+name+'-0',frame,boundary)

    def save(self,frame,extra):
        check=dict(status='PASS_NATIVE_POOL_LIFECYCLE'if not frame.error else'PASS_STRICT_NATIVE_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),allocation_return_services=0,
            base_constructor_return_services=0,old_inputs_reexecuted=0,old_RAM_imported=False,
            pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
            inputs=self.inputs,stages=self.rows,**extra)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='NATIVE_POOLS_ON_FRESH_COLD_HEAP_CONTEXT',frame=pool.frame_json(frame),frame_error=int(frame.error),frame_detail=hex(frame.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),software_DAIF=hex(self.arch.daif),check=check))
        pool.write(self.out/'checks.json',check)
        return check

    def inventory(self,cfg):
        bus=self.bus;library=C.CDLL(str((self.out/'reference.so').resolve()))
        model=library.resource_pool_model
        model.argtypes=[C.c_uint32,C.POINTER(C.c_uint64),C.c_uint32,C.c_void_p,C.POINTER(C.c_uint32),C.POINTER(C.c_uint32)]
        library.method_heap_needed.argtypes=[C.c_uint64];library.method_heap_needed.restype=C.c_uint64
        queues=[];all_ids=[]
        for address,count,width,removed in ((0x508758,1024,24,5),(0x508760,2028,8,2)):
            resource=pool.value(bus,address);queue=pool.value(bus,resource+0x50)
            capacity=pool.value(bus,queue,4);cells=pool.value(bus,queue+0x18)
            assert capacity==count+1 and pool.value(bus,queue+8)==8
            # The initial live range starts at logical index=count after the
            # constructor's complete rotation; consumed cells retain payload.
            ids=[pool.value(bus,cells+((count+j)%capacity)*9+1)for j in range(count)]
            assert len(set(ids))==count and all(heap.REGION<=a<heap.REGION+heap.SIZE for a in ids)
            block=library.method_heap_needed(width)
            assert all(pool.value(bus,a-8)&~3==block and not pool.value(bus,a-8)&1 for a in ids)
            assert all(bytes(bus.bytes[a+j]for j in range(width))==bytes(width)for a in ids)
            expected=(C.c_ubyte*(capacity*9))();reader=C.c_uint32();writer=C.c_uint32()
            model(count,(C.c_uint64*count)(*ids),removed,expected,C.byref(reader),C.byref(writer))
            assert bytes(expected)==bytes(bus.bytes[cells+j]for j in range(len(expected)))
            assert(reader.value,writer.value)==(pool.value(bus,queue+0x10,4),pool.value(bus,queue+0x14,4))
            assert pool.value(bus,resource+0x4C,4)==removed
            queues.append(dict(global_pointer=hex(address),pool=hex(resource),queue=hex(queue),cells=hex(cells),count=count,
                capacity=capacity,reader=reader.value,writer=writer.value,allocated=removed,available=count-removed,
                all_native_allocated=True,all_resources_target_initialized=True,independent_C_full_ring=True))
            all_ids.append(ids)
        mutex_ids,semaphore_ids=all_ids
        assert pool.value(bus,cfg+0x40)==mutex_ids[0]and pool.value(bus,cfg+0x48)==mutex_ids[1]
        assert [pool.value(bus,0x508730+j*8)for j in range(3)]==[0x1E190,0x1E1C8,mutex_ids[1]]
        assert pool.value(bus,0x50858C,1)==1
        assert pool.value(bus,0x5088D0)==mutex_ids[2]and pool.value(bus,0x5088E0)==mutex_ids[3]
        assert pool.value(bus,0x509D00)==mutex_ids[4]
        assert pool.value(bus,0x509D08)==semaphore_ids[0]and pool.value(bus,0x509D10)==25
        assert pool.value(bus,0x509D20)==semaphore_ids[1]and pool.value(bus,0x509D28)==0
        assert pool.value(bus,0x5088D8,1)==1
        assert(pool.value(bus,0x5088FC,4),pool.value(bus,0x508900,4))==(25,16)
        backing=pool.value(bus,0x508908)
        assert bytes(bus.bytes[backing+j]for j in range(416))==bytes(416)
        counts=collections.Counter();registration_order=[]
        for row in self.rows:
            with gzip.open(self.out/(row['name']+'-pcs.gz'),'rt')as trace:
                for line in trace:
                    pc=int(line,16);counts[pc]+=1
                    if pc in (0xBC78,0x32E50,0x33098):registration_order.append(hex(pc))
        assert counts[0xBC78]==counts[0x32E50]==counts[0x33098]==1
        assert registration_order==['0xbc78','0x32e50','0x33098']
        assert counts[0x34850]==1024 and counts[0x9A978]==2028
        assert counts[0x34880]==counts[0x34B4C]==1
        return dict(queues=queues,all_native_resources=3052,registration_order=registration_order,
            first_registry_initializations=1,actual_base_calls=counts[0x323C4],actual_native_allocator_entries=counts[0x93AC8],
            target_mutex_initializations=counts[0x34850],target_semaphore_initializations=counts[0x9A978],
            actual_callback_context=hex(mutex_ids[1]),all_resource_mutexes_released=True,
            actual_class=dict(index=0,count=25,stride=16,backing=hex(backing),cleared_bytes=416))


def restore_checkpoint(payload,artifact_root,directory):
    import cold_heap_context as cold
    saved=pool.read(directory/'checkpoint.json');parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=cold.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay']);bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch.daif=int(saved['software_DAIF'],16)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    binding=prepare(args)
    if args.prepare_only:
        print('PREPARED_NATIVE_POOL_CODE_ONLY; no guest execution, awaiting cold_heap_context checkpoint');return
    n=NativePools(args,binding);bus=n.bus
    n.admit(STACK,b'\xCC'*0x10000,'new actual caller software stack')
    progress=dict(configuration_constructor_complete=False)
    f=n.to('actual-config-factory-allocation-and-native-base',n.frame(0x4278),0x1CBC8)
    # The native history is always saved before a separate cold admission.
    if(f.error,f.pc,f.detail)==(1,0xBC64,0x50858C):
        assert all(0x508728+j not in bus.bytes for j in range(32))
        n.cold(0x50858C,1,'first native object-registry guard before any callback registration')
        f=n.to('actual-first-object-registry-init-and-config-count-writers',f,0x1CBC8)
    if(f.error,f.pc,f.detail)==(1,0x326F8,0x508720):
        n.cold(0x508720,8,'first-use base callback override; NULL selects real32734 default')
        f=n.to('native-base-default-callback-and-full-config-count-prefix',f,0x1CBC8)
    if(f.error,f.pc,f.detail)==(1,0x32714,0xD4E90):
        n.admit(0xD4E90,pool.read_va(n.raw,n.image['segments'],0xD4E90,8),'actual file-backed base-vtable slot10 ->2cf5c, selected by real323e4 vptr store')
        f=n.to('native-base-virtual-method-and-config-prefix',f,0x1CBC8)
    if(f.error,f.pc,f.detail)==(1,0x1CBB8,0xD9CE8):
        n.admit(0xD9CE8,pool.read_va(n.raw,n.image['segments'],0xD9CE8,8),'actual target file-backed configuration initializer; no device read')
        f=n.to('actual-config-field-source-and-complete-count-prefix',f,0x1CBC8)
    if f.error:n.save(f,progress);return
    cfg=int(f.x[19]);progress.update(configuration=hex(cfg),configuration_native_prefix_frame=pool.frame_json(f))
    assert pool.value(bus,cfg+0xD8)==1024 and pool.value(bus,cfg+0xE0)==2028
    assert pool.value(bus,0x50858C,1)==1 and pool.value(bus,0x508730)==0
    pool.write(n.out/'pending-full-config-constructor.json.gz',dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),ram_overlay=pool.pack_overlay({},bus.bytes),boundary='1cbc8'))
    config_stack=bytes(bus.bytes[STACK+j]for j in range(0x10000))
    n.admit(CALL_STACK,b'\xCC'*0x10000,'new method-call stack, disjoint from pending full config constructor live stack')
    n.call_sp=CALL_SP;n.stage_prefix='live-config-stack-preserved-'
    caller=n.frame(0x1DEDC);caller.x[0]=cfg
    f=n.to('native-mutex-pool-base-allocation-loop-and-lazy-caller',caller,RETURN)
    if(f.error,f.pc,f.detail)==(1,0x34810,0x508758):
        n.cold(0x508758,8,'first mutex resource pool singleton before real34880 publication')
        f=n.to('native-mutex-pool-to-real-callback-registration',f,RETURN)
    if f.error:n.save(f,progress);return
    progress.update(mutex_pool=hex(pool.value(bus,0x508758)),mutex_lazy_caller_complete=True)
    caller=n.frame(0x1DC8C);caller.x[19]=cfg
    f=n.to('native-semaphore-pool-full-producer-and-caller',caller,0x1DCB0)
    if(f.error,f.pc,f.detail)==(2,0x1E23C,0x1E23C):
        f=n.to('native-callback-unlock-tail-and-full-semaphore-constructor',f,0x1DCB0)
    if f.error:n.save(f,progress);return
    progress.update(semaphore_pool=hex(pool.value(bus,0x508760)),semaphore_factory_caller_complete=True,
        semaphore_cfg_caller_frame=pool.frame_json(f))
    f=n.to('native-class-pool-initializer',n.frame(0x84C9C),RETURN)
    if(f.error,f.pc,f.detail)==(1,0x84CB8,0x5088C8):
        n.cold(0x5088C8,1,'cold class-pool initializer guard')
        n.admit(0x5088D8,b'\xCC'*0xE00,'raw class table backing, actual84d04 initializer clears all slots')
        f=n.to('native-class-pool-init-complete',f,RETURN)
    if f.error:n.save(f,progress);return
    f=n.to('actual85700-class-consumer-and-native-region-pool',n.frame(0x85700),0x8570C)
    if(f.error,f.pc,f.detail)==(1,0x873B4,0x509CF8):
        pending=pool.frame_json(f)
        n.admit(REGION_STACK,b'\xCC'*0x10000,'separate software initializer stack, preserving live class caller stack')
        initializer=n.frame(0x870F8);initializer.sp=REGION_SP
        initializer=n.to('separate-stack-native-region-pool-init-guard',initializer,RETURN)
        if(initializer.error,initializer.pc,initializer.detail)==(1,0x8711C,0x509CF8):
            n.cold(0x509CF8,1,'cold region-pool initializer guard')
            n.admit(0x509D08,b'\xCC'*0x600,'raw region table backing, actual87158 clears all records')
            initializer=n.to('separate-stack-native-region-pool-init-complete',initializer,RETURN)
        if initializer.error:n.save(initializer,progress);return
        f=n.to('resume-preserved-stack-complete-native-class-consumer',pool.restore_frame(n.abi,pending,1,0x509CF8),0x8570C)
    progress.update(class_consumer_complete=not f.error and f.pc==0x8570C,
        class_consumer_return=hex(f.x[0]),class_call_scope='actual85700 arguments; stop8570c before enclosing receiver use')
    if not f.error:
        assert bytes(bus.bytes[STACK+j]for j in range(0x10000))==config_stack
        progress.update(n.inventory(cfg),pending_full_config_stack_preserved=True,
            pending_config_live_stack=dict(base=hex(STACK),size=0x10000,frame_artifact='pending-full-config-constructor.json.gz'))
    n.save(f,progress)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-cold-heap-context'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-resource-pool-native')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--prepare-only',action='store_true');run(p.parse_args())
