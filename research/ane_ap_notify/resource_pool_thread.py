"""Continue only the new cold pool client with a declared software RTKit thread.

Native current-thread/scheduler Frames remain strict. The software record uses
actual target ID/current writers and never supplies an AP-thread identity.
"""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import resource_pool as pool
import resource_pool_client as client

THREAD=0x7C300000;REGISTRY=0x7C301000;STACK=0x7C310000;SP=STACK+0xFF00;RETURN=0x7C320000
WINDOWS=((0x947EC,0x94920),(0x968A4,0x968F4),(0x94660,0x94718),
    (0x9B280,0x9B290),(0x9B3E0,0x9B474),(0x9B550,0x9B554),(0x9B57C,0x9B588),
    (0x9B648,0x9B660),(0x9B954,0x9B990),(0xA5354,0xA5360),
    (0x86FF8,0x870C4),(0x9C040,0x9C150),(0x9BF28,0x9BF84),(0x9C334,0x9C350),
    (0xA51D0,0xA51F4),(0x84DF0,0x850E4),(0x870F8,0x871A0),(0x8738C,0x875E4))


def merge(windows):
    out=[]
    for a,z in sorted(windows):
        if out and a<=out[-1][1]:out[-1]=(out[-1][0],max(z,out[-1][1]))
        else:out.append((a,z))
    return tuple(out)


class Architecture(client.Architecture):
    def __init__(self):super().__init__();self.dc_zva_enabled=True;self.software_irq=False;self.daif=0x80
    def operation(self,pc,word,a,b):
        if self.software_irq:
            if(pc,word)==(0x9466C,0xD53B4228):return self.daif
            if(pc,word)==(0x94670,0xD50342DF):self.daif|=0x80;return 0
            if(pc,word)==(0x94708,0xD50342FF):self.daif&=~0x80;return 0
        return super().operation(pc,word,a,b)


def original(bus,arch,initial,ram,final,expected,accesses,trace,stop_pc_visits=1):
    # Add only the known RTKit IRQ-mask operations to the reused original-word
    # oracle. Ordinary words and all RAM effects still execute in Unicorn.
    helper=inspect.getsource(client.heap.original)
    dc_hook=helper[helper.index('        if pc == 0x93588:'):helper.index('"""+marker)')]
    dc_hook+='''        if pc in irq_sites:
            word,register,write=irq_sites[pc]
            value=arch.operation(pc,word,0,0)
            if register is not None:machine.reg_write(getattr(A,'UC_ARM64_REG_X'+str(register)),value)
            if write:machine.reg_write(A.UC_ARM64_REG_PSTATE,(machine.reg_read(A.UC_ARM64_REG_PSTATE)&~0x3c0)|arch.daif)
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            return
'''
    source=inspect.getsource(pool.oracle)
    assert stop_pc_visits >= 1
    source=source.replace('    source=inspect.getsource(original_check)',
        "    source=inspect.getsource(original_check).replace('if pc == final_pc:', 'if pc == final_pc and next(stop_occurrences):')\n"
        "    source=source.replace(\"expected_frame['x'], 'GPR'\", \"expected_frame['x'], ('GPR', hex(uc.reg_read(A.UC_ARM64_REG_PC)), [(j,hex(uc.reg_read(r)),expected_frame['x'][j]) for j,r in enumerate(registers) if hex(uc.reg_read(r))!=expected_frame['x'][j]])\")")
    marker="    marker='        executed.append(pc)'"
    if stop_pc_visits > 1:
        # Unicorn's implicit end address would also stop after an earlier
        # successful invocation of this same instruction. The code hook owns
        # the stop for a repeated-PC fault boundary.
        source=source.replace(marker,
            "    source=source.replace('final_pc + 4, count=', '0, count=')\n"+marker)
    source=source.replace(marker,"    source=source.replace('        if pc in arch.format_sites:',dc_hook+'        if pc in arch.format_sites:')\n"+marker)
    source=source.replace('source=inspect.getsource(original_check)',"source=inspect.getsource(original_check).replace('<< 28 | 4)','<< 28 | 4 | initial_daif)')")
    source=source.replace('tracked=TRACK)','tracked=TRACK,irq_sites=irq_sites,initial_daif=initial_daif,stop_occurrences=stop_occurrences)')
    irq_sites={0x9466C:(0xD53B4228,8,False),0x94670:(0xD50342DF,None,True),0x94708:(0xD50342FF,None,True)}
    namespace=dict(pool.__dict__,dc_hook=dc_hook,irq_sites=irq_sites,initial_daif=0x80,
        stop_occurrences=iter([False]*(stop_pc_visits-1)+[True]))
    exec(compile(source,__file__+':existing-original','exec'),namespace)
    result=namespace['oracle'](bus,arch,initial,ram,final,expected,accesses,[],trace)
    result['architecture']='explicit software RTKit DAIF80/DC ZVA64; original UC ordinary words/serial CAS'
    return result


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,_,_,_=client.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay']);bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch=Architecture();arch.software_irq=True
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def check_new_resource_consumption(bus,before,parent):
    """Reuse the independent one-pop C model for only the two NEW requests."""
    old=client.unpack(before['ram_overlay']);resource=pool.value(bus,0x508758)
    queue=pool.value(bus,resource+0x50);cells=pool.value(bus,queue+0x18);capacity=pool.value(bus,queue,4)
    read=lambda address:int.from_bytes(bytes(old[address+j]for j in range(4)),'little')
    reader=read(queue+0x10);writer=read(queue+0x14)
    data=bytes(old[cells+j]for j in range(capacity*9))
    model=C.CDLL(str((parent/'reference.so').resolve())).resource_pool_client_pop
    model.argtypes=[C.c_uint32,C.c_uint32,C.c_uint32,C.c_void_p,C.c_void_p,C.POINTER(C.c_uint32)];model.restype=C.c_uint64
    produced=[]
    for _ in range(2):
        result=(C.c_ubyte*len(data))();next_reader=C.c_uint32()
        produced.append(model(capacity,reader,writer,data,result,C.byref(next_reader)))
        data=bytes(result);reader=next_reader.value
    assert produced==[pool.value(bus,0x5088E0),pool.value(bus,0x509D00)]
    assert data==bytes(bus.bytes[cells+j]for j in range(len(data)))
    assert reader==pool.value(bus,queue+0x10,4)==1029 and writer==pool.value(bus,queue+0x14,4)==2048
    return dict(status='PASS',new_pops=2,original_C_model='resource_pool_client.c',new_input_reader=1027,
        returned=[hex(v)for v in produced],reader=reader,writer=writer,available=1019,full_ring_bytes=len(data))


class Thread:
    def __init__(self,args):
        self.args=args;self.out=args.output;assert(self.out/'experiment.json').exists()
        self.saved,self.bus,_,self.pending,_=client.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.abi=pool.load_abi(args.artifact_root);self.arch=Architecture();self.rows=[];self.inputs=[]
        self.code,self.words,self.raw,self.image=pool.build_map(args.payload,args.artifact_root,args.base_map,self.out/'map',merge(pool.MAIN+client.CLIENT+WINDOWS))
        assert all(self.bus.code[pc]==self.code[pc]for pc in set(self.bus.code)&set(self.code));self.bus.code=self.code
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.bus.put(STACK,b'\xCC'*0x10000)
        pool.write(self.out/'native-current-thread-boundary.json.gz',dict(source='../ane-resource-pool-client/checkpoint.json',
            frame=pool.frame_json(self.pending),error=int(self.pending.error),detail=hex(self.pending.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),scope='accepted parent native stop, copied without guest replay'))
        pool.write(self.out/'source.json',dict(words=self.words,current_writers=['94884 STR X10,[X20,#e28]','9b584 STR X19,[X23,#e28]'],
            selector='947ec reads scheduling/ready/current records and loads selected+48 context before94884',
            first_thread='9b550 page producer;9b57c/580 checks previous-thread NULL;9b584 publishes first record',
            thread_ID_registry_writer='9b468 STR X19,[X8,X9,LSL3];9b46c STR X9,[X19,#10]',
            thread_size='9b258 MOV W1,b0; real allocator9f6f4',native_current_thread_initializer='d9e28 file-backed4',
            ABI='SOFTWARE_RTKit_FRESH_THREAD_RECORD_AND_FINITE_REGISTRY; postallocation/post-callback-registration',
            software_DAIF='80',old_bus_loaded=False))

    def frame(self,pc):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending));f.pc=pc;f.sp=SP;f.x[30]=RETURN;f.error=f.detail=0;return f

    def put(self,address,data,role):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),data=data.hex()if len(data)<=32 else'CC backing',role=role))

    def stage(self,name,frame,boundary,missing=None):
        path=self.out/(name+'.json.gz');initial=pool.frame_json(frame)
        if path.exists():
            saved=pool.read(path);assert saved['initial_frame']==initial
            self.bus.bytes=client.unpack(saved['ram_overlay']);self.rows.append(saved['check'])
            self.arch.daif=int(saved['DAIF'],16)
            return pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
        ram=dict(self.bus.bytes);target=self.out/(name+'-target.json.gz');initial_daif=self.arch.daif
        if target.exists():
            saved=pool.read(target);assert saved['initial_frame']==initial and client.unpack(saved['initial_ram'])==ram
            self.bus.bytes=client.unpack(saved['ram_overlay']);frame=pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
            accesses=saved['accesses'];self.arch.daif=int(saved['DAIF'],16)
        else:
            self.bus.accesses=[];frame.error=frame.detail=0;self.engine.frame=frame;stop=self.engine.run(boundary)
            accesses=list(self.bus.accesses)
            saved=dict(initial_frame=initial,initial_ram=pool.pack_overlay({},ram),frame=pool.frame_json(frame),
                error=int(frame.error),detail=hex(frame.detail),result=stop,DAIF=hex(self.arch.daif),
                ram_overlay=pool.pack_overlay({},self.bus.bytes),accesses=accesses)
            pool.write(target,saved)
        if missing:assert(frame.error,frame.pc,frame.detail)==missing,(name,saved['result'],saved['frame'])
        else:assert not frame.error and frame.pc==boundary,(name,saved['result'],saved['frame'])
        final_daif=self.arch.daif;self.arch.daif=initial_daif
        check=original(self.bus,self.arch,initial,ram,pool.frame_json(frame),dict(self.bus.bytes),accesses,self.out/(name+'-pcs.gz'))
        assert self.arch.daif==final_daif
        check.update(name=name,status='PASS_STRICT_BOUNDARY'if missing else'PASS',pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail))
        saved['software_irq_enabled']=self.arch.software_irq
        if not self.arch.software_irq:check['architecture']='native IRQ input unavailable; original words checked up to strict MRS DAIF boundary'
        saved['check']=check;pool.write(path,saved);self.rows.append(check);return frame


def run(args):
    t=Thread(args);bus=t.bus;out=t.out;mutex=pool.value(bus,0x5088D0)
    native=t.stage('native-selector-current-thread-producer-boundary',t.frame(0x947EC),RETURN,missing=(3,0x9466C,0xD53B4228))
    t.put(THREAD,b'\xCC'*0xB0,'new software RTKit postallocation record backing, target9b258 sizeb0')
    record=t.frame(0x9B280);record.x[19]=THREAD
    t.stage('actual-thread-record-clear',record,0x9B290)
    from ipc_buffer_validation import read_va
    initial_current=read_va(t.raw,t.image['segments'],0xD9E28,8);assert int.from_bytes(initial_current,'little')==4
    t.put(0xD9E28,initial_current,'explicit software first-thread cold bootstrap DATA initializer4')
    t.put(0x50A9C8,bytes(8),'fresh software thread registry mutex, S_ZEROFILL initial unowned')
    t.put(REGISTRY,bytes(16),'finite software empty two-entry RTKit registry backing; real9b468 writes entry')
    t.put(0x50AE10,REGISTRY.to_bytes(8,'little'),'finite registry backing pointer ABI')
    t.put(0x50AE18,(2).to_bytes(4,'little'),'finite registry capacity ABI, reused rule only')
    t.arch.software_irq=True
    registration=t.frame(0x9B3E0);registration.x[19]=THREAD
    t.stage('actual-thread-ID-registry-and-mutex-lifecycle',registration,0x9B474)
    assert pool.value(bus,REGISTRY)==THREAD and pool.value(bus,THREAD+0x10)==0 and pool.value(bus,0x50A9C8)==0
    publish=t.frame(0x9B550);publish.x[19]=THREAD;publish.x[27]=0
    publish=t.stage('actual-first-thread-publisher-page',publish,0x9B554)
    publish.pc=0x9B57C
    t.stage('actual-first-thread-current-global-publication',publish,0x9B588)
    assert pool.value(bus,0xD9E28)==THREAD
    so=out/'reference.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));lib.resource_pool_thread_acquire.argtypes=[C.POINTER(C.c_uint64),C.c_uint64]
    lib.resource_pool_thread_release.argtypes=[C.POINTER(C.c_uint64)];model=(C.c_uint64*3)();states=[]
    def compare(name):
        actual=bytes(bus.bytes[mutex+j]for j in range(24));assert actual==bytes(model),(name,actual.hex(),bytes(model).hex())
        states.append(dict(name=name,owner=hex(model[0]),waiters=model[1],recursion=model[2]))
    acquired=t.stage('resume-real-class-client-mutex-CAS-owner',t.pending,0x84E20)
    assert lib.resource_pool_thread_acquire(model,THREAD)==0;compare('original acquire')
    call=t.frame(0x87088);call.x[0]=mutex;t.stage('actual-recursive-mutex-acquire',call,RETURN)
    assert lib.resource_pool_thread_acquire(model,THREAD)==0x20002;compare('recursive acquire')
    # ID lookup needs its own new finite empty critical-section word; the
    # actual lookup consumes the registry/ID already produced above.
    t.put(0x50A5A0,bytes(4),'fresh software registry-lookup critical word, S_ZEROFILL initial unowned')
    for name in ('actual-recursive-mutex-unlock','actual-final-mutex-unlock'):
        call=t.frame(0x86FF8);call.x[0]=mutex;t.stage(name,call,RETURN)
        lib.resource_pool_thread_release(model);compare(name)
    call=t.frame(0x87088);call.x[0]=mutex;t.stage('actual-reacquire-before-original-protected-consumer',call,RETURN)
    assert lib.resource_pool_thread_acquire(model,THREAD)==0;compare('reacquired original invariant')
    region=t.stage('real-class-slot-and-region-native-boundary',acquired,RETURN,missing=(1,0x873B4,0x509CF8))
    region_pending=pool.frame_json(region)
    initializer=t.stage('native-region-initializer-guard-boundary',t.frame(0x870F8),RETURN,missing=(1,0x8711C,0x509CF8))
    t.put(0x509CF8,bytes(1),'explicit fresh region pool S_ZEROFILL guard')
    t.put(0x509D00,b'\xCC'*8,'raw write backing, actual87168 publishes region mutex')
    t.put(0x509D08,b'\xCC'*0x600,'raw write backing, actual87158 clears region records')
    t.stage('actual-region-pool-initializer',initializer,RETURN)
    assert pool.value(bus,0x509CF8,1)==1
    region=t.stage('real-region-slot-to-missing-semaphore-pool',pool.restore_frame(t.abi,region_pending,1,0x509CF8),RETURN,missing=(1,0x87584,0x508760))
    resource=pool.value(bus,0x508758);queue=pool.value(bus,resource+0x50);cells=pool.value(bus,queue+0x18)
    assert pool.value(bus,queue+0x10,4)==1029 and pool.value(bus,queue+0x14,4)==2048
    assert sum(bus.bytes[cells+i*9]for i in range(1025))==1019 and pool.value(bus,resource+0x4C,4)==5
    region_mutex=pool.value(bus,0x509D00)
    assert pool.value(bus,mutex)==pool.value(bus,region_mutex)==THREAD
    assert pool.value(bus,0x5088E0)==0x7C102500 and region_mutex==0x7C102520
    check=dict(status='PASS_SOFTWARE_RTKit_THREAD_AND_REAL_MUTEX_CLIENT',new_original_instructions=sum(r['instructions']for r in t.rows),
        thread=hex(THREAD),thread_ID=0,registry=hex(REGISTRY),actual_current_writer='9b584',software_thread_ABI=True,
        mutex=hex(mutex),mutex_states=states,full_unlock_and_reacquire=True,independent_C_mutex=True,
        actual_class_slot=0,class_slot_mutex=hex(pool.value(bus,0x5088E0)),region_pool_mutex=hex(region_mutex),
        region_slot_flag=pool.value(bus,0x509D18,1),region_requested_count=int(region.x[19]),
        queue=dict(reader=1029,writer=2048,available=1019,allocated=5,total=1024),
        pending=dict(pc=hex(region.pc),error=int(region.error),detail=hex(region.detail),dependency='actual separate semaphore resource pool508760'),
        native_scheduler=dict(pc=hex(native.pc),error=int(native.error),detail=hex(native.detail),
            first_thread_constructor='native stack/context/allocator/callback/ready lifecycle upstream'),
        parent_replayed=False,old_failed_bus_loaded=False,inputs=t.inputs,stages=t.rows)
    resource_model=check_new_resource_consumption(bus,pool.read(out/'native-current-thread-boundary.json.gz'),args.parent)
    pool.write(out/'new-resource-model.json',resource_model);check['independent_C_new_resource_pops']=resource_model
    pool.write(out/'checks.json',check)
    pool.write(out/'checkpoint.json',dict(schema=1,lifecycle='SOFTWARE_RTKit_THREAD_ON_FRESH_COLD_RESOURCE_POOL',source_checkpoint='../ane-resource-pool-client/checkpoint.json',
        frame=pool.frame_json(region),frame_error=int(region.error),frame_detail=hex(region.detail),ram_overlay=pool.pack_overlay({},bus.bytes),
        check=check,code_map='map',source='source.json',software_architecture=dict(DAIF=hex(t.arch.daif),DC_ZVA=64),
        native_current_frame='native-current-thread-boundary.json.gz',native_selector_frame='native-selector-current-thread-producer-boundary.json.gz',
        scope='software RTKit record component; actual class and region mutexes remain owned while native consumer waits for semaphore pool'))
    print(json.dumps(check,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-resource-pool-client'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-resource-pool-thread')]:p.add_argument('--'+name,type=Path,default=Path(default))
    run(p.parse_args())
