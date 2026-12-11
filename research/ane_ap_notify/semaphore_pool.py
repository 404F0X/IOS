"""Construct the real separate semaphore pool and resume the held class client.

The used mutex pool stays intact. New finite raw allocation/base-return ABIs
retain native strict snapshots; all queue/object/region/class writes are target.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,inspect,json
from pathlib import Path
import resource_pool as pool
import resource_pool_client as client
import resource_pool_thread as thread

ARENA=0x7C400000;ARENA_SIZE=0x40000;STACK=0x7C450000;SP=STACK+0xFF00;RETURN=0x7C460000
WINDOWS=((0x1DC8C,0x1DCB0),(0x34ABC,0x34B98),(0x34BF8,0x34BFC),(0x9A978,0x9A97C))
SERVICES=(0x940B4,0x93AC8,0x9F4A0,0x323C4)


def original(bus,arch,initial,ram,final,expected,accesses,services,trace):
    source=inspect.getsource(thread.original)
    source=source.replace('def original(bus,arch,initial,ram,final,expected,accesses,trace):',
        'def original(bus,arch,initial,ram,final,expected,accesses,trace,services=()):')
    assert 'accesses,[],trace)'in source;source=source.replace('accesses,[],trace)','accesses,services,trace)')
    namespace=dict(thread.__dict__);exec(compile(source,__file__+':existing-original','exec'),namespace)
    return namespace['original'](bus,arch,initial,ram,final,expected,accesses,trace,services)


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=thread.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay']);bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


class Semaphore:
    def __init__(self,args):
        self.args=args;self.out=args.output;assert(self.out/'experiment.json').exists()
        self.saved,self.bus,self.arch,self.pending,_=thread.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.abi=pool.load_abi(args.artifact_root);self.rows=[];self.allocations=[];self.services=[];self.probed=set();self.cursor=ARENA
        code,self.words,self.raw,self.image=pool.build_map(args.payload,args.artifact_root,args.base_map,self.out/'map',thread.merge(pool.MAIN+client.CLIENT+thread.WINDOWS+WINDOWS))
        assert all(self.bus.code[pc]==code[pc]for pc in set(self.bus.code)&set(code));self.bus.code=code
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.bus.put(ARENA,b'\xCC'*ARENA_SIZE);self.bus.put(STACK,b'\xCC'*0x10000)
        self.native_map=args.native_map
        pool.write(self.out/'native-semaphore-boundary.json.gz',dict(frame=pool.frame_json(self.pending),error=int(self.pending.error),detail=hex(self.pending.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),scope='accepted parent87584 Frame; no guest replay'))
        pool.write(self.out/'source.json',dict(words=self.words,target_UUID=self.image['uuid'],global_publisher='34b4c STR X19,[508760]',vptr='d5048',
            count_source='inherited cfg+e0=2028 from1cb78 LDRQ1,b02d0;1cb98 STP Q0,Q1,cfg+d0',
            count_initializer=dict(address='b02d0',bytes=pool.read_va(self.raw,self.image['segments'],0xB02D0,16).hex()),
            count_caller='1dc9c LDR X3,[X19,e0];1dcac BL34bf8->34abc',
            caller_entry_scope='1dc8c after the inherited mutex-caller; stop1dcb0 before unrelated next cfg field',
            queue='34478/9a4e8 same target producer, distinct new object/global',object='8 bytes each; real34b20 BL9a978->a560c clears firstword',
            arena=dict(base=hex(ARENA),size=ARENA_SIZE,initial='CC'),
            inherited_ABI='software RTKit record/DAIF80; finite raw allocations and opaque base receiver-return',
            native_map_code_only=str(args.native_map),old_mutex_pool_rebuilt=False,other_Bus_RAM_imported=False))

    def frame(self,pc):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending));f.pc=pc;f.sp=SP;f.x[30]=RETURN;f.error=f.detail=0;return f

    def native_probe(self,entry,frame):
        request=int(frame.x[0]);tag=(entry,request if entry!=0x323C4 else 0)
        if tag in self.probed:return
        self.probed.add(tag);name='native-'+hex(entry)[2:]+'-'+hex(request)[2:]
        path=self.out/(name+'.json.gz')
        if path.exists():return
        probe=pool.WorkerMemory(self.raw);probe.bytes=dict(self.bus.bytes);probe.storage_admissions=[]
        f=pool.restore_frame(self.abi,pool.frame_json(frame));arch=thread.Architecture();arch.software_irq=True
        engine=self.abi.Native(probe,arch,f,self.native_map/'map.so')
        initial,ram=pool.frame_json(f),dict(probe.bytes);probe.accesses=[];result=engine.run()
        assert f.error==1,(name,result,pool.frame_json(f),int(f.error))
        accesses=list(probe.accesses)
        saved=dict(initial_frame=initial,initial_ram=pool.pack_overlay({},ram),frame=pool.frame_json(f),
            error=int(f.error),detail=hex(f.detail),ram_overlay=pool.pack_overlay({},probe.bytes),accesses=accesses,
            scope='strict snapshot of this current Bus; probe writes never returned to functional path')
        pool.write(self.out/(name+'-target.json.gz'),saved)
        saved['check']=original(probe,arch,initial,ram,pool.frame_json(f),dict(probe.bytes),accesses,[],self.out/(name+'-pcs.gz'))
        pool.write(path,saved)

    def service(self,frame):
        entry=int(frame.pc);request=int(frame.x[0]);self.native_probe(entry,frame)
        if entry==0x323C4:result=request;kind='FINITE_OPAQUE_BASE_RECEIVER_RETURN'
        else:
            result=(self.cursor+15)&~15;self.cursor=result+request;assert self.cursor<=ARENA+ARENA_SIZE
            kind='FINITE_RAW_ALLOCATION_RETURN';self.allocations.append(dict(entry=entry,address=result,size=request))
        self.services.append(dict(entry=entry,request_x0=request,return_pc=int(frame.x[30]),result=result,kind=kind))
        frame.x[0]=result;frame.pc=frame.x[30];frame.error=frame.detail=0

    def stage(self,name,frame,boundary,missing=None):
        path=self.out/(name+'.json.gz');initial=pool.frame_json(frame);start=len(self.services)
        if path.exists():
            saved=pool.read(path);assert saved['initial_frame']==initial
            self.bus.bytes=client.unpack(saved['ram_overlay']);self.services.extend(saved['services'])
            self.allocations=saved['allocations'];self.probed={tuple(v)for v in saved['probed']};self.cursor=saved['cursor'];self.rows.append(saved['check'])
            return pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
        ram=dict(self.bus.bytes);target=self.out/(name+'-target.json.gz')
        if target.exists():
            saved=pool.read(target);assert saved['initial_frame']==initial and client.unpack(saved['initial_ram'])==ram
            self.bus.bytes=client.unpack(saved['ram_overlay']);self.services.extend(saved['services']);self.allocations=saved['allocations']
            self.probed={tuple(v)for v in saved['probed']};self.cursor=saved['cursor'];frame=pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
            accesses=saved['accesses']
        else:
            self.bus.accesses=[];self.engine.frame=frame
            while True:
                frame.error=frame.detail=0;result=self.engine.run(boundary)
                if not frame.error and frame.pc==boundary:break
                if missing and(frame.error,frame.pc,frame.detail)==missing:break
                if frame.error==2 and frame.pc in SERVICES:self.service(frame);continue
                break
            accesses=list(self.bus.accesses)
            saved=dict(initial_frame=initial,initial_ram=pool.pack_overlay({},ram),frame=pool.frame_json(frame),error=int(frame.error),detail=hex(frame.detail),
                result=result,ram_overlay=pool.pack_overlay({},self.bus.bytes),accesses=accesses,services=self.services[start:],
                allocations=self.allocations,cursor=self.cursor,probed=list(self.probed))
            pool.write(target,saved)
        if missing:assert(frame.error,frame.pc,frame.detail)==missing,(name,saved['result'],saved['frame'])
        else:assert not frame.error and frame.pc==boundary,(name,saved['result'],saved['frame'])
        check=original(self.bus,self.arch,initial,ram,pool.frame_json(frame),dict(self.bus.bytes),accesses,self.services[start:],self.out/(name+'-pcs.gz'))
        check.update(name=name,status='PASS_STRICT_BOUNDARY'if missing else'PASS',pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail))
        saved['check']=check;pool.write(path,saved);self.rows.append(check);return frame


def run(args):
    s=Semaphore(args);bus=s.bus;out=s.out
    count=pool.value(bus,pool.CFG+0xE0);assert count==2028
    assert pool.value(bus,pool.CFG+0x70)==0
    mutex_pool=pool.value(bus,0x508758);mutex_queue=pool.value(bus,mutex_pool+0x50);mutex_cells=pool.value(bus,mutex_queue+0x18)
    old_mutex_ring=bytes(bus.bytes[mutex_cells+j]for j in range(1025*9))
    assert pool.value(bus,0x7C1024E0)==pool.value(bus,0x7C102520)==thread.THREAD
    assert all(0x508760+j not in bus.bytes for j in range(8));bus.put(0x508760,b'\xCC'*8)
    caller=s.frame(0x1DC8C);caller.x[19]=pool.CFG
    caller=s.stage('actual-cfg-semaphore-factory-and-global-publication',caller,0x1DCB0)
    sem=pool.value(bus,0x508760);queue=pool.value(bus,sem+0x50);cells=pool.value(bus,queue+0x18)
    assert sem==caller.x[0]and pool.value(bus,sem)==0xD5048 and pool.value(bus,sem+0x40)==count
    assert pool.value(bus,queue,4)==count+1 and pool.value(bus,queue+8)==8
    ids=[a['address']for a in s.allocations if a['entry']==0x93AC8 and a['size']==8]
    assert len(ids)==len(set(ids))==count and all(pool.value(bus,a)==0 for a in ids)
    assert bytes(bus.bytes[mutex_cells+j]for j in range(len(old_mutex_ring)))==old_mutex_ring
    assert pool.value(bus,mutex_queue+0x10,4)==1029 and pool.value(bus,mutex_queue+0x14,4)==2048
    before=client.unpack(pool.read(out/'actual-cfg-semaphore-factory-and-global-publication.json.gz')['ram_overlay'])
    region=s.stage('original-count25-region-consumer-return',s.pending,0x85014)
    assert region.x[0]==0 and pool.value(bus,0x509D08)==ids[0]and pool.value(bus,0x509D10)==25
    assert pool.value(bus,0x7C102520)==0 and pool.value(bus,0x7C1024E0)==thread.THREAD
    done=s.stage('original-class-slot-second-region-backing-unlock-and-return',region,0x8570C)
    assert done.x[0]==0 and pool.value(bus,0x7C1024E0)==pool.value(bus,0x7C102520)==0
    assert pool.value(bus,0x509D20)==ids[1]and pool.value(bus,0x509D28)==0
    assert pool.value(bus,0x5088E8)==0 and pool.value(bus,0x5088F0)==1
    assert pool.value(bus,0x5088D8,1)==1 and pool.value(bus,0x5088FC,4)==25 and pool.value(bus,0x508900,4)==16
    backing=pool.value(bus,0x508908);assert bytes(bus.bytes[backing+j]for j in range(416))==bytes(416)
    assert pool.value(bus,queue+0x10,4)==count+2 and pool.value(bus,queue+0x14,4)==count*2 and pool.value(bus,sem+0x4C,4)==2
    reference=C.CDLL(str((args.ring_model/'resource_pool.so').resolve())).resource_pool_model
    reference.argtypes=[C.c_uint32,C.POINTER(C.c_uint64),C.c_uint32,C.c_void_p,C.POINTER(C.c_uint32),C.POINTER(C.c_uint32)]
    id_array=(C.c_uint64*count)(*ids)
    models=[]
    for memory,removed in ((before,0),(bus.bytes,2)):
        expected=(C.c_ubyte*((count+1)*9))();r=C.c_uint32();w=C.c_uint32()
        reference(count,id_array,removed,expected,C.byref(r),C.byref(w))
        assert bytes(memory[cells+j]for j in range(len(expected)))==bytes(expected)
        assert int.from_bytes(bytes(memory[queue+0x10+j]for j in range(4)),'little')==r.value
        assert int.from_bytes(bytes(memory[queue+0x14+j]for j in range(4)),'little')==w.value
        assert sum(memory[cells+i*9]for i in range(count+1))==count-removed
        models.append(dict(removed=removed,reader=r.value,writer=w.value,available=count-removed,total=count))
    with gzip.open(out/'actual-cfg-semaphore-factory-and-global-publication-pcs.gz','rt')as stream:pcs=collections.Counter(int(line,16)for line in stream)
    assert pcs[0x34B20]==pcs[0x9A978]==pcs[0xA5614]==count and pcs[0x34B4C]==pcs[0x1DC9C]==1
    probes=[]
    for path in sorted(out.glob('native-*.json.gz')):
        if '-target'in path.name or 'semaphore-boundary'in path.name:continue
        d=pool.read(path);probes.append(dict(file=path.name,pc=d['frame']['pc'],detail=d['detail'],instructions=d['check']['instructions']))
    check=dict(status='PASS_REAL_SEMAPHORE_POOL_TO_COMPLETE_CLASS_SLOT',new_original_instructions=sum(r['instructions']for r in s.rows),
        native_probe_instructions=sum(r['instructions']for r in probes),count=count,count_source='inherited realcfg+e0/Q1; actual1dc9c caller',
        semaphore_pool=hex(sem),queue=hex(queue),cells=hex(cells),capacity=count+1,stride=9,buffer_bytes=(count+1)*9,
        all_semaphores_target_initialized=True,sem_initializations=pcs[0x9A978],global_publications=pcs[0x34B4C],
        independent_C_models=models,mutex_pool_unchanged_inventory=dict(reader=1029,writer=2048,available=1019,allocated=5),
        first_region=dict(handle=0,semaphore=hex(ids[0]),count=25),second_region=dict(handle=1,semaphore=hex(ids[1]),count=0),
        class_slot=dict(index=0,ready=1,item_size=16,count=25,backing=hex(backing),backing_size=416,target_cleared=True),
        class_and_region_mutexes_unlocked=True,actual_class_return=dict(pc=hex(done.pc),x0=hex(done.x[0])),
        enclosing_factory_receiver_ABI=dict(x19=hex(done.x[19]),scope='inherited85700 call-site ABI; no enclosing receiver constructed'),
        pending_cfg_caller=dict(pc=hex(caller.pc),reason='next unrelated cfg+78 read beforecfg+70 outputstore; complete semaphore factory already published508760'),
        raw_allocation_count=len(s.allocations),raw_requested_bytes=sum(a['size']for a in s.allocations),
        software_ABI='inherited RTKit record and explicit finite base/raw allocations; native allocator probes retained',
        parent_replayed=False,mutex_pool_rebuilt=False,old_failed_bus_loaded=False,services='services.json',native_probes=probes,stages=s.rows,
        next='enclosing factory receiver at8570c; fullcfg continuation and native allocator/scheduler remain upstream')
    check['total_checked_original_instructions']=check['new_original_instructions']+check['native_probe_instructions']
    pool.write(out/'checks.json',check);pool.write(out/'services.json',s.services)
    pool.write(out/'checkpoint.json',dict(schema=1,lifecycle='SEMAPHORE_POOL_ON_EXISTING_COLD_RTKit_BUS',source_checkpoint='../ane-resource-pool-thread/checkpoint.json',
        frame=pool.frame_json(done),frame_error=int(done.error),frame_detail=hex(done.detail),ram_overlay=pool.pack_overlay({},bus.bytes),
        pending_cfg_caller_frame=pool.frame_json(caller),check=check,code_map='map',source='source.json',
        software_architecture=dict(DAIF=hex(s.arch.daif),DC_ZVA=64),allocations=s.allocations,allocator_cursor=s.cursor,
        original_native_region_frame='native-semaphore-boundary.json.gz',inherited_native_scheduler='../ane-resource-pool-thread/native-selector-current-thread-producer-boundary.json.gz'))
    print(json.dumps(check,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-resource-pool-thread'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-semaphore-pool'),
        ('native-map','../../ane-resource-pool/native-map'),('ring-model','../../ane-resource-pool')]:p.add_argument('--'+name,type=Path,default=Path(default))
    run(p.parse_args())
