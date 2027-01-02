"""Native spinlock inventory and owner constructor on the pending factory Bus."""
from __future__ import annotations
import argparse,ctypes as C,gzip,inspect,os,subprocess
from pathlib import Path
import factory_native_chain as parent
import owner_windows,owner_model,windows as worker_windows
pool,client,thread,heap=parent.pool,parent.client,parent.thread,parent.heap
STACK,SP,RETURN=0x7D600000,0x7D60FF00,0x7D610000
EXTRA=((0x1DC3C,0x1DC60),(0x1DD0C,0x1DD30),(0x340C4,0x341A4),
    (0x37E98,0x37E9C),(0x93BEC,0x93CA8),(0x94630,0x94660))


def install_publishers(bus):
    if getattr(bus,'owner_native_publishers',False):return
    previous=bus.write
    def write(address,data):
        publisher=(bus.pc,address,len(data))in((0x50E1C,0x508878,8),(0x510D8,0x508878,8))
        terminator_record=0x50AA08<=address and address+len(data)<=0x50AA48 and 0x9DCEC<=bus.pc<0x9DD6C
        if publisher or terminator_record:
            missing=[address+j for j in range(len(data))if address+j not in bus.bytes]
            for a in missing:bus.bytes[a]=0xCC
            if missing:bus.storage_admissions.append(dict(pc=hex(bus.pc),address=hex(address),size=len(data),role='actual publisher/terminator-record raw write backing'))
        return previous(address,data)
    bus.write=write;bus.owner_native_publishers=True


def build(args):
    source=inspect.getsource(pool.build_map)
    extra="""elif instruction.mnemonic == 'ccmn':
                left=ns['val'](instruction,instruction.operands[0]);right=ns['val'](instruction,instruction.operands[1])
                bits=32 if op.startswith('w') else 64
                body=f'if(cond(s,{instruction.cc})){{a={left};b={right};c=a+b;flags(s,a,b,c,{bits},0,0);}}else{{s->nzcv={instruction.operands[2].imm};}}break;'
            elif instruction.mnemonic == 'prfm':"""
    marker='    bound={int(w[0],16)'
    assert marker in source
    source=source.replace(marker,"    source=source.replace(\"elif instruction.mnemonic == 'prfm':\","+repr(extra)+")\n"+marker,1)
    namespace=dict(pool.__dict__)
    exec(compile(source,__file__+':existing-pure-builder','exec'),namespace)
    spans=thread.merge(pool.MAIN+pool.PROBE+client.CLIENT+thread.WINDOWS+heap.semaphore.WINDOWS+
        heap.EXTRA+parent.factory.FACTORY+parent.pools.NATIVE+owner_windows.WINDOWS+worker_windows.WINDOWS+EXTRA)
    spans=thread.merge(spans+heap.shared_tail_windows(args.payload,spans))
    return namespace['build_map'](args.payload,args.artifact_root,args.base_map,args.output/'map',spans)


class Owner:
    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[];self.factory_started=False
        self.saved,self.bus,self.arch,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.factory_state=pool.frame_json(self.pending)
        self.abi=pool.load_abi(args.artifact_root)
        self.code,self.words,self.raw,self.image=build(args)
        assert all(self.bus.code[p]==self.code[p]for p in self.bus.code.keys()&self.code.keys())
        self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.cfg=int(pool.read(args.pool_parent/'checks.json')['configuration'],16)
        self.stacks={a:bytes(self.bus.bytes[a+j]for j in range(0x10000))for a in (0x7D200000,0x7D500000)}
        install_publishers(self.bus)
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],
            spin_caller='1dc3c ->940b4 ->cfg+d0=1024 ->341a0/340c4 ->cfg+60',
            owner_caller='1dd0c ->940b4 ->cfg+f0=128 ->37e98/37680 ->cfg+80',
            resumed_factory=self.pending.pc,old_RAM_imported=False,allocation_return_services=0,base_return_services=0))

    def frame(self,pc):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending));f.pc=pc;f.sp=SP;f.x[19]=self.cfg;f.x[30]=RETURN;f.error=f.detail=0;return f

    def stage(self,name,frame,boundary):
        from factory_receiver import Receiver
        path=self.out/(name+'.json.gz')
        if path.exists():assert client.unpack(pool.read(path)['initial_ram'])==self.bus.bytes
        self.last_stage=name
        return Receiver.stage(self,name,frame,boundary)

    def admit(self,address,data,role):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),data=data.hex()if len(data)<64 else'actual file/backing bytes',role=role))

    def cold(self,address,size,role):
        section=next(s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address and address+size<=int(s['address'],16)+int(s['size'],16))
        assert int(section['flags'],16)&255==1
        self.admit(address,bytes(size),role+'; software cold target S_ZEROFILL initial state')

    def file_inputs(self,frame,boundary):
        """Only actual static tables/vtable slots, with each native stop saved."""
        while frame.error==1:
            address=int(frame.detail)
            section=next((s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address<int(s['address'],16)+int(s['size'],16)),None)
            if section and section['name']=='__const':
                snapshot=pool.read(self.out/(self.last_stage+'.json.gz'))
                fault=next(r for r in reversed(snapshot['accesses'])if r[0]=='fault'and r[1]==frame.pc and r[2]==address)
                size=fault[3]
                self.admit(address,pool.read_va(self.raw,self.image['segments'],address,size),'actual file-backed __const read, including native vtable/linked static pointer')
            elif 0xD9AB0<=address<0xD9C60:
                self.admit(0xD9AB0,pool.read_va(self.raw,self.image['segments'],0xD9AB0,0x1B0),'actual nine-record built-in accounting descriptor/name table, file initializer')
            elif address==0xD9D08:
                self.admit(address,pool.read_va(self.raw,self.image['segments'],address,8),'actual static timer-object vptr initializer cdaa0; no timer value or frequency provided')
            else:break
            frame=self.stage('native-owner-after-file-source-'+hex(address)[2:],frame,boundary)
        return frame

    def save(self,frame,extra):
        assert all(bytes(self.bus.bytes[a+j]for j in range(len(data)))==data for a,data in self.stacks.items()if a!=0x7D500000 or not self.factory_started)
        check=dict(status='PASS_OWNER_AND_FACTORY_RETURN'if not frame.error and frame.pc==0x3D2B4 else'PASS_NATIVE_OWNER_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),configuration=hex(self.cfg),
            allocation_return_services=0,base_return_services=0,parent_guest_replayed=0,old_RAM_imported=False,
            pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),inputs=self.inputs,stages=self.rows,
            pending_config_stack_preserved=True,factory_stack_preserved_during_interposition=True,**extra)
        saved=dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='NATIVE_SPIN_OWNER_CHAIN_ON_EXISTING_FACTORY_BUS',frame=pool.frame_json(frame),frame_error=int(frame.error),frame_detail=hex(frame.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),software_DAIF=hex(self.arch.daif),
            original_factory_frame=self.factory_state,check=check)
        pool.write(self.out/'checkpoint.json',saved);pool.write(self.out/'checks.json',check)
        return saved,self.bus,self.arch,frame,self.engine

    def spin_inventory(self):
        bus=self.bus;spin=pool.value(bus,0x508748);count=pool.value(bus,spin+0x40)
        queue=pool.value(bus,spin+0x50);cells=pool.value(bus,queue+0x18)
        assert spin==pool.value(bus,self.cfg+0x60)and count==1024
        ids=[pool.value(bus,cells+j*9+1)for j in range(count)]
        assert len(set(ids))==count and all(bytes(bus.bytes[a+j]for j in range(88))==bytes(88)for a in ids)
        lib=C.CDLL(str((self.out/'reference.so').resolve()));model=lib.owner_native_spin_ring
        lib.method_heap_needed.argtypes=[C.c_uint64];lib.method_heap_needed.restype=C.c_uint64
        block=lib.method_heap_needed(88)
        assert all(heap.REGION+heap.RUNTIME_BYTES<=a<heap.REGION+heap.SIZE for a in ids)
        assert all(pool.value(bus,a-8)&~3==block and not pool.value(bus,a-8)&1 for a in ids)
        model.argtypes=[C.c_uint32,C.POINTER(C.c_uint64),C.c_void_p,C.c_void_p]
        snapshot=pool.read(self.out/(self.last_stage+'.json.gz'))
        before=client.unpack(snapshot['initial_ram']);seed=bytearray(before[cells+j]for j in range((count+1)*9))
        for row in snapshot['accesses']:
            if row[0]!='w':continue
            if row[1]==0x9A540 and cells<=row[2]<cells+len(seed):break
            data=bytes.fromhex(row[4])
            for j,byte in enumerate(data):
                if cells<=row[2]+j<cells+len(seed):seed[row[2]+j-cells]=byte
        else:raise AssertionError('native queue first flag initializer missing')
        expected=(C.c_ubyte*((count+1)*9))();model(count,(C.c_uint64*count)(*ids),bytes(seed),expected)
        assert bytes(expected)==bytes(bus.bytes[cells+j]for j in range(len(expected)))
        assert(pool.value(bus,queue+0x10,4),pool.value(bus,queue+0x14,4))==(0,count)
        return dict(spin_pool=hex(spin),spin_count=count,spin_queue=hex(queue),spin_cells=hex(cells),spin_resource_bytes=88,
            independent_C_spin_ring=True,all_spin_resources_native_allocated=True,spin_available=count,
            spin_allocation_block_bytes=block,
            unused_cell_payload='actual native allocation contents before first9a540 flag store; not assumed CC')

    def partial_owner(self,owner):
        bus=self.bus;count=pool.value(bus,owner+0x90);indices=pool.value(bus,owner+0x70)
        plan=owner_model.construction_plan(count)
        lib=C.CDLL(str((self.out/'reference.so').resolve()));make=lib.owner_native_indices
        make.argtypes=[C.c_uint32,C.POINTER(C.c_uint64)]
        expected=(C.c_uint64*(count-1))();make(count,expected)
        assert list(expected)==plan['available_indices']
        assert bytes(expected)==bytes(bus.bytes[indices+8+j]for j in range(C.sizeof(expected)))
        assert pool.value(bus,0x5087A0)==0
        return dict(owner_count=count,wrapper_pool=hex(pool.value(bus,owner+0x78)),
            wrapper_pool_bytes=count*0xF0,index_array=hex(indices),produced_index_entries=count-1,
            independent_C_owner_index_array=True,owner_free_queue_initialized=False,
            reserved_TASKTERMINATOR_pending='37910..9c5b0 after built-in accounting initialization',
            owner_publisher_pending='37c7c ->5087a0',native_counter_supplied=False)


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');previous=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=parent.restore_checkpoint(payload,artifact_root,previous)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay']);bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch.daif=int(saved['software_DAIF'],16)
    install_publishers(bus)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual cfg caller blocks construct the missing spin pool and owner with native allocators on the pending factory Bus; reserved TASKTERMINATOR, TLS and free slots are target-produced before factory2300c resumes',
        expected='full native1024 spin inventory, real128-slot owner publisher5087a0, then factory return3d2b4 or strict native scheduler/hardware input',
        ABI='independent component calls1dc3c and1dd0c, not a replay of incomplete full initializer1dc20; original config/factory Frames and stacks retained',
        inputs='new7d600000 software call stack; explicit cold S_ZEROFILL first-use fields or actual target file bytes only after preserving their native boundary',
        forbidden='old owner RAM, timer frequency or scheduler thread-bank fixtures, allocation/base return services, initialized pointer or queue injection'))
    o=Owner(args);bus=o.bus;o.admit(STACK,b'\xCC'*0x10000,'new independent interposed caller stack')
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(o.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    progress=dict(owner_complete=False,full_factory_returned=False)
    f=o.stage('actual-spin-caller-and-full-native-pool',o.frame(0x1DC3C),0x1DC60)
    if(f.error,f.pc,f.detail)==(1,0x340FC,0x508748):
        o.cold(0x508748,8,'first spinlock inventory singleton before actual34128 publisher')
        f=o.stage('native-spin-resource-allocation-loop-and-publication',f,0x1DC60)
    if f.error:return o.save(f,progress)
    progress.update(o.spin_inventory())
    f=o.stage('actual-owner-caller-and-native-constructor',o.frame(0x1DD0C),0x1DD30)
    if(f.error,f.pc,f.detail)==(1,0x376D8,0x5087A0):
        progress['owner_under_construction']=hex(f.x[19])
        o.cold(0x5087A0,8,'first owner singleton before real37680 construction and publication')
        f=o.stage('native-owner-resources-and-reserved-task-construction',f,0x1DD30)
    f=o.file_inputs(f,0x1DD30)
    if(f.error,f.pc,f.detail)==(3,0x94644,0xD53BE028):
        progress.update(o.partial_owner(int(progress['owner_under_construction'],16)),
            hardware_input='CNTPCT_EL0 at94644 in timer method from actualcdaa0 vslot18',
            counter_receiver=hex(f.x[0]),original_factory_pending='2300c reads5087a0 until owner37c7c publishes')
    if f.error:return o.save(f,progress)
    owner=pool.value(bus,0x5087A0)
    assert pool.value(bus,o.cfg+0x80)==owner and pool.value(bus,owner+0x90)==128
    progress.update(owner=hex(owner),owner_complete=True)
    assert bytes(bus.bytes[0x7D500000+j]for j in range(0x10000))==o.stacks[0x7D500000]
    o.factory_started=True
    f=o.stage('original2300c-factory-consumes-real-owner',o.pending,0x3D2B4)
    progress.update(full_factory_returned=not f.error and f.pc==0x3D2B4)
    return o.save(f,progress)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-factory-native-chain'),('pool-parent','../../ane-resource-pool-native'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-owner-native-chain')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    result=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in result[0]['check'].items()if k not in ('stages','inputs')},indent=2))
