"""Real class-pool mutex publication on the newly constructed cold pool Bus.

The accepted resource_pool checkpoint is restored without replay. The old Bus
with a propagated -1 is never loaded. Current-thread/boot inputs remain strict.
"""
from __future__ import annotations
import argparse,ctypes as C,inspect,subprocess
from pathlib import Path
import resource_pool as pool
import runtime_heap_boot as heap

CLIENT=((0x84C9C,0x84D50),(0x86F48,0x86FF8),(0x87A28,0x87A5C),
        (0x85700,0x8570C),(0x84DF0,0x84E24),(0x87088,0x870C4),
        (0x9BAA8,0x9BB28),(0xA51D0,0xA51D8),(0xA56F8,0xA5704))


class Architecture(pool.Architecture):
    def __init__(self):super().__init__();self.dc_zva_enabled=False
    def operation(self,pc,word,a,b):
        if self.dc_zva_enabled and(pc,word)==(0x93588,0xD50B7423):return 64
        return super().operation(pc,word,a,b)


def original(*args):
    # Reuse the existing DC ZVA oracle body and pool's generic serial CAS
    # adapter, without importing another Bus or architecture state.
    helper=inspect.getsource(heap.original)
    dc_hook=helper[helper.index('        if pc == 0x93588:'):helper.index('"""+marker)')]
    source=inspect.getsource(pool.oracle)
    marker="    marker='        executed.append(pc)'"
    assert marker in source
    source=source.replace(marker,"    source=source.replace('        if pc in arch.format_sites:',dc_hook+'        if pc in arch.format_sites:')\n"+marker)
    namespace=dict(pool.__dict__,dc_hook=dc_hook);exec(compile(source,__file__+':existing-oracle','exec'),namespace)
    result=namespace['oracle'](*args)
    result['architecture']='original Unicorn ordinary words; existing explicit DC ZVA64 and serial CAS ABI'
    return result


def unpack(rows):
    return {int(r['address'],16)+j:v for r in rows for j,v in enumerate(bytes.fromhex(r['data']))}


def restore_checkpoint(payload,artifact_root,directory,parent=None):
    """Return this continuation's own saved Bus/architecture/Frame/engine."""
    saved=pool.read(directory/'checkpoint.json')
    if parent is None:parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,_,_,_=pool.restore_checkpoint(payload,artifact_root,parent)
    arch=Architecture();arch.dc_zva_enabled=True
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=unpack(saved['ram_overlay'])
    bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


class Client:
    def __init__(self,args):
        self.args=args;self.out=args.output;assert(self.out/'experiment.json').exists()
        self.saved,self.bus,self.arch,self.returned,_=pool.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.arch=Architecture()
        self.abi=pool.load_abi(args.artifact_root)
        code,words,raw,parsed=pool.build_map(args.payload,args.artifact_root,args.base_map,self.out/'map',pool.MAIN+CLIENT)
        assert parsed['uuid']==['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
        assert all(self.bus.code[pc]==code[pc]for pc in set(code)&set(self.bus.code))
        self.bus.code=code;self.engine=self.abi.Native(self.bus,self.arch,self.returned,self.out/'map/map.so')
        self.rows=[];self.inputs=[]
        self.section=next(s for s in pool.image_sections(raw)if int(s['address'],16)<=0x5088C8<int(s['address'],16)+int(s['size'],16))
        assert int(self.section['flags'],16)&255==1
        pool.write(self.out/'source.json',dict(words=words,cold_section=self.section,
            actual_pool_reader='86f64 LDR X0,[508758];86f68 BL34a70',
            actual_mutex_publisher='84d14 STR X0,[5088d0]',actual_mutex_consumer='84e14 LDR X0,[5088d0];84e1c BL87088',
            real_constant_argument_caller='85700 MOV W0,16;85704 MOV W1,25;85708 BL84df0',
            architecture_ABI=dict(DC_ZVA='explicit64-byte software contract, enabled after retained93588 strict Frame',
                source='ane_worker.machine.WorkerState.operation; runtime_heap_boot.original',native_hardware_granule_observed=False),
            source_checkpoint='../ane-resource-pool/checkpoint.json',old_exhausted_bus_loaded=False))

    def stage(self,name,frame,boundary,missing=None):
        path=self.out/(name+'.json.gz')
        initial=pool.frame_json(frame)
        if path.exists():
            saved=pool.read(path);assert saved['initial_frame']==initial
            self.bus.bytes=unpack(saved['ram_overlay']);self.rows.append(saved['check'])
            return pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
        ram=dict(self.bus.bytes);target=self.out/(name+'-target.json.gz')
        if target.exists():
            saved=pool.read(target);assert saved['initial_frame']==initial and unpack(saved['initial_ram'])==ram
            self.bus.bytes=unpack(saved['ram_overlay']);frame=pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
            result,accesses=saved['result'],saved['accesses']
        else:
            self.bus.accesses=[];frame.error=frame.detail=0;self.engine.frame=frame
            result=self.engine.run(boundary);accesses=list(self.bus.accesses)
            saved=dict(initial_frame=initial,initial_ram=pool.pack_overlay({},ram),frame=pool.frame_json(frame),
                error=int(frame.error),detail=hex(frame.detail),result=result,
                ram_overlay=pool.pack_overlay({},self.bus.bytes),accesses=accesses)
            pool.write(target,saved)
        if missing:assert(frame.error,frame.pc,frame.detail)==missing,(name,result,saved['frame'])
        else:assert not frame.error and frame.pc==boundary,(name,result,saved['frame'])
        check=original(self.bus,self.arch,initial,ram,pool.frame_json(frame),dict(self.bus.bytes),accesses,[],self.out/(name+'-pcs.gz'))
        check.update(name=name,status='PASS_STRICT_MISSING_MEMORY'if missing else'PASS',pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail))
        saved['check']=check;pool.write(path,saved);self.rows.append(check);return frame

    def backing(self,address,width,initial,role):
        assert all(address+j not in self.bus.bytes for j in range(width))
        assert int(self.section['address'],16)<=address and address+width<=int(self.section['address'],16)+int(self.section['size'],16)
        self.bus.put(address,bytes([initial])*width)
        self.inputs.append(dict(address=hex(address),size=width,initial=hex(initial),role=role))


def run(args):
    client=Client(args);bus=client.bus;out=client.out
    resource=pool.value(bus,0x508758);queue=pool.value(bus,resource+0x50);cells=pool.value(bus,queue+0x18)
    capacity=pool.value(bus,queue,4);before_reader=pool.value(bus,queue+0x10,4);before_writer=pool.value(bus,queue+0x14,4)
    before=bytes(bus.bytes[cells+j]for j in range(capacity*9))
    frame=pool.restore_frame(client.abi,pool.frame_json(client.returned));frame.pc=0x84C9C;frame.x[30]=pool.RETURN
    frame=client.stage('native-class-pool-guard-stop',frame,pool.RETURN,missing=(1,0x84CB8,0x5088C8))
    client.backing(0x5088C8,1,0,'COLD_CLASS_POOL_FIRST_USE guard from target S_ZEROFILL')
    client.backing(0x5088D0,8,0xCC,'write backing only; real84d14 must publish mutex')
    client.backing(0x5088D8,0xE00,0xCC,'write backing only; real84d04 memset produces all class slots')
    frame=client.stage('native-class-slot-zero-DC-ZVA-stop',frame,pool.RETURN,missing=(3,0x93588,0xD50B7423))
    client.arch.dc_zva_enabled=True
    frame=client.stage('actual-class-pool-third-mutex-and-publication',frame,pool.RETURN)
    mutex=pool.value(bus,0x5088D0)
    assert pool.value(bus,0x5088C8,1)==1 and bytes(bus.bytes[0x5088D8+j]for j in range(0xE00))==bytes(0xE00)
    assert mutex not in (0,(1<<64)-1) and frame.x[0]==1 and frame.sp==pool.SP
    ids=[a['address']for a in client.saved['allocations']if a['entry']==0x93AC8]
    assert mutex==ids[2] and bytes(bus.bytes[mutex+j]for j in range(24))==bytes(24)
    assert pool.value(bus,resource+0x4C,4)==3
    so=out/'reference.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    model=C.CDLL(str(so.resolve())).resource_pool_client_pop
    model.argtypes=[C.c_uint32,C.c_uint32,C.c_uint32,C.c_void_p,C.c_void_p,C.POINTER(C.c_uint32)];model.restype=C.c_uint64
    expected=(C.c_ubyte*len(before))();next_reader=C.c_uint32()
    expected_mutex=model(capacity,before_reader,before_writer,before,expected,C.byref(next_reader))
    assert mutex==expected_mutex
    assert bytes(bus.bytes[cells+j]for j in range(len(before)))==bytes(expected)
    assert pool.value(bus,queue+0x10,4)==next_reader.value==1027 and pool.value(bus,queue+0x14,4)==before_writer==2048
    assert sum(bus.bytes[cells+j*9]for j in range(capacity))==1021
    # This original call-site produces its actual constant API arguments.
    caller=pool.restore_frame(client.abi,pool.frame_json(frame));caller.pc=0x85700;caller.x[30]=pool.RETURN
    pending=client.stage('actual-factory-consumer-to-current-thread-boundary',caller,pool.RETURN,missing=(1,0x9BAE4,0xD9E28))
    assert pending.x[0]==pending.x[19]==mutex
    assert bytes(bus.bytes[mutex+j]for j in range(24))==bytes(24)
    writes=[row for row in pool.read(out/'actual-class-pool-third-mutex-and-publication.json.gz')['accesses']if row[0]=='w']
    assert any(row[1]==0x84D14 and row[2]==0x5088D0 and int.from_bytes(bytes.fromhex(row[4]),'little')==mutex for row in writes)
    consumer=pool.read(out/'actual-factory-consumer-to-current-thread-boundary.json.gz')
    assert any(row[0]=='r'and row[1]==0x84E14 and row[2]==0x5088D0 for row in consumer['accesses'])
    checks=dict(status='PASS_NEW_COLD_POOL_ACTUAL_CLASS_CLIENT',new_original_instructions=sum(r['instructions']for r in client.rows),
        pool=hex(resource),mutex=hex(mutex),mutex_global='0x5088d0',third_allocation=True,
        class_pool_guard=1,class_slot_bytes_target_cleared=0xE00,independent_C_new_pop=True,
        class_initializer_return=1,DC_ZVA_ABI='existing explicit64-byte contract; native93588 Frame retained',
        queue=dict(capacity=capacity,reader=1027,writer=2048,available=1021,allocated=3,total=1024),
        consumer=dict(caller='0x85700',arguments=[16,25],entry='0x84df0',mutex_reader='0x84e14',lock='0x87088 ->0x9baa8',
            stop='0x9bae4',missing='0xd9e28 current thread',mutex=hex(mutex),lock_owner_still_zero=True),
        constructor_replayed=False,old_failed_bus_loaded=False,inputs=client.inputs,stages=client.rows,
        next='native current-thread/scheduler producer for d9e28; enclosing factory receiver and heap before completion')
    pool.write(out/'checks.json',checks)
    pool.write(out/'checkpoint.json',dict(schema=1,lifecycle='FRESH_COLD_RESOURCE_POOL_CLIENT',source_checkpoint='../ane-resource-pool/checkpoint.json',
        frame=pool.frame_json(pending),frame_error=int(pending.error),frame_detail=hex(pending.detail),
        ram_overlay=pool.pack_overlay({},bus.bytes),code_map='map',source='source.json',check=checks,
        retained_class_initializer_return_frame=pool.frame_json(frame),
        inherited_native_base_allocator_stops='../ane-resource-pool/native-*.json.gz',
        scope='continuation of new cold pool only; actual consumer lock awaits native current-thread producer'))
    print(__import__('json').dumps(checks,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--parent',type=Path,default=Path('../../ane-resource-pool'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--output',type=Path,default=Path('../../ane-resource-pool-client'))
    run(p.parse_args())
