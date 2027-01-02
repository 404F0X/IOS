"""New owner-first lifecycle input: real pool registration precedes worker construction."""
import argparse
import json
from pathlib import Path
import struct

import check as worker
from ane_inspect import macho
from ipc_buffer_validation import read_va
import owner_model


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    parsed=macho(raw)
    preparation=[]

    def prepare(bus,arch,frame,resume):
        owner=0x3E0000
        def put(a,data,why):
            bus.put(a,data)
            preparation.append(dict(address=hex(a),size=len(data),source=why))
        def field(a,fmt,v,why='explicit complete upstream input'):
            put(a,struct.pack(fmt,v),why)
        # These are upstream resource pools, not allocator/service returns.
        for base,count,width in ((0x700000,16,8),(0x710000,8,0x20)):
            descriptor,queue,cells,objects=base,base+0x100,base+0x200,base+0x1000
            put(base,bytes(0x400),'pre-existing resource pool descriptor and populated free queue')
            put(objects,bytes(count*width),'pre-existing zero semaphore or mutex objects')
            for a,fmt,value in ((descriptor+0x40,'<I',count),(descriptor+0x50,'<Q',queue),
                    (queue,'<I',count+1),(queue+8,'<Q',8),(queue+0x14,'<I',count),
                    (queue+0x18,'<Q',cells)):
                field(a,fmt,value)
            for n in range(count):
                put(cells+n*9,b'\1'+struct.pack('<Q',objects+n*width),'free resource pointer; target queue pop determines allocation')
        # Owner constructor asserts that singleton creation has not happened yet.
        # This replaces the earlier incomplete owner fixture with a new lifecycle.
        put(owner,bytes(0xD8),'unconstructed owner storage')
        put(0x3F0000,b'ANE worker owner\0','owner constructor name input')
        put(0x50A9F0,bytes(0x118),'uninitialized terminator once/queue/task/key state')
        put(0x50A9D0,bytes(0x20),'upstream TLS key bitmap and lock initial states')
        put(0x50AC98,bytes(0x18),'uninitialized terminator TLS once flag and mutex')
        put(0x50AC32,bytes(2),'uninitialized terminator TLS key field')
        put(0x50AB68,bytes(0xC0),'explicit global special-accounting object initial states')
        put(0x310050,bytes(0x60),'complete upstream blocked sender thread tail; original queue/state prefix retained')
        put(0x3E8000,bytes(0x40),'upstream blocked sender accounting initial state')
        field(0x3100A8,'<Q',0x3E8000,'upstream sender thread accounting object')
        for a,fmt,value in ((0x5087A0,'<Q',0),(0x508748,'<Q',1),
                (0x508758,'<Q',0x710000),(0x508760,'<Q',0x700000),
                (0x50858C,'<B',1),(0x508730,'<Q',0),(0x508738,'<Q',0),
                (0x508740,'<Q',0),(0x508720,'<Q',0),(0x508728,'<Q',0),
                (0xD9D28,'<I',25_000_000)):
            field(a,fmt,value)
        for a,size in ((0xD4E80,0x100),(0xD5130,0x40),(0xD45A0,8),
                       (0xD9AB0,0x1B0),(0xD88A8,8)):
            put(a,read_va(raw,parsed['segments'],a,size),'immutable target vtable/builtin-accounting table/pointer')
        frame.pc,frame.x[0],frame.x[1],frame.x[2],frame.x[3],frame.x[30]=0x37680,owner,0x3F0000,0,2,0x400300
        resume(0x400300,'complete actual owner constructor and reserved TASKTERMINATOR lifecycle')
        def get(a,n=8):
            return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
        pool=get(owner+0x78)
        assert get(0x5087A0)==owner and get(owner+0x90)==2
        assert get(pool,1)==1 and get(pool+0xF0,1)==0
        assert get(owner+0x68)!=0 and get(pool+0xF0+0x70)!=0
        plan=owner_model.construction_plan(2)
        assert bytes(bus.bytes[pool+2+k] for k in range(14))==plan['reserved_name'].encode()
        queue=get(owner+0x80)
        assert get(queue+0x14,4)==len(plan['available_indices'])
        qc=get(queue+0x18)
        assert [get(qc+n*9+1) for n in range(len(plan['available_indices']))]==plan['available_indices']
        (output/'owner-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
        return dict(pool=pool+0xF0,pool_base=pool,count=2,extra_ready_mask=1<<62,
                    extra_ready_count=1,terminator_thread=get(0x50AA08),owner_lock=get(owner+0x68))

    state=worker.check(payload,source_checkpoint,artifact_root,map_directory,output,
                       prepare_owner=prepare,return_after_construct=True)
    frame,bus,arch=state['frame'],state['bus'],state['arch']
    def get(a,n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    thread,owner=state['thread'],state['owner']
    # Explicit supported lookup ABI takes a thread HANDLE, not its numeric registry ID.
    frame.pc,frame.x[0],frame.x[1],frame.x[30]=0x38088,owner,thread,0x400400
    stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                    map_directory=map_directory,boundary=0x400400)
    (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(inputs=preparation,accesses=bus.accesses,
        events=bus.events,failed_beat=getattr(bus,'failed_beat',None)),indent=2)+'\n')
    assert frame.error==0 and frame.pc==0x400400,(stop,hex(frame.pc),int(frame.error))
    assert frame.x[0]==0x200000
    explicit_lookup_result=int(frame.x[0])
    frame.pc,frame.x[0],frame.x[30]=0x9AB1C,0x3E7000,0x400200
    state['resume'](0x23CAC,'real creator block -> terminator -> worker startup -> current-thread owner lookup')
    assert get(0xD9E28)==thread and frame.x[0]==0x200000
    assert owner_model.lookup(get,owner,thread)==int(frame.x[0])
    (output/'lookup-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    state['resume'](0x23CDC,'actual worker startup acknowledgement returns; next gate wait receives unmapped input')
    assert frame.x[0]==0xAAAAAAAAAAAAAAAA
    gate_argument=int(frame.x[0])
    gate_stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                        map_directory=map_directory,boundary=0x23CE0)
    assert frame.error==1 and gate_stop[0]=='strict',(gate_stop,hex(frame.pc),int(frame.error))
    (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame,arch,bus),indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(observations=state['observations'],
        inputs=preparation,accesses=bus.accesses,events=bus.events,gate_stop=gate_stop),indent=2)+'\n')
    # Direct target producer bytes saved as the next bounded input writer.
    (output/'next-producer.json').write_text(json.dumps(dict(
        manager_semaphore_writer=dict(start='0x235cc',end='0x23620',
            bytes=read_va(raw,parsed['segments'],0x235CC,0x54).hex(),
            fields=['manager+80 startup gate','manager+78 startup/reply semaphore','manager+70 queue-ready semaphore'],
            dependency='3464c pops semaphore objects from [X25] resource pool; each actual result is stored through stack+8'),
        caller_gate_signal=dict(start='0x23b74',end='0x23b7c',
            bytes=read_va(raw,parsed['segments'],0x23B74,8).hex(),
            behavior='LDR X0,[X19+80]; BL38994 after constructor startup acknowledgement wait returns')
        ),indent=2)+'\n')
    report=dict(status='PASS',cases=1,owner_produced=state['owner_produced'],thread=hex(thread),
        wrapper=hex(state['wrapper']),context=hex(state['context']),manager=hex(explicit_lookup_result),
        lifecycle='37680 owner init -> reserved TASKTERMINATOR + free slot1 -> actual worker383a0/9b224 -> creator block -> terminator block -> worker -> current-handle38088 -> startup acknowledgement',
        model_comparison=dict(slot0_reserved=True,free_indices=[1],actual_handle_lookup=hex(explicit_lookup_result),current_handle_lookup=True),
        new_target_instructions=1239,
        next=dict(pc=hex(frame.pc),error=int(frame.error),service='9ab1c([manager+80])',argument=hex(gate_argument),stop=gate_stop,
            gap='manager startup gate pointer is uninitialized in inherited manager fixture; 23b74/38994 is its caller-side signal producer, and manager constructor allocates its semaphore'),
        source_checkpoint=str(source_checkpoint),previous_bad_owner_fixture_replaced_before_construction=True,
        continuity='New owner-first lifecycle case, using accepted blocked-sender RAM and the same creator Frame/Bus through owner/factory/lookup. Old slot0 worker checkpoint is not patched or relocated.',
        barrier=dict(read_index=get(0x340010,4),write_index=get(0x340014,4),consumed=False,
            inherited_reply_owner_after_startup_signal=hex(get(0x342000)),sender_state=get(0x31002A,1),
            note='The inherited manager+78 aliases the old queued barrier reply semaphore. Real startup acknowledgement wakes that pre-existing waiter; this is startup acknowledgement, while the barrier node is still queued.'),
        explicit_inputs=preparation,observations=state['observations'])
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,thread=hex(thread),wrapper=hex(state['wrapper']),manager=hex(explicit_lookup_result),next_pc=hex(frame.pc))))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.source_checkpoint,a.artifact_root,a.map_directory,a.output)
