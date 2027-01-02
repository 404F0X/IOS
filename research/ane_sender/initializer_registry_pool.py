"""Real OSSymbol bootstrap entry, preserving the saved entered SMR lookup Frame."""
import argparse,ctypes as C,json
from dataclasses import dataclass
from copy import deepcopy
from pathlib import Path
from initializer_registry_thread import prepare_thread,frame_json,APThreadArchitecture
from initializer_got_runtime import FormatterPAuth,run_maps,worker,load_frame
from initializer_registry_thread_discover import B,THREAD,SMR
from initializer_registry_pool_discover import POOL,HASH
from ap_pauth import qarma
from initializer_format_discover import POLICY

ENTRY=B+0x85C0394
META=B+0xABA1968
TYPED_SITE=B+0x7AE47A0
APDA_SITES={B+0x857D8A4:0xDAC10A30,B+0x85C03D8:0xDAC10A30}
APDA_SCOPE='public-LAB-effective-APDA-key-for-AP-kernel-world'


@dataclass
class PoolThreadArchitecture(APThreadArchitecture):
    def operation(self,pc,word,a,b):
        if (pc,word)==(B+0x8085170,0xD538D099):
            self.requests.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b)))
            if 'tpidr_el1' not in self.registers:raise KeyError('NEED_TARGET_AP_TPIDR_EL1_PUBLICATION')
            return self.registers['tpidr_el1']
        return super().operation(pc,word,a,b)


def lab_apda_profile():
    return dict(kind='LAB',label='AP-LAB-QARMA5-base-VA48-APDA-pool-v1',enda=True,
        lo=0x0F1E2D3C4B5A6978,hi=0x8796A5B4C3D2E1F0,scope=APDA_SCOPE)


class PoolPAuth(FormatterPAuth):
    def __init__(self,previous,apda=None):
        super().__init__(previous.provider,previous.bus,previous.format_sites,config=previous.config)
        self.events=previous.events;self.apda=deepcopy(apda)

    def operation(self,pc,word,pointer,modifier):
        if pc not in APDA_SITES:return super().operation(pc,word,pointer,modifier)
        if word!=APDA_SITES[pc] or self.bus.code.get(pc)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_BOUND_POOL_PACDA_TARGET_WORD')
        if self.apda is None:self._stop(pc,'NEED_EXPLICIT_APDA_CONTEXT_FOR_METACLASS_VPTR')
        # Reuse the existing explicit EL1 routing / feature controls. The new
        # data-key enable and effective key scope are a separate opt-in input.
        base,_=self._context(pc,'APIB');p=self.apda
        if p!=lab_apda_profile():self._stop(pc,'NEED_EXPLICIT_POOL_APDA_LAB_PROFILE')
        value=qarma.sign_canonical48(pointer,modifier,p['lo'],p['hi'],algorithm=base['algorithm'],version=base['version'])
        self.events.append(dict(pc=hex(pc),word=hex(word),operation='pacda',pointer=hex(pointer),
            modifier=hex(modifier),result=hex(value),key_name='APDA',key_scope=p['scope'],
            profile=p['label'],software_LAB=True,hardware_binding=False,key_material_logged=False))
        return value

    def report(self):
        result=super().report()
        result['apda_pool']=None if self.apda is None else {k:v for k,v in self.apda.items() if k not in ('lo','hi')}
        return result


def prepare_pool(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,lab_apda=False):
    saved,bus,abi,arch,maps,fx,old_inputs,_=prepare_thread(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory)
    old=arch.provider
    arch.provider=PoolThreadArchitecture(requests=old.requests,stack_pointer=old.stack_pointer,
        registers=old.registers,publications=old.publications)
    arch=PoolPAuth(arch,lab_apda_profile() if lab_apda else None)
    selected={ENTRY,B+0x857D86C,B+0x80903BC,B+0x8026C54,B+0x80275FC,B+0x8027108,B+0x80271B4,
        B+0x872D778,B+0x872F704,B+0x8497B1C,B+0x8085140}
    for path,code in maps:
        for f in json.loads((path/'source-receipt.json').read_text())['functions']:
            if int(f['entry'],16) not in selected:continue
            for a,b,m,op in f['words']:
                if m in ('pacibsp','retab','pacia','blraa'):
                    arch.format_sites[int(a,16)]=(int.from_bytes(bytes.fromhex(b),'little'),m)
    parsed,image=bus.views[1];bus.pool_storage_admissions=[];bus.pool_image_reads=[]
    old_write=bus.write
    def write(address,value):
        if not all(address+k in bus.bytes for k in range(len(value))):
            # True static object storage is admitted only at its actual target
            # store. In particular the missing hash word stays absent until
            # the real constructor publishes it.
            if any(a<=address and address+len(value)<=z for a,z in ((META,META+0x28),(POOL,POOL+0x38),
                    (B+0xAC14AB8,B+0xAC14B28))):
                initial=image.read(address,len(value));bus.put(address,initial)
                bus.pool_storage_admissions.append(dict(pc=hex(bus.pc),address=hex(address),initial=initial.hex()))
        return old_write(address,value)
    bus.write=write
    old_read=bus.read
    def read(address,width):
        # These two compile-time fields describe ExpansionData. Dynamic zone,
        # stats and heap pointers retain the normal strict RAM boundary.
        if TYPED_SITE+0x28<=address and address+width<=TYPED_SITE+0x30 and not all(address+k in bus.bytes for k in range(width)):
            value=image.read(address,width)
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.pool_image_reads.append(dict(pc=hex(bus.pc),address=hex(address),value=value.hex()))
            return value
        if (address,width)==(B+0x7AD5E70,1) and not all(address+k in bus.bytes for k in range(width)):
            value=image.read(address,width)
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.pool_image_reads.append(dict(pc=hex(bus.pc),address=hex(address),value=value.hex(),field='KHEAP_DATA_BUFFERS kh_heap_id static initializer'))
            return value
        if (address,width)==(POLICY,4) and not all(address+k in bus.bytes for k in range(width)):
            value=image.read(address,width)
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.pool_image_reads.append(dict(pc=hex(bus.pc),address=hex(address),value=value.hex(),field='reused target S_ZEROFILL _doprnt_truncates initializer'))
            return value
        return old_read(address,width)
    bus.read=read
    return saved,bus,abi,arch,maps,fx


def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,output,lab_apda=False,prefix_trace=None,bootstrap_allocator=False):
    saved,bus,abi,arch,maps,fx=prepare_pool(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,lab_apda)
    old_preempt=int.from_bytes(bytes(bus.bytes[THREAD+0x1A8+k] for k in range(4)),'little')
    old_seq=int.from_bytes(bytes(bus.bytes[SMR+32+k] for k in range(8)),'little')
    assert old_preempt==1 and old_seq==2
    if 'registry_pool' in saved['initializer']:
        producer=saved['initializer']['registry_pool'];frame=load_frame(abi,saved)
        initial=producer['initial_frame'];lookup=producer['lookup_frame'];inputs=producer['explicit_inputs']
        if prefix_trace is not None:
            previous=json.loads(prefix_trace.read_text());bus.accesses=previous['accesses'];bus.events=previous['events']
            bus.pool_storage_admissions=previous['storage_admissions'];bus.pool_image_reads=previous['image_reads']
    else:
        assert saved['frame']['pc']==hex(B+0x85C0920)
        lookup=saved['frame'];stack,size,top=0x7B0000,0x8000,0x7B7F00
        assert all(stack+k not in bus.bytes for k in range(size));bus.put(stack,b'\xCC'*size)
        frame=abi.Frame();frame.x[:]=[0x100+n for n in range(31)]
        C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q));frame.pc=ENTRY;frame.sp=top;frame.x[30]=0x7FFF0000
        initial=frame_json(frame)
        inputs=dict(stack=dict(address=hex(stack),size=size,initial='CC'),
            caller_return='0x7fff0000 explicit LAB static-constructor call ABI',arguments='no incoming arguments used; target produces all metadata arguments')
    allocator=None
    if bootstrap_allocator:
        allocator=saved['initializer'].get('registry_pool',{}).get('allocator_bootstrap')
        if allocator is None:
            assert frame.pc==B+0x802711C
            constructor=frame_json(frame)
            stack,size,top=0x7A0000,0x8000,0x7A7F00
            assert all(stack+k not in bus.bytes for k in range(size));bus.put(stack,b'\xCC'*size)
            frame=abi.Frame();frame.x[:]=[0x100+n for n in range(31)]
            C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q));frame.pc=B+0x872D778;frame.sp=top;frame.x[30]=0x7FFF0000
            allocator=dict(constructor_frame=constructor,initial_frame=frame_json(frame),
                explicit_inputs=dict(stack=dict(address=hex(stack),size=size,initial='CC'),
                    caller_return='0x7fff0000 isolated actual kalloc_init callback ABI; no fake zone/heap arguments'))
    result=run_maps(bus,arch,frame,abi,maps)
    output.mkdir(parents=True,exist_ok=True)
    preemption_after=int.from_bytes(bytes(bus.bytes[THREAD+0x1A8+k] for k in range(4)),'little')
    assert preemption_after==old_preempt+(1 if frame.pc==B+0x8085184 else 0)
    assert int.from_bytes(bytes(bus.bytes[SMR+32+k] for k in range(8)),'little')==old_seq
    published=any(r[0]=='w' and r[1]==B+0x85C0478 and r[2]==HASH for r in bus.accesses)
    assert not published and all(HASH+k not in bus.bytes for k in range(8))
    cp=worker.checkpoint(frame,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=saved['architecture']['ap_thread'])
    cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),
        registry_pool=dict(initial_frame=initial,lookup_frame=lookup,explicit_inputs=inputs,native_stop=result,
            hash_published=published,lookup_resumed=False,constructor_returned=False,
            lookup_preemption_count=old_preempt,current_preemption_count=preemption_after,
            SMR_entered=True,allocator_bootstrap=allocator))
    name='allocator' if bootstrap_allocator else 'lab' if lab_apda else 'strict'
    (output/(name+'-checkpoint.json')).write_text(json.dumps(cp,indent=2)+'\n')
    trace=dict(accesses=bus.accesses,events=bus.events,pauth=arch.events,storage_admissions=bus.pool_storage_admissions,
        image_reads=bus.pool_image_reads,result=result)
    (output/(name+'-trace.json')).write_text(json.dumps(trace,indent=2)+'\n')
    report=dict(entry=initial['pc'],stop_pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),result=result,
        failed_beat=None if not hasattr(bus,'failed_beat') else [hex(bus.failed_beat[0]),bus.failed_beat[1]],
        lookup_preemption_count=old_preempt,current_preemption_count=preemption_after,
        SMR_read_sequence=old_seq,lookup_pc=lookup['pc'],hash_published=published,
        ap_initializer_pc=saved['initializer']['consumer_frame']['pc'],APDA_LAB=lab_apda,
        metaclass_object=hex(META),x19=hex(frame.x[19]),x0=hex(frame.x[0]),x1=hex(frame.x[1]))
    (output/(name+'-result.json')).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--lab-apda',action='store_true',help='explicit public software LAB APDA profile; default strict')
    p.add_argument('--prefix-trace',type=Path)
    p.add_argument('--bootstrap-allocator',action='store_true',help='preserve typed-allocation Frame and execute actual kalloc_init producer')
    resume(**vars(p.parse_args()))
