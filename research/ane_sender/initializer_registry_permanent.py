"""Same-Bus real permanent-zone constructor, then suspended permanent allocator."""
import argparse,ctypes as C,json
from dataclasses import dataclass
from pathlib import Path
from initializer_registry_pool import prepare_pool,PoolPAuth,PoolThreadArchitecture,lab_apda_profile,HASH
from initializer_registry_thread import frame_json
from initializer_got_runtime import run_maps,worker,load_frame
from initializer_registry_thread_discover import B,THREAD,SMR
from ap_pauth import qarma,authenticate48

CALL=B+0x8731B5C
RETURN=B+0x8731B84
ZONE_ARRAY=B+0xAB60F40
ZONE=ZONE_ARRAY+0xC0
BLOCK=B+0x79D3C38


@dataclass
class PermanentArchitecture(PoolThreadArchitecture):
    read_sites:dict=None
    barrier_sites:dict=None

    def operation(self,pc,word,a,b):
        if self.read_sites.get(pc)==word:
            self.requests.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b)))
            if 'tpidr_el1' not in self.registers:raise KeyError('NEED_REAL_AP_TPIDR_EL1_PUBLICATION')
            return self.registers['tpidr_el1']
        if self.barrier_sites.get(pc)==word:
            self.requests.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b),model='ordered single-CPU RAM'))
            return 0
        return super().operation(pc,word,a,b)


class PermanentPAuth(PoolPAuth):
    def __init__(self,previous,sites):
        super().__init__(previous,previous.apda);self.sites=sites

    def operation(self,pc,word,pointer,modifier):
        if pc not in self.sites:return super().operation(pc,word,pointer,modifier)
        expected,operation=self.sites[pc]
        if word!=expected or self.bus.code.get(pc)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_BOUND_PERMANENT_PAUTH_WORD')
        kind='APIB' if operation in ('pacibsp','autibsp','retab') else 'APDA' if operation in ('pacda','autda') else 'APIA'
        base,key=self._context(pc,'APIB' if kind in ('APIB','APDA') else 'APIA')
        if kind=='APDA':
            if self.apda!=lab_apda_profile():self._stop(pc,'NEED_EXISTING_EXPLICIT_APDA_LAB_PROFILE')
            key=self.apda
        if operation in ('pacibsp','pacia','pacda'):
            value=qarma.sign_canonical48(pointer,modifier,key['lo'],key['hi'],algorithm=base['algorithm'],version=base['version'])
        else:
            value,matched=authenticate48(pointer,modifier,key['lo'],key['hi'],algorithm=base['algorithm'],version=base['version'])
            if not matched:self._stop(pc,'PERMANENT_LAB_PAUTH_MISMATCH')
        self.events.append(dict(pc=hex(pc),word=hex(word),operation=operation,pointer=hex(pointer),modifier=hex(modifier),
            result=hex(value),key_name=kind,key_scope=key['scope'],software_LAB=True,hardware_binding=False,key_material_logged=False))
        return value


def prepare_permanent(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,random_map_directory=None):
    saved,bus,abi,old,maps,fx=prepare_pool(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,True)
    assert saved['architecture']['apda_pool']['label']==lab_apda_profile()['label']
    # Reuse VM-line target implementations, never its Bus, thread, phase or PAC tokens.
    receipt=json.loads((vm_map_directory/'source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    for a,b in code.items():
        if a in bus.code:assert bus.code[a]==b
    bus.code.update(code);maps.append((vm_map_directory,code))
    if random_map_directory:
        receipt=json.loads((random_map_directory/'source-receipt.json').read_text())
        code={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
        for a,b in code.items():
            if a in bus.code:assert bus.code[a]==b
        bus.code.update(code);maps.append((random_map_directory,code))
    sites={};reads={};barriers={}
    for path,code in maps:
        for f in json.loads((path/'source-receipt.json').read_text())['functions']:
            for a,b,m,op in f['words']:
                pc=int(a,16);word=int.from_bytes(bytes.fromhex(b),'little')
                if m in ('pacibsp','autibsp','retab','pacia','autia','pacda','autda','blraa','braa'):
                    sites[pc]=(word,m)
                if m=='mrs' and 'tpidr_el1' in op:reads[pc]=word
                if m=='dmb':barriers[pc]=word
    provider=old.provider
    old.provider=PermanentArchitecture(requests=provider.requests,stack_pointer=provider.stack_pointer,
        registers=provider.registers,publications=provider.publications,read_sites=reads,barrier_sites=barriers)
    arch=PermanentPAuth(old,sites)
    parsed,image=bus.views[1];bus.permanent_image_reads=[];bus.permanent_relocations=[]
    original_read=bus.read
    def read(address,width):
        # Immutable SHA256 descriptor and IV. The original chained rebase is
        # resolved by the kernel image loader, rather than read as a pointer.
        if any(a<=address and address+width<=a+n for a,n in ((B+0x79D83F0,0x50),(B+0x7AD6640,32))):
            value=image.read(address,width)
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.permanent_image_reads.append(dict(pc=hex(bus.pc),address=hex(address),width=width,value=value.hex()))
            return value
        if BLOCK<=address and address+width<=BLOCK+0x40 and not all(address+k in bus.bytes for k in range(width)):
            data=bytearray(image.raw_byte(address+k) for k in range(width))
            for field in sorted({image.fixup_bytes[a] for a in range(address,address+width) if a in image.fixup_bytes}):
                r=fx[field];target=r['target'];modifier=None
                if r['auth']:
                    # Actual 808a974 BLRAA authenticates the global block's
                    # invoke pointer using the full address of its field.
                    if (field,r['key'],r['addrdiv'],r['diversity'])!=(BLOCK+16,0,1,0):
                        raise KeyError(('NEED_BOUND_PERMANENT_IMAGE_PAC_SITE',hex(field),r))
                    modifier=field;base,key=arch._context(bus.pc,'APIA')
                    target=qarma.sign_canonical48(target,modifier,key['lo'],key['hi'],algorithm=base['algorithm'],version=base['version'])
                value=target.to_bytes(8,'little')
                for a in range(max(field,address),min(field+8,address+width)):data[a-address]=value[a-field]
                bus.permanent_relocations.append(dict(pc=hex(bus.pc),field=hex(field),record=r,
                    modifier=None if modifier is None else hex(modifier),value=hex(target),software_LAB=bool(r['auth'])))
            value=bytes(data);bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.permanent_image_reads.append(dict(pc=hex(bus.pc),address=hex(address),width=width,value=value.hex()))
            return value
        return original_read(address,width)
    bus.read=read
    # Additional OR atomics are still computed by the actual map primitive.
    original_emit=bus.emit
    def emit(row):
        if row[0]=='event' and row[2]==6:
            assert bus.atomic_active;bus.atomic_end();bus.events.append(row);return True
        return original_emit(row)
    bus.emit=emit
    return saved,bus,abi,arch,maps,fx


def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,output,prefix_trace=None,random_map_directory=None):
    saved,bus,abi,arch,maps,fx=prepare_permanent(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,random_map_directory)
    if 'registry_permanent' in saved['initializer']:
        meta=saved['initializer']['registry_permanent'];frame=load_frame(abi,saved)
        if prefix_trace:
            previous=json.loads(prefix_trace.read_text());bus.accesses=previous['accesses'];bus.events=previous['events']
            bus.permanent_image_reads=previous['image_reads'];bus.permanent_relocations=previous['relocations']
    else:
        assert saved['frame']['pc']==hex(B+0x8085184)
        assert int.from_bytes(bytes(bus.bytes[THREAD+0x1A8+k] for k in range(4)),'little')==2
        image=bus.views[1][1];inputs=[]
        for a,n,why in ((ZONE_ARRAY,38*0xC0,'actual reserved zone_array initial BSS storage'),
                (B+0xAB60F06,2,'num_zones initial BSS'),(B+0xABE4398,8,'all_zones_lock initial static unlocked storage'),
                (B+0xABE4490,2,'num_zones_in_use initial BSS'),(B+0x79D69A8,38*4,'actual zone_security_array initial bytes'),
                (B+0xAC167B8,38*32,'zone_stats_startup initial static storage')):
            assert all(a+k not in bus.bytes for k in range(n)),hex(a)
            data=image.read(a,n);bus.put(a,data);inputs.append(dict(address=hex(a),size=n,source=why,data=data.hex()))
        stack,size,top=0x790000,0x8000,0x797F00
        assert all(stack+k not in bus.bytes for k in range(size));bus.put(stack,b'\xCC'*size)
        frame=abi.Frame();frame.x[:]=[0x100+n for n in range(31)]
        C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q));frame.pc=CALL;frame.sp=top;frame.x[30]=0x7FFF0000
        meta=dict(paused_allocator_frame=saved['frame'],initial_frame=frame_json(frame),phase='constructor',
            explicit_inputs=dict(image_storage=inputs,stack=dict(address=hex(stack),size=size,initial='CC'),
                ABI='actual zone_init 8731b5c..1b84 call block produces X0..X4; prior VM-submap portion is not executed'),stages=[])
    if frame.pc==B+0x81383C4 and random_map_directory and not meta.get('random_initial_storage'):
        address=B+0xABEA7E0
        assert address not in bus.bytes
        value=bus.views[1][1].read(address,1);assert value==b'\0'
        bus.put(address,value)
        meta['random_initial_storage']=dict(before_stage=len(meta['stages']),address=hex(address),data=value.hex(),
            source='target early_random lazy-init flag actual initial BSS, cold same-Bus input; no entropy/SPTMArgs supplied')
    initial=frame_json(frame);start=len(bus.accesses)
    result=run_maps(bus,arch,frame,abi,maps,boundary=RETURN if meta['phase']=='constructor' else None)
    meta['stages'].append(dict(phase=meta['phase'],initial_frame=initial,final_frame=frame_json(frame),result=result,access_begin=start,access_end=len(bus.accesses)))
    if frame.pc==RETURN and not frame.error and meta['phase']=='constructor':
        meta['constructor_frame']=frame_json(frame);meta['constructor_returned']=True
        meta['zone_defaults_lock_written']=any(r[0]=='w' and r[1]==B+0x808A4A8 and r[2]==ZONE+0x80 for r in bus.accesses)
        assert meta['zone_defaults_lock_written']
        assert int.from_bytes(bytes(bus.bytes[ZONE+k] for k in range(8)),'little')==ZONE
        assert int.from_bytes(bytes(bus.bytes[THREAD+0x1A8+k] for k in range(4)),'little')==2
        frame=load_frame(abi,dict(frame=meta['paused_allocator_frame']));meta['phase']='allocator'
        initial=frame_json(frame);start=len(bus.accesses)
        result=run_maps(bus,arch,frame,abi,maps)
        meta['stages'].append(dict(phase='allocator',initial_frame=initial,final_frame=frame_json(frame),result=result,access_begin=start,access_end=len(bus.accesses)))
    output.mkdir(parents=True,exist_ok=True)
    cp=worker.checkpoint(frame,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=dict(registers={k:hex(v) for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),registry_permanent=meta)
    (output/'checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,events=bus.events,image_reads=bus.permanent_image_reads,
        relocations=bus.permanent_relocations,pauth=arch.events,stages=meta['stages']),indent=2)+'\n')
    count=int.from_bytes(bytes(bus.bytes[THREAD+0x1A8+k] for k in range(4)),'little')
    report=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),result=result,
        failed_beat=[hex(bus.failed_beat[0]),bus.failed_beat[1]],constructor_returned=meta.get('constructor_returned',False),
        zone=hex(ZONE),preemption_count=count,SMR_seq=int.from_bytes(bytes(bus.bytes[SMR+32+k] for k in range(8)),'little'),
        hash_published=any(r[0]=='w' and r[1]==B+0x85C0478 for r in bus.accesses),
        original_lookup_pc=saved['initializer']['registry_pool']['lookup_frame']['pc'],
        original_initializer_pc=saved['initializer']['consumer_frame']['pc'])
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','vm-map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--prefix-trace',type=Path)
    p.add_argument('--random-map-directory',type=Path)
    resume(**vars(p.parse_args()))
