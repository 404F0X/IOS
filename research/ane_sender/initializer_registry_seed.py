"""Own-ANE-Bus Args publisher, real entropy/SHA/DRBG, then permanent caller."""
import argparse,ctypes as C,json,sys
from dataclasses import dataclass
from pathlib import Path
from initializer_registry_permanent import prepare_permanent,PermanentArchitecture
from initializer_got_runtime import run_maps,worker,load_frame
from initializer_registry_thread import frame_json
from initializer_registry_thread_discover import B,THREAD,SMR,CPU
from ap_pauth import qarma
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'apfs_pageout'))
from zone_random_seed_support import lab_entropy_args,crypto_fixup_fields

COPY,COPY_END,RANDOM_RETURN=B+0x814F6F8,B+0x814F718,B+0x808571C
ARGS_SOURCE,LAB_STACK=0x770000,0x760000
ARGS_DEST,SLOT=B+0x79D8E68,B+0x7AD54B0
COUNTER_PC,COUNTER_WORD=B+0x8138544,0xD53BE0CA

@dataclass
class SeedArchitecture(PermanentArchitecture):
    counter_input:dict=None
    granule:int=64
    def operation(self,pc,word,a,b):
        if (pc,word)==(COUNTER_PC,COUNTER_WORD):
            self.requests.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b),input='one explicit LAB counter sample'))
            if self.counter_input is None:raise KeyError('NEED_EXPLICIT_LAB_COUNTER_AT_8138544')
            if self.counter_input['consumed']:raise KeyError('EXPLICIT_LAB_COUNTER_EXHAUSTED')
            self.counter_input['consumed']+=1;return self.counter_input['samples'][0]
        if (pc,word)==(B+0x7FC0C48,0xD50B7423):
            self.requests.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b),LAB_DCZVA_granule=self.granule))
            assert self.granule==64;return self.granule
        return super().operation(pc,word,a,b)

def prepare_seed(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,
                 random_map_directory,core_map_directory,lab_counter=None,allocator_map_directory=None):
    saved,bus,abi,arch,maps,fx=prepare_permanent(kernel,payload,artifact_root,source_checkpoint,map_directory,
        registry_map_directory,vm_map_directory,random_map_directory)
    assert C.sizeof(abi.Frame)==800 and C.sizeof(abi.Env)==48
    receipt=json.loads((core_map_directory/'source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    if allocator_map_directory:
        extra=json.loads((allocator_map_directory/'source-receipt.json').read_text())
        extra_code={int(w[0],16):bytes.fromhex(w[1]) for f in extra['functions'] for w in f['words']}
        maps.insert(0,(allocator_map_directory,extra_code));receipt['functions']+=extra['functions']
        code.update(extra_code)
    image=bus.views[1][1]
    for pc,word in code.items():
        assert bytes(image.raw_byte(pc+k) for k in range(4))==word
        if pc in bus.code:assert bus.code[pc]==word
    bus.code.update(code)
    core_code={int(w[0],16):bytes.fromhex(w[1]) for f in json.loads((core_map_directory/'source-receipt.json').read_text())['functions'] for w in f['words']}
    maps.insert(0,(core_map_directory,core_code))
    old=arch.provider
    arch.provider=SeedArchitecture(requests=old.requests,stack_pointer=old.stack_pointer,registers=old.registers,
        publications=old.publications,read_sites=old.read_sites,barrier_sites=old.barrier_sites,
        counter_input=saved.get('initializer',{}).get('registry_seed',{}).get('counter_input'))
    if lab_counter is not None:
        assert 0<=lab_counter<1<<64
        assert arch.provider.counter_input is None
        arch.provider.counter_input=dict(pc=hex(COUNTER_PC),word=hex(COUNTER_WORD),samples=[lab_counter],consumed=0,
            scope='explicit LAB architectural nonce, independent of AP hardware clock')
    for f in receipt['functions']:
        for p,w,m,op in f['words']:
            pc=int(p,16);word=int.from_bytes(bytes.fromhex(w),'little')
            if m in ('pacibsp','autibsp','retab','pacia','autia','pacda','autda','blraa','braa'):arch.sites[pc]=(word,m)
            if m=='mrs' and 'tpidr_el1' in op:arch.provider.read_sites[pc]=word
            if m=='dmb':arch.provider.barrier_sites[pc]=word
    bus.seed_relocations=[];previous=bus.read;fields=crypto_fixup_fields()
    def read(address,width):
        selected=[a for a in fields if a<address+width and address<a+8]
        if (bus.pc,address,width)==(B+0x81385D0,B+0x79D83E8,4) and not all(address+k in bus.bytes for k in range(width)):
            value=image.read(address,width);assert value==b'\0'*4
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.loader_reads.append(dict(pc=hex(bus.pc),address=hex(address),width=width,data=value.hex(),
                source='explicit cold prng_ready initial image; register_and_init_prng has not executed in this lifecycle'))
            return value
        if not selected and B+0xAB2F6D0<=address and address+width<=B+0xAB2F6E0:
            value=image.read(address,width);bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.loader_reads.append(dict(pc=hex(bus.pc),address=hex(address),width=width,data=value.hex(),
                source='own kernel erandom const ccdrbg_nisthmac_custom initializer and its real digest-info rebase'))
            return value
        if not selected and B+0x7AD6620<=address and address+width<=B+0x7AD6760:
            value=image.read(address,width);bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.loader_reads.append(dict(pc=hex(bus.pc),address=hex(address),width=width,data=value.hex(),
                source='own immutable320B __DATA_CONST.__hib_const: shuffle masks/SHA256 IV/64 round constants'))
            return value
        if not selected:return previous(address,width)
        data=bytearray(image.raw_byte(address+k) for k in range(width))
        for field in selected:
            record=fx[field];target=record['target'];modifier=None
            if record['auth']:
                assert record['key']==0
                modifier=field if field==B+0x79C4000 else (field&0xFFFFFFFFFFFF)|(record['diversity']<<48) if record['addrdiv'] else record['diversity']
                config,key=arch._context(bus.pc,'APIA')
                target=qarma.sign_canonical48(target,modifier,key['lo'],key['hi'],algorithm=config['algorithm'],version=config['version'])
            value=target.to_bytes(8,'little')
            for a in range(max(field,address),min(field+8,address+width)):data[a-address]=value[a-field]
            bus.seed_relocations.append(dict(pc=hex(bus.pc),field=hex(field),record=record,modifier=None if modifier is None else hex(modifier),value=hex(target)))
        value=bytes(data);bus.accesses.append(('r',bus.pc,address,width,value.hex()));return value
    bus.read=read
    return saved,bus,abi,arch,maps,fx

def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,vm_map_directory,
           random_map_directory,core_map_directory,output,lab_counter=None,prefix_trace=None,allocator_map_directory=None):
    saved,bus,abi,arch,maps,fx=prepare_seed(kernel,payload,artifact_root,source_checkpoint,map_directory,
        registry_map_directory,vm_map_directory,random_map_directory,core_map_directory,lab_counter,allocator_map_directory)
    output.mkdir(parents=True,exist_ok=True)
    if prefix_trace:
        previous=json.loads(prefix_trace.read_text());bus.accesses=previous['accesses'];bus.events=previous['events']
        bus.seed_relocations=previous['relocations']
    if 'registry_seed' in saved['initializer']:
        meta=saved['initializer']['registry_seed'];frame=load_frame(abi,saved)
    else:
        assert saved['frame']['pc']==hex(B+0x8701D54)
        inputs=[]
        for a,n,source in ((B+0xAB2F590,0x140,'own kernel initial DRBG state/info BSS'),
                          (B+0xABEA7E1,32,'own kernel initial bootseed BSS')):
            assert all(a+k not in bus.bytes for k in range(n));value=bus.views[1][1].read(a,n);bus.put(a,value)
            inputs.append(dict(address=hex(a),data=value.hex(),source=source))
        for a,n in ((ARGS_DEST,0x188),(SLOT,8)):
            assert all(a+k not in bus.bytes for k in range(n));bus.put(a,b'\xCC'*n)
            inputs.append(dict(address=hex(a),data=(b'\xCC'*n).hex(),source='explicit writable publisher output storage'))
        entropy=bytes(range(1,65));source=lab_entropy_args(entropy)
        for a,value,why in ((ARGS_SOURCE,source,'explicit independent0x188B LAB Args-shaped input; entropy1..64'),
                            (LAB_STACK,b'\xCC'*0x8000,'explicit independent publisher LAB stack')):
            assert all(a+k not in bus.bytes for k in range(len(value))),hex(a)
            bus.put(a,value)
            inputs.append(dict(address=hex(a),data=value.hex(),source=why))
        frame=abi.Frame();frame.x[:]=[0x100+n for n in range(31)];C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q))
        frame.pc=COPY;frame.sp=LAB_STACK+0x7F00;frame.x[21]=ARGS_SOURCE;frame.x[30]=0x7FFF0000
        meta=dict(phase='publisher',paused_random_frame=saved['frame'],explicit_inputs=inputs,entropy=entropy.hex(),
            Args_entry_ABI='actual arm_init814f6f8 copy slice, X21 explicit LAB source; enclosing arm_init/loader preflight pending',stages=[])
    def stage(label,end=None):
        initial=frame_json(frame);begin=len(bus.accesses);result=run_maps(bus,arch,frame,abi,maps,boundary=end)
        meta['stages'].append(dict(label=label,initial_frame=initial,final_frame=frame_json(frame),access_begin=begin,
            access_end=len(bus.accesses),result=result));return result
    def save(name,result):
        meta['counter_input']=arch.provider.counter_input
        cp=worker.checkpoint(frame,arch.provider,bus)
        cp['architecture']=dict(arch.report(),ap_thread=dict(registers={k:hex(v) for k,v in arch.provider.registers.items()},
            requests=arch.provider.requests,publications=arch.provider.publications))
        cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),registry_seed=meta)
        (output/(name+'-checkpoint.json')).write_text(json.dumps(cp,indent=2)+'\n')
        (output/(name+'-trace.json')).write_text(json.dumps(dict(accesses=bus.accesses,events=bus.events,
            relocations=bus.seed_relocations,pauth=arch.events,stages=meta['stages']),indent=2)+'\n')
        return cp
    if meta['phase']=='publisher':
        result=stage('actual arm_init LAB Args copy/publisher',COPY_END)
        if frame.error or frame.pc!=COPY_END:save('boundary',result);return
        assert int.from_bytes(bytes(bus.bytes[SLOT+k] for k in range(8)),'little')==ARGS_DEST
        save('publisher',result)
        frame=load_frame(abi,dict(frame=meta['paused_random_frame']));meta['phase']='random'
    if meta['phase']=='random':
        result=stage('own pending PE seed/SHA/HMAC-DRBG to real random return',RANDOM_RETURN)
        save('random-return' if not frame.error and frame.pc==RANDOM_RETURN else 'strict-counter' if frame.pc==COUNTER_PC else 'boundary',result)
        if frame.error or frame.pc!=RANDOM_RETURN:
            print(json.dumps(dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),phase=meta['phase'])));return
        meta['random_return']=hex(frame.x[0]);meta['phase']='allocator'
    result=stage('real permanent caller after random return')
    cp=save('checkpoint',result)
    report=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),result=result,random_return=meta['random_return'],
        counter_input=arch.provider.counter_input,preemption=int.from_bytes(bus.read(THREAD+0x1A8,4),'little'),
        SMR_sequence=int.from_bytes(bus.read(SMR+32,8),'little'),
        bootseed=bytes(bus.bytes[B+0xABEA7E1+k] for k in range(32)).hex(),
        DRBG_key=bytes(bus.bytes[B+0xAB2F598+k] for k in range(32)).hex(),DRBG_value=bytes(bus.bytes[B+0xAB2F5D8+k] for k in range(32)).hex())
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','vm-map-directory',
              'random-map-directory','core-map-directory','output'):p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--lab-counter',type=lambda v:int(v,0))
    p.add_argument('--prefix-trace',type=Path)
    p.add_argument('--allocator-map-directory',type=Path)
    resume(**vars(p.parse_args()))
