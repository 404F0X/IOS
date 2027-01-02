"""Fresh LAB AP lifecycle: CPU/thread, PE/DT, ordered real startup callbacks.

No saved Bus is an input. Physical BootArgs fields and runtime memory-size/VM
globals are deliberately absent, so their first actual load is the boundary.
"""
import argparse
import ctypes as C
from dataclasses import dataclass, field
import gzip
import hashlib
import json
from pathlib import Path
import struct

from initializer_got import loader, GOTMemory, macho, RejectImagePAC
from initializer_got_runtime import FormatterPAuth, run_maps, worker, load_frame
from initializer_registry_thread import APThreadArchitecture, frame_json
from initializer_registry_thread_discover import CPU, THREAD, TEMPLATE
from initializer_registry_pool import PoolPAuth, lab_apda_profile
from initializer_registry_permanent import PermanentPAuth
from initializer_registry_topology import project_dt
from ap_pauth import lab_profile, qarma

B = 0xfffffe0000000000
PE, PE_READY, PE_STATE = B+0x8702e2c, B+0x8702f60, B+0x7ad54c8
STACK, STACK_SIZE, BOOTARGS, DT = 0x6a000000, 0x10000, 0x6a020000, 0x6a100000
RETURN = 0x7fff3000
CALL, CALL_RETURN = B+0x8730ce8, B+0x8730cf4
CALLBACKS = (
    ('KMEM/FIRST zone_set_map_sizes', B+0xac70c68, B+0x87320c0, 6, 0),
    ('ZALLOC/FIRST zone_init', B+0xac70cb0, B+0x8731ac0, 7, 0),
    ('ZALLOC/THIRD kalloc_init', B+0xac6fe58, B+0x872d778, 7, 2),
)


@dataclass
class ColdArchitecture(APThreadArchitecture):
    read_sites: dict = field(default_factory=dict)
    barrier_sites: dict = field(default_factory=dict)

    def operation(self, pc, word, a, b):
        if self.read_sites.get(pc) == word:
            if 'tpidr_el1' not in self.registers:
                raise KeyError('NEED_TARGET_AP_TPIDR_EL1_PUBLICATION')
            self.requests.append(dict(pc=hex(pc), word=hex(word), operation='MRS TPIDR_EL1'))
            return self.registers['tpidr_el1']
        if self.barrier_sites.get(pc) == word:
            self.requests.append(dict(pc=hex(pc), word=hex(word), operation='DMB',
                                      model='single CPU ordered RAM'))
            return 0
        return super().operation(pc, word, a, b)


def prepare(kernel, payload, artifact_root, target_maps, *, lab_ap_pauth=False):
    if not lab_ap_pauth:
        raise ValueError('NEEDS_EXPLICIT_LAB_AP_PAUTH_COMPONENT_ABI')
    raw, outer, ap, ap_image, fixups = loader(kernel, artifact_root)
    member = next(e for e in outer['entries'] if e['id'] == 'com.apple.kernel')
    parsed = macho(raw, member['file_offset'])
    image = type(ap_image)(raw, member['file_offset'], fixups, RejectImagePAC())
    binding = type(ap_image)(raw, 0, fixups, RejectImagePAC())
    bus = GOTMemory(payload.read_bytes(), ap, ap_image, ((parsed, image),))
    assert not bus.bytes
    abi = worker.handler_adapter.load_abi(artifact_root)
    maps, sites, reads, barriers = [], {}, {}, {}
    for directory in target_maps:
        receipt = json.loads((directory/'source-receipt.json').read_text())
        code = {}
        for function in receipt['functions']:
            for address, encoded, mnemonic, operands in function['words']:
                pc, data = int(address, 16), bytes.fromhex(encoded)
                if bytes(binding.raw_byte(pc+n) for n in range(4)) != data:
                    raise ValueError('target word differs at '+address)
                if pc in bus.code and bus.code[pc] != data:
                    raise ValueError('overlapping target maps differ')
                code[pc] = data
                word = int.from_bytes(data, 'little')
                if mnemonic in ('pacibsp','autibsp','retab','pacia','autia',
                                'pacda','autda','blraa','braa'):
                    sites[pc] = (word, mnemonic)
                if mnemonic == 'mrs' and 'tpidr_el1' in operands:
                    reads[pc] = word
                if mnemonic == 'dmb': barriers[pc] = word
        bus.code.update(code)
        maps.append((directory, code))
    provider = ColdArchitecture(read_sites=reads, barrier_sites=barriers)
    base = FormatterPAuth(provider, bus, {}, config=lab_profile())
    arch = PermanentPAuth(PoolPAuth(base, lab_apda_profile()), sites)
    inputs, admissions, relocations = [], [], []
    def put(address, value, source):
        assert not any(address+n in bus.bytes for n in range(len(value)))
        bus.put(address, value)
        inputs.append(dict(address=hex(address), size=len(value), source=source,
                           sha256=hashlib.sha256(value).hexdigest()))
    # Explicit cold-entry object storage, copied from the target initial image.
    # This whitelist does not admit arbitrary runtime globals from the image.
    publication = fixups[B+0xab2c7f0]
    assert not publication['auth']
    for address, size, why in (
        (CPU,0x430,'BootCpuData initial static object storage'),
        (THREAD,0x578,'boot-thread initial destination object storage'),
        (TEMPLATE,0x578,'actual thread template copied by target'),
        (B+0xab2c7f0,8,'unauthenticated boot-thread publication relocation'),
        (publication['target'],8,'boot-thread publication initial storage'),
        (B+0x7a78db8,4,'original explicit CPU0 cold-entry master_cpu input'),
        (B+0x700e7f0,16,'cpu_data_init literal'),
        (PE_STATE,0xb0,'PE_state initial object at first PE_init_platform entry'),
    ):
        put(address,image.read(address,size),why)
    for address,value,why in (
        (STACK,b'\xcc'*STACK_SIZE,'independent LAB AP/PE/startup stack, three nonoverlapping portions'),
        (0x280220,struct.pack('<Q',0x290000),'original LAB pending AP driver association'),
        (0x290096,b'\x01','original LAB pending ANE driver active input'),
        (0x29e0e0,b'\xcc'*16,'original LAB pending initializer destination storage'),
        (BOOTARGS+0x28,b'\0'*0x30,'explicit LAB Video input: zero; no physical memory fields'),
        (BOOTARGS+0x6c,b'\0','explicit LAB empty command line'),
    ):
        put(address,value,why)
    original_dt = (artifact_root/'firmware/DeviceTree.j717ap.im4p.payload').read_bytes()
    dt, projection = project_dt(original_dt)
    put(DT,dt,'target j717ap DT, only property-length bit31 serialization')
    put(BOOTARGS+0x60,struct.pack('<QI',DT,len(dt)),'explicit LAB DT pointer/size; actual bytes above')
    old_write,old_read,old_emit = bus.write,bus.read,bus.emit
    def write(address,data):
        missing = [address+n for n in range(len(data)) if address+n not in bus.bytes]
        if missing:
            section = next((s for s in parsed['sections'] if s['segment'] in
                            ('__DATA','__DATA_CONST','__BOOTDATA') and
                            s['va'] <= address < address+len(data) <= s['va']+s['size']),None)
            if section:
                for a in missing: bus.bytes[a] = 0xcc
                admissions.append(dict(pc=hex(bus.pc),address=hex(address),size=len(data),
                                       section=section['name'],reason='destination of actual target store'))
        return old_write(address,data)
    record_ranges = [(row[1],24) for row in CALLBACKS]
    def read(address,width):
        # Actual immutable startup records, with their authenticated function
        # relocations signed in this new Bus's explicit software IA context.
        if any(a <= address < address+width <= a+n for a,n in record_ranges):
            data = bytearray(image.raw_byte(address+n) for n in range(width))
            for name,record,entry,subsystem,rank in CALLBACKS:
                field = record+8
                if not (address < field+8 and field < address+width): continue
                r = fixups[field]
                if (r['auth'],r['key'],r['addrdiv'],r['diversity'],r['target']) != (1,0,0,0x2abe,entry):
                    raise ValueError('actual startup pointer contract differs')
                config,key = arch._context(bus.pc,'APIA')
                pointer = qarma.sign_canonical48(entry,0x2abe,key['lo'],key['hi'],
                    algorithm=config['algorithm'],version=config['version'])
                encoded = pointer.to_bytes(8,'little')
                for a in range(max(address,field),min(address+width,field+8)):
                    data[a-address] = encoded[a-field]
                relocations.append(dict(pc=hex(bus.pc),field=hex(field),target=hex(entry),
                                         modifier='0x2abe',software_LAB=True))
            result=bytes(data);bus.accesses.append(('r',bus.pc,address,width,result.hex()))
            return result
        return old_read(address,width)
    def emit(row):
        if row[0]=='event' and row[2]==6:
            assert bus.atomic_active;bus.atomic_end();bus.events.append(row);return True
        return old_emit(row)
    bus.read,bus.write,bus.emit = read,write,emit
    fixture = dict(kind='LAB function-entry AP lifecycle',inputs=inputs,
        raw_DT_sha256=hashlib.sha256(original_dt).hexdigest(),
        runtime_DT_sha256=hashlib.sha256(dt).hexdigest(),length_projection=projection,
        prior_checkpoint_imported=False,physical_BootArgs_fields='absent',
        startup_contract='actual callback load/auth/call window; explicit record cursor; only listed callbacks sequenced',
        ordered_callbacks=[dict(name=n,record=hex(r),entry=hex(e),subsystem=s,rank=k)
                           for n,r,e,s,k in CALLBACKS],
        physical_memory_size_supplied=False,full_arm_init_executed=False)
    return bus,abi,arch,maps,image,fixture,admissions,relocations


def frame_for(abi,entry,top):
    f=abi.Frame();f.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(f.q),0xa5,C.sizeof(f.q))
    f.pc,f.sp,f.x[30]=entry,top,RETURN
    return f


def restore(checkpoint,kernel,payload,artifact_root,target_maps):
    """Restore only this fresh lifecycle, without executing target words.

    The returned Frame retains its strict resource fault. A future producer
    must publish the missing physical state before a caller elects to retry.
    No late registry/permanent checkpoint is accepted by this entry point.
    """
    with gzip.open(checkpoint,'rt')as stream:saved=json.load(stream)
    meta=saved['initializer']['typed_cold']
    if (meta['fixture']['prior_checkpoint_imported'] or
        meta['fixture']['kind']!='LAB function-entry AP lifecycle'):
        raise ValueError('NEEDS_OWN_FRESH_COLD_LIFECYCLE_CHECKPOINT')
    bus,abi,arch,maps,image,fixture,admissions,relocations=prepare(
        kernel,payload,artifact_root,target_maps,lab_ap_pauth=True)
    bus.bytes.clear()
    for region in saved['ram']:bus.put(int(region['address'],16),bytes.fromhex(region['data']))
    previous=saved['architecture']['ap_thread']
    arch.provider.registers={k:int(v,16)for k,v in previous['registers'].items()}
    arch.provider.requests=list(previous['requests'])
    arch.provider.publications=list(previous['publications'])
    arch.events=list(saved['architecture']['events'])
    f=load_frame(abi,saved)
    f.error=meta['active_error'];f.detail=int(meta['active_detail'],16)
    arch.provider.capture_active_sp(f)
    return saved,bus,abi,arch,maps,image,f


def run(kernel,payload,artifact_root,target_maps,output,lab_ap_pauth=False):
    bus,abi,arch,maps,image,fixture,admissions,relocations = prepare(
        kernel,payload,artifact_root,target_maps,lab_ap_pauth=lab_ap_pauth)
    output.mkdir(parents=True,exist_ok=False)
    stages=[];paused={}
    def stage(label,f,entry=None,boundary=None):
        if entry is not None: f.pc=entry
        initial,begin=frame_json(f),len(bus.accesses)
        result=run_maps(bus,arch,f,abi,maps,boundary=boundary)
        stages.append(dict(label=label,initial_frame=initial,final_frame=frame_json(f),
                           error=int(f.error),detail=hex(f.detail),result=result,
                           access_begin=begin,access_end=len(bus.accesses)))
        return not f.error and f.pc==boundary
    helper=frame_for(abi,B+0x814f730,STACK+STACK_SIZE)
    active=helper
    proceed=stage('actual inline cpu_data_init',helper,boundary=B+0x814f818)
    if proceed:
        helper.x[8]=int.from_bytes(bus.read(B+0x7a78db8,4),'little')
        fixture['cpu_number_entry_ABI']='X8 from declared actual master_cpu initial image'
        proceed=stage('actual CPU address/number publication',helper,B+0x814f998,B+0x814f9a4)
    if proceed:
        proceed=stage('actual thread template copy and machine_set_current_thread',helper,B+0x814f9fc,B+0x814fa50)
        if proceed: paused['AP_thread_prefix']=frame_json(helper)
    if proceed:
        pe=frame_for(abi,PE,STACK+0xb000);pe.x[0],pe.x[1]=0,BOOTARGS;active=pe
        proceed=stage('PE_init_platform prefix and inlined SecureDTInit',pe,boundary=PE_READY)
        if proceed: paused['PE_init_platform']=frame_json(pe)
    complete=[]
    if proceed:
        callback=frame_for(abi,CALL,STACK+0x6000);active=callback
        for name,record,entry,subsystem,rank in CALLBACKS:
            # The cursor is the explicit callback-window ABI, not a fabricated
            # sorted startup array or an instruction skipped in a live Frame.
            callback.x[22]=record
            if not stage(name,callback,CALL,CALL_RETURN):break
            complete.append(name)
    cp=worker.checkpoint(active,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=dict(
        registers={k:hex(v)for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    pending=frame_for(abi,B+0x8eb3160,STACK+0x2000);pending.x[19]=0x290000
    cp['initializer']=dict(typed_cold=dict(fixture=fixture,stages=stages,paused_frames=paused,
        pending_ANE_frame=frame_json(pending),completed_callbacks=complete,
        active_error=int(active.error),active_detail=hex(active.detail),
        lifecycle='new cold-entry component; original late expander/ticket state never imported'))
    with gzip.open(output/'checkpoint.json.gz','wt')as f:json.dump(cp,f,separators=(',',':'))
    with gzip.open(output/'effects.json.gz','wt')as f:json.dump(dict(accesses=bus.accesses,
        events=bus.events,admissions=admissions,relocations=relocations),f,separators=(',',':'))
    failed=getattr(bus,'failed_beat',None)
    report=dict(status='STRICT_RESOURCE_BOUNDARY',pc=hex(active.pc),error=int(active.error),
        detail=hex(active.detail),failed_beat=None if failed is None else [hex(failed[0]),failed[1]],
        stages=len(stages),completed_callbacks=complete,fixture=fixture,
        thread=hex(arch.provider.registers['tpidr_el1'])if 'tpidr_el1'in arch.provider.registers else None,
        physical_memory_size_supplied=False,zone_expansion_entered=False,ANE_request_resumed=False)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='fixture'}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','payload','artifact-root','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    p.add_argument('--lab-ap-pauth',action='store_true')
    run(**vars(p.parse_args()))
