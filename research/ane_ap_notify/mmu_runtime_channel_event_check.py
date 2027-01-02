"""Invoke only the actual registered callback on the saved channel Bus."""
from __future__ import annotations
import argparse,ctypes as C,struct,subprocess,types
from pathlib import Path
import mmu_runtime_channel_worker_check as worker
import mmu_runtime_environment as runtime
import mmu_runtime_thread_svc as svc
from mmu_block import walk_s1e1
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_environment_check import ScalarMemory
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,frame as cframe,number,beats
from mmu_runtime_task_terminator_check import Result
NAMES=['actual-registered-callback-missing-slot','actual-registered-callback-pure-virtual']
WINDOWS=worker.WINDOWS+((0x12458,0x12530),(0xa0b00,0xa0b14))

def slot_receipt(raw,address):
    p=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,n=struct.unpack_from('<II',raw,p)
        if command==25:
            for i in range(struct.unpack_from('<I',raw,p+64)[0]):
                a=p+72+80*i;start,length=struct.unpack_from('<QQ',raw,a+32)
                if start<=address and address+8<=start+length:
                    offset=struct.unpack_from('<I',raw,a+48)[0]+address-start
                    return dict(address=hex(address),length=8,segment=raw[a+16:a+32].rstrip(b'\0').decode(),
                        section=raw[a:a+16].rstrip(b'\0').decode(),fileoff=hex(offset),
                        nreloc=struct.unpack_from('<I',raw,a+60)[0],bytes=raw[offset:offset+8].hex(),
                        value=hex(int.from_bytes(raw[offset:offset+8],'little')))
        p+=n
    raise KeyError(hex(address))

def targets(a):
    a.output.mkdir(parents=True,exist_ok=True)
    if(a.output/'checkpoint.json.gz').exists():return
    save(a.output/'experiment.json',dict(hypothesis='actual registered12458 uses the existing channel vptr; the base class slot28 enters CXXPureVirt instead of posting an event',
        parent=str(a.parent/'checkpoint.json.gz'),input_ABI='software call to the callback/context read from the current active IRQ record; CPU IRQ delivery not supplied',
        new_RAM=0,new_CPU_or_hardware_values=0,new_counter_values=0,virtual_success_services=0,ancestor_replay=0))
    build=types.FunctionType(worker.build.__code__,dict(vars(worker),WINDOWS=WINDOWS));code,words,_,_=build(a)
    source=load(a.parent/'source.json');source.update(words=words,channel_event_stages=[],channel_event_runtime_inputs_added=0)
    save(a.output/'source.json',source)
    _,bus,old,f,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.parent)
    assert(f.pc,f.error)==(0x7cac,0)
    arch=svc.Architecture(words);arch.restore(old.state());arch.bus=bus;bus.arch=arch;bus.code=code
    m=ScalarMemory(dict(load(a.parent/'checkpoint.json.gz'),initial_ram=runtime.pool.pack_overlay({},bus.bytes),
        initial_architecture=arch.state()),source,a.payload.read_bytes())
    def w(address,width=8):return int.from_bytes(m.read(address,width),'little')
    channel=number(load(a.parent/'connection.json')['channel']);tag=w(channel+0x84,4);manager=w(0x5085d8)
    slot=w(manager+0x48)+(tag>>5)*0x2b08+(tag&31)*0x158;record=w(slot+0x128)
    while record and w(record+0x20)!=channel:record=w(record+8)
    assert record and w(record+0x10)==0x12458
    save(a.output/'callback-ABI.json',dict(channel=hex(channel),source=hex(tag),manager=hex(manager),
        slot=hex(slot),record=hex(record),callback=hex(w(record+0x10)),context=hex(w(record+0x20)),
        provenance='read-only function-ABI preparation from current Bus actual active registration; no IRQ event asserted'))
    f.pc=w(record+0x10);f.x[0]=w(record+0x20);f.x[30]=0x7cac;f.error=f.detail=0
    engine=runtime.pool.load_abi(a.artifact_root).Native(bus,arch,f,a.output/'map-0/map.so')
    def run(name):
        initial=runtime.pool.frame_json(f);ram=runtime.pool.pack_overlay({},bus.bytes)
        bank=svc.initial_architecture(bus,arch);port=bus.device_io.state();bus.accesses=[]
        outcome=engine.run(0x9f270)
        t=runtime.snapshot(bus,arch,f,initial_frame=initial,initial_ram=ram,initial_architecture=bank,
            initial_device_io=port,accesses=list(bus.accesses),target_saved_before_check=True,result=outcome)
        compressed(a.output/(name+'.json.gz'),t)
        source['channel_event_stages'].append(name);save(a.output/'source.json',source)
        print(name,hex(f.pc),f.error,hex(f.detail),sum(fetch(r)for r in bus.accesses),flush=True)
    run(NAMES[0]);assert(f.pc,f.error,f.detail)==(0x12474,1,0xd4488)
    receipt=slot_receipt(a.payload.read_bytes(),0xd4488)
    pa=walk_s1e1(bus,arch,0xd4488,'r')['pa']
    assert pa==number(source['data_delta'])+0xd4488 and receipt['nreloc']==0 and receipt['value']=='0xa0b00'
    assert all(pa+j not in bus.bytes for j in range(8))
    receipt.update(physical=hex(pa),admission='exact unmodified cold-file readonly slot; no runtime vptr replacement',
        image_identity=source.get('UUID',source.get('uuid',source.get('firmware_UUID'))))
    save(a.output/'slot-file-admission.json',receipt)
    bus.initialized_data=tuple(bus.initialized_data)+((pa,pa+8),)
    source['channel_event_slot_file_admission']=receipt;source['channel_event_cold_file_bytes']=8;save(a.output/'source.json',source)
    run(NAMES[1]);compressed(a.output/'checkpoint.json.gz',runtime.snapshot(bus,arch,f))

def original(a):
    source=load(a.output/'source.json');rows=[]
    for name in source['channel_event_stages']:
        path=a.output/(name+'-original-checks.json')
        if path.exists():rows.append(load(path));continue
        t,bus,old,_,_=runtime.restore_checkpoint(a.payload,a.artifact_root,a.output,name)
        arch=svc.Architecture(source['words']);arch.restore(old.state());arch.bus=bus;bus.arch=arch
        result,observed=runtime.original(bus,arch,t,a.output/(name+'-original-pcs.gz'))
        row=dict(stage=name,status='PASS_NEW_CALLBACK_ORIGINALS',result=result,observed=observed);save(path,row);rows.append(row)
    save(a.output/'original-checks.json',dict(status='PASS_REAL_REGISTERED_BASE_CALLBACK',rows=rows,instructions=sum(r['result']['instructions']for r in rows)))

def compare(a):
    source=load(a.output/'source.json');first=load(a.output/(NAMES[0]+'.json.gz'));last=load(a.output/(NAMES[1]+'.json.gz'))
    t=dict(last,**{k:v for k,v in first.items()if k.startswith('initial_')},accesses=first['accesses']+last['accesses'])
    compressed(a.output/'combined-scope.json.gz',t)
    m=ScalarMemory(t,source,a.payload.read_bytes());arch=svc.Architecture(source['words']);arch.restore(t['initial_architecture']);arch.bus=m;m.arch=arch
    accesses=[];errors=[];strict=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=m.read(address,width);out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['r',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');m.write(address,data);accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['w',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    cache=a.output/'C-target.json.gz';r=Result()
    if cache.exists():c=load(cache);C.memmove(C.byref(r),bytes.fromhex(c['result_bytes']),C.sizeof(r))
    else:
        d=Path(__file__).parent;libpath=a.output/'reference.so'
        b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'mmu_runtime_channel_event.c'),'-o',str(libpath)],capture_output=True,text=True)
        (a.output/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
        lib=C.CDLL(str(libpath.resolve()));lib.runtime_channel_event_reference.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Result)]
        bus=Bus(None,read,read,write,Action());incoming=cframe(t['initial_frame'])
        status=lib.runtime_channel_event_reference(C.byref(bus),C.byref(incoming),C.byref(r))
        c=dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,strict=strict,
            accesses=accesses,ram_overlay=snapshot(m),architecture=arch.state());compressed(cache,c)
    assert not c['errors']and not c['strict'],c
    # The preserved pre-admission target also has its four-field missing-read
    # receipt. It commits no data access; the resumed original LDR supplies
    # the single successful read compared here. Raw Unicorn checks the fault.
    assert beats(c['accesses'])==beats([x for x in t['accesses']if len(x)==5 and not fetch(x)])
    assert c['ram_overlay']==t['ram_overlay']and c['architecture']==t['architecture']
    assert bytes(r.frame)==bytes(cframe(t['frame']))
    assert(r.status,r.stop,r.missing)==(4,0x9f270,0x9f270)and not last['error']
    assert t['initial_device_io']==t['device_io']
    save(a.output/'checks.json',dict(status='PASS_REAL_BASE_CALLBACK_PURE_VIRTUAL',ordered_beats=len(beats(c['accesses'])),
        RAM_bytes=sum(len(bytes.fromhex(x['data']))for x in t['ram_overlay']),stop='0x9f270',
        pure_virtual_target='0xa0b00',message='CXXPureVirt',full_Frame_RAM_architecture=True,
        callback_provenance=load(a.output/'callback-ABI.json'),new_RAM_CPU_hardware_counter_values=0,
        cold_readonly_file_bytes=8,virtual_success_services=0))
    print('PASS_REGISTERED_CALLBACK_PURE_VIRTUAL',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-start-return'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-event'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--targets-only',action='store_true');p.add_argument('--oracle-only',action='store_true');p.add_argument('--compare-only',action='store_true')
    a=p.parse_args();targets(a)
    if a.oracle_only:original(a)
    if a.compare_only:compare(a)
if __name__=='__main__':main()
