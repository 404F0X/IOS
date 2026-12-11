"""Fresh firmware cold mutex inventory: real cfg writer, pool and consumers.

The retained exhausted live Bus is never read or changed. Raw allocation-return
services expose fresh CC backing; target code initializes every queue/resource.
"""
from __future__ import annotations
import argparse,collections,copy,ctypes as C,gzip,inspect,json,subprocess
from pathlib import Path
import task_slot_producer as slots  # established module paths, not its runtime
from ane_inspect import macho
from ipc_buffer_validation import read_va
from capstone import Cs,CS_ARCH_ARM64
from check import WorkerMemory
from handler_adapter import load_abi
from initializer_registry_thread import frame_json
from target_task import pack_overlay
from program_variant_build import builder
from program_variant import original_check
from runtime_singleton import image_sections

CFG=0x7C000000;ARENA=0x7C100000;ARENA_SIZE=0x20000
STACK=0x7C200000;SP=STACK+0xFF00;RETURN=0x7C210000
SERVICE_ENTRIES=(0x940B4,0x93AC8,0x9F4A0,0x323C4)
MAIN=((0x1CB6C,0x1CBC8),(0x1DEDC,0x1DF58),(0x33098,0x3310C),(0x343DC,0x34400),
    (0x34478,0x34594),(0x3464C,0x346EC),(0x347DC,0x348F8),(0x34960,0x34964),(0x34A70,0x34A98),
    (0x93544,0x93974),(0x9A4E8,0x9A7A4),(0x9A83C,0x9A890),(0x9A97C,0x9AAAC),
    (0x99ED4,0x99F98),(0x9C330,0x9C334),(0xA5038,0xA5044),(0xA5068,0xA5070),
    (0xA5600,0xA561C),(0xA5674,0xA5680),(0xA57B0,0xA57C4),(0xA5368,0xA5380),(0xA58C0,0xA58C8))
PROBE=((0x323C4,0x3273C),(0x940B4,0x94138),(0x93AC8,0x93B4C),
       (0x9F4A0,0x9F4E8),(0x9F300,0x9F330))
TRACK=(0x34850,0xA5614,0x935B4,0x34880,0x1DF00,0x1DF18,0x1DF28)


def write(path,obj):
    opener=gzip.open if path.suffix=='.gz'else open
    with opener(path,'wt',encoding='utf-8')as stream:json.dump(obj,stream,separators=(',',':'));stream.write('\n')
def read(path):
    opener=gzip.open if path.suffix=='.gz'else open
    with opener(path,'rt',encoding='utf-8')as stream:return json.load(stream)
def value(bus,address,width=8):return int.from_bytes(bytes(bus.bytes[address+j]for j in range(width)),'little')


def restore_frame(abi,state,error=0,detail=0):
    f=abi.Frame();f.x[:]=[int(v,16)for v in state['x']]
    C.memmove(f.q,bytes.fromhex(state['q']),C.sizeof(f.q))
    f.pc=int(state['pc'],16);f.sp=int(state['sp'],16);f.nzcv=int(state['nzcv'],16)
    f.error=error;f.detail=detail;return f


def restore_checkpoint(payload,artifact_root,directory):
    """Return (saved, new Bus, architecture, Frame, Native) without replay.

    This restores only this named cold component; it is never an inventory
    replacement service for another Bus. Native.run() has no allocation ABI
    interception, so subsequent missing runtime services stop strictly.
    """
    saved=read(directory/'checkpoint.json');source=read(directory/'source.json')
    assert saved['lifecycle']=='FRESH_COLD_MUTEX_RESOURCE_POOL'
    abi=load_abi(artifact_root);bus=WorkerMemory(payload.read_bytes())
    bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']};bus.storage_admissions=[]
    for row in saved['ram_overlay']:bus.put(int(row['address'],16),bytes.fromhex(row['data']))
    frame=restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    arch=Architecture();engine=abi.Native(bus,arch,frame,directory/'map/map.so')
    return saved,bus,arch,frame,engine


class Architecture:
    def __init__(self):self.events=[];self.format_sites={}
    def operation(self,*args):raise KeyError(('missing architecture input',args))


def build_map(payload,artifacts,base_map,directory,windows):
    raw=payload.read_bytes();parsed=macho(raw);md=Cs(CS_ARCH_ARM64,0)
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for lo,hi in windows
        for i in md.disasm(read_va(raw,parsed['segments'],lo,hi-lo),lo)]
    source=inspect.getsource(builder.build)
    source=source.replace("previous = json.loads((base_directory / 'source-receipt.json').read_text())", "previous = {'functions': [], 'unresolved_direct_destinations': []}")
    source=source.replace("(base_directory / 'lifted.inc').read_text()", "''")
    source=source.replace("if instruction.mnemonic == 'prfm':", """if instruction.mnemonic == 'movi' and op in ('v0.2d, #0000000000000000','v1.2d, #0000000000000000'):
                register=int(op[1]);body=f'memset(s->q[{register}],0,16);break;'
            elif instruction.mnemonic == 'dup' and op == 'v0.2d, x8':
                body='memcpy(s->q[0],&s->x[8],8);memcpy(s->q[0]+8,&s->x[8],8);break;'
            elif instruction.mnemonic == 'prfm':""")
    bound={int(w[0],16):bytes.fromhex(w[1])for w in words}
    def read_code(raw,segments,address,size):return b''.join(bound[a]for a in range(address,address+size,4))
    namespace=dict(builder.__dict__,read_va=read_code,WINDOWS=windows)
    exec(compile(source,__file__+':existing-pure-builder','exec'),namespace)
    namespace['build'](payload,artifacts,base_map,directory)
    return bound,words,raw,parsed


def oracle(bus,arch,initial,ram,final,expected,accesses,services,trace_path):
    """Original UC words, explicit allocation/base-return ABI and serial CAS."""
    source=inspect.getsource(original_check)
    source=source.replace('    for pc, word in bus.code.items():',
        "    for service in service_returns:admit(service['entry'],4)\n    for pc, word in bus.code.items():")
    marker='        executed.append(pc)'
    replacement="""        if pc in service_entries:
            service=next(service_iterator)
            assert pc==service['entry'] and machine.reg_read(A.UC_ARM64_REG_X0)==service['request_x0']
            assert machine.reg_read(A.UC_ARM64_REG_X30)==service['return_pc']
            machine.reg_write(A.UC_ARM64_REG_X0,service['result'])
            machine.reg_write(A.UC_ARM64_REG_PC,service['return_pc'])
            return
        executed.append(pc)
        if pc in cas_words:
            word=cas_words[pc];width=8 if word>>30&1 else 4
            reg=lambda n:getattr(A,'UC_ARM64_REG_X'+str(n))
            base=word>>5&31;compare=word>>16&31;desired=word&31
            address=machine.reg_read(reg(base));mask=(1<<(8*width))-1
            expected=machine.reg_read(reg(compare))&mask;wanted=machine.reg_read(reg(desired))&mask
            bus.pc=pc;old=int.from_bytes(bus.read(address,width),'little')
            if old==expected:
                data=wanted.to_bytes(width,'little');bus.write(address,data);machine.mem_write(address,data)
            machine.reg_write(reg(compare),old);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            return"""
    assert marker in source;source=source.replace(marker,replacement)
    source=source.replace('count=100000)','count=3000000)')
    source=source.replace('    return dict(instructions=len(executed),',
        "    record_execution(executed)\n    return dict(tracked_entries={hex(pc):executed.count(pc)for pc in tracked},instructions=len(executed),")
    md=Cs(CS_ARCH_ARM64,0)
    cas={pc:int.from_bytes(word,'little')for pc,word in bus.code.items()
        if next(md.disasm(word,pc)).mnemonic=='cas'}
    def record_execution(pcs):
        with gzip.open(trace_path,'wt')as stream:stream.write('\n'.join(hex(pc)for pc in pcs)+'\n')
    namespace=dict(original_check.__globals__,service_returns=services,service_entries={s['entry']for s in services},
        service_iterator=iter(services),cas_words=cas,record_execution=record_execution,tracked=TRACK)
    exec(compile(source,__file__+':original-unicorn','exec'),namespace)
    result=namespace['original_check'](bus,arch,initial,ram,final,expected,accesses)
    result['architecture']='Unicorn original ordinary words; explicit serial CAS; no PAuth instructions'
    return result


class PoolComponent:
    def __init__(self,args):
        self.args=args;self.output=args.output;self.output.mkdir(parents=True,exist_ok=True)
        assert(self.output/'experiment.json').exists()
        self.code,self.words,self.raw,self.parsed=build_map(args.payload,args.artifact_root,args.base_map,self.output/'map',MAIN)
        assert self.parsed['uuid']==['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
        cold_section=next(s for s in image_sections(self.raw)if int(s['address'],16)<=0x508758<int(s['address'],16)+int(s['size'],16))
        assert int(cold_section['flags'],16)&255==1
        self.probe_code,_,_,_=build_map(args.payload,args.artifact_root,args.base_map,self.output/'native-map',PROBE)
        self.abi=load_abi(args.artifact_root);self.arch=Architecture();self.bus=WorkerMemory(self.raw)
        self.bus.code=self.code.copy();self.bus.storage_admissions=[]
        # Entirely fresh software allocation backing, not heap metadata or slots.
        self.bus.put(CFG,b'\xCC'*0x200);self.bus.put(ARENA,b'\xCC'*ARENA_SIZE);self.bus.put(STACK,b'\xCC'*0x10000)
        self.bus.put(0x508758,bytes(8)) # explicit cold S_ZEROFILL pool lifecycle
        self.bus.put(0xD9CE8,read_va(self.raw,self.parsed['segments'],0xD9CE8,8))
        self.allocations=[];self.cursor=ARENA;self.services=[];self.probed=set();self.stages=[]
        self.engine=self.abi.Native(self.bus,self.arch,self.frame(0),self.output/'map/map.so')
        write(self.output/'source.json',dict(words=self.words,code_reuse='existing pure builder/WorkerMemory only; no old RAM',
            config_prefix=dict(entry='1cb6c',boundary='1cbc8',scope='post-base constructor field producer; full configuration pending'),
            count_writer='1cb84 MOV400;1cb88 DUP;1cb98 STP ->cfg+d8',pool_global_writer='34880',
            lifecycle='FRESH_COLD_MUTEX_RESOURCE_POOL',raw_backing=dict(base=hex(ARENA),size=ARENA_SIZE,initial='CC'),
            cold_global=dict(address='508758',value=0,section=cold_section,source='target S_ZEROFILL; separate cold lifecycle'),
            cold_callback_registry=dict(address='508728',size=32,section=cold_section,
                source='S_ZEROFILL admission only after preserving missing330b0 Frame; target writes registry/callback/context globals'),
            base_ABI='323c4 return service, retaining native stop;343dc and347dc real wrappers execute',
            old_exhausted_bus_loaded=False,method_heap_installed=False,boot_method_heap_replacement_executed=False))

    def frame(self,pc):
        f=self.abi.Frame();f.x[:]=[0x100+j for j in range(31)];C.memset(C.addressof(f.q),0xA5,C.sizeof(f.q))
        f.pc=pc;f.sp=SP;f.x[30]=RETURN;return f

    def native_probe(self,entry,frame):
        tag=(entry,int(frame.x[0])if entry==0x940B4 else 0)
        if tag in self.probed:return
        self.probed.add(tag);name='native-'+hex(entry)[2:]+'-'+hex(int(frame.x[0]))[2:]
        probe=WorkerMemory(self.raw);probe.bytes=dict(self.bus.bytes);probe.code=self.probe_code.copy();probe.storage_admissions=[]
        f=self.abi.Frame.from_buffer_copy(bytes(frame));f.error=f.detail=0;arch=Architecture()
        engine=self.abi.Native(probe,arch,f,self.output/'native-map/map.so')
        initial,ram=frame_json(f),dict(probe.bytes);probe.accesses=[];stop=engine.run()
        assert f.error==1,(name,stop,frame_json(f),int(f.error))
        accesses=list(probe.accesses)
        write(self.output/(name+'-target.json.gz'),dict(initial_frame=initial,initial_ram=pack_overlay({},ram),
            frame=frame_json(f),error=int(f.error),detail=hex(f.detail),ram_overlay=pack_overlay({},probe.bytes),accesses=accesses))
        check=oracle(probe,arch,initial,ram,frame_json(f),dict(probe.bytes),accesses,[],self.output/(name+'-pcs.gz'))
        write(self.output/(name+'.json.gz'),dict(initial_frame=initial,frame=frame_json(f),error=int(f.error),detail=hex(f.detail),
            ram_overlay=pack_overlay({},probe.bytes),accesses=accesses,check=check,
            scope='separate strict snapshot of current fresh Bus; probe writes not returned to functional branch'))

    def service(self,frame):
        entry=int(frame.pc);request=int(frame.x[0]);self.native_probe(entry,frame)
        if entry==0x323C4:
            result=request;kind='FINITE_BASE_CONSTRUCTOR_RETURN_WITH_OPAQUE_BASE_FIELDS'
        else:
            result=(self.cursor+15)&~15;self.cursor=result+request
            assert self.cursor<=ARENA+ARENA_SIZE
            kind='FINITE_RAW_ALLOCATION_RETURN'
            self.allocations.append(dict(entry=entry,address=result,size=request))
        record=dict(entry=entry,request_x0=request,return_pc=int(frame.x[30]),result=result,kind=kind)
        self.services.append(record);frame.x[0]=result;frame.pc=frame.x[30];frame.error=frame.detail=0

    def stage(self,name,frame,boundary,expected_missing=None):
        path=self.output/(name+'.json.gz');service_start=len(self.services)
        if path.exists():
            saved=read(path);assert saved['initial_frame']==frame_json(frame)
            self.bus.bytes={int(r['address'],16)+j:v for r in saved['ram_overlay']for j,v in enumerate(bytes.fromhex(r['data']))}
            self.services.extend(saved['services']);self.allocations=saved['allocations'];self.cursor=saved['allocator_cursor']
            self.probed={tuple(v)for v in saved['probed']}
            f=restore_frame(self.abi,saved['frame'],saved.get('error',0),int(saved.get('detail','0'),16))
            saved['check']['architecture']='Unicorn original ordinary words; explicit serial CAS; no PAuth instructions'
            self.stages.append(saved['check']);return f
        initial,ram=frame_json(frame),dict(self.bus.bytes);self.bus.accesses=[]
        self.engine.frame=frame
        while True:
            frame.error=frame.detail=0;stop=self.engine.run(boundary)
            if not frame.error and frame.pc==boundary:break
            if expected_missing and (int(frame.error),int(frame.pc),int(frame.detail))==expected_missing:break
            if frame.error==2 and frame.pc in SERVICE_ENTRIES:self.service(frame);continue
            write(self.output/(name+'-unexpected-stop.json.gz'),dict(initial_frame=initial,initial_ram=pack_overlay({},ram),
                frame=frame_json(frame),error=int(frame.error),detail=hex(frame.detail),ram_overlay=pack_overlay({},self.bus.bytes),
                accesses=self.bus.accesses,services=self.services[service_start:],allocations=self.allocations,
                allocator_cursor=self.cursor,probed=list(self.probed)))
            raise RuntimeError((name,stop,frame_json(frame),int(frame.error),hex(frame.detail)))
        accesses=list(self.bus.accesses);services=self.services[service_start:]
        write(self.output/(name+'-target.json.gz'),dict(initial_frame=initial,initial_ram=pack_overlay({},ram),
            frame=frame_json(frame),error=int(frame.error),detail=hex(frame.detail),ram_overlay=pack_overlay({},self.bus.bytes),accesses=accesses,services=services,
            allocations=self.allocations,allocator_cursor=self.cursor,probed=list(self.probed)))
        check=oracle(self.bus,self.arch,initial,ram,frame_json(frame),dict(self.bus.bytes),accesses,services,self.output/(name+'-pcs.gz'))
        check.update(name=name,status='PASS_STRICT_MISSING_MEMORY'if expected_missing else'PASS',stop=hex(frame.pc))
        write(path,dict(initial_frame=initial,frame=frame_json(frame),error=int(frame.error),detail=hex(frame.detail),ram_overlay=pack_overlay({},self.bus.bytes),
            accesses=accesses,services=services,allocations=self.allocations,allocator_cursor=self.cursor,probed=list(self.probed),check=check))
        self.stages.append(check);return frame


def run(args):
    component=PoolComponent(args);bus=component.bus;out=args.output
    cfg=component.frame(0x1CB6C);cfg.x[0]=CFG;cfg.x[22]=0
    cfg=component.stage('actual-config-count-and-cold-lazy-fields',cfg,0x1CBC8)
    assert value(bus,CFG+0xD8)==1024 and value(bus,CFG+0x68)==0
    caller=component.frame(0x1DEDC);caller.x[0]=CFG
    inventory=component.stage('complete-cold-pool-and-actual-publication',caller,0x1DF18)
    pool=value(bus,CFG+0x68);queue=value(bus,pool+0x50);cells=value(bus,queue+0x18)
    assert value(bus,0x508758)==pool and value(bus,pool)==0xD5008 and value(bus,pool+0x40)==1024
    assert value(bus,queue,4)==1025 and value(bus,queue+8)==8
    constructed_snapshot=pack_overlay({},bus.bytes)
    done=component.stage('actual-lazy-caller-two-allocations',inventory,0x33098)
    ids=[a['address']for a in component.allocations if a['entry']==0x93AC8]
    assert len(ids)==len(set(ids))==1024 and all(a['size']==24 for a in component.allocations if a['entry']==0x93AC8)
    assert value(bus,CFG+0x40)==ids[0]and value(bus,CFG+0x48)==ids[1]
    assert all(bytes(bus.bytes[a+j]for j in range(24))==bytes(24)for a in ids)
    assert value(bus,pool+0x4C,4)==2
    so=out/'resource_pool.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    model=C.CDLL(str(so.resolve())).resource_pool_model
    model.argtypes=[C.c_uint32,C.POINTER(C.c_uint64),C.c_uint32,C.c_void_p,C.POINTER(C.c_uint32),C.POINTER(C.c_uint32)]
    id_array=(C.c_uint64*len(ids))(*ids)
    def model_check(memory,removed):
        expected=(C.c_ubyte*(1025*9))();r=C.c_uint32();w=C.c_uint32()
        model(1024,id_array,removed,expected,C.byref(r),C.byref(w))
        assert bytes(memory[cells+j]for j in range(1025*9))==bytes(expected)
        assert int.from_bytes(bytes(memory[queue+0x10+j]for j in range(4)),'little')==r.value
        assert int.from_bytes(bytes(memory[queue+0x14+j]for j in range(4)),'little')==w.value
        assert sum(memory[cells+i*9]for i in range(1025))==1024-removed
        return dict(reader=r.value,writer=w.value,available=1024-removed,allocated=removed,total=1024)
    before={int(row['address'],16)+j:v for row in constructed_snapshot for j,v in enumerate(bytes.fromhex(row['data']))}
    initial_count=model_check(before,0);final_count=model_check(bus.bytes,2)
    # Preserve the unadmitted native callback-registry read before declaring a
    # separate cold S_ZEROFILL component lifecycle, then finish the real caller.
    done=component.stage('actual-lazy-tail-native-callback-registry-stop',done,RETURN,
        expected_missing=(1,0x330B0,0x508728))
    assert not any(0x508728+j in bus.bytes for j in range(8))
    bus.put(0x508728,bytes(32))
    done=component.stage('actual-lazy-caller-cold-callback-registry-and-return',done,RETURN)
    callback_registry=value(bus,0x508728)
    assert value(bus,callback_registry)==0xD4EB8
    assert value(bus,callback_registry+8,4)==0
    assert bytes(bus.bytes[callback_registry+0x10+j]for j in range(32))==bytes(32)
    assert [value(bus,0x508730+i*8)for i in range(3)]==[0x1E190,0x1E1C8,ids[1]]
    assert done.sp==SP and done.x[30]==RETURN
    assert model_check(bus.bytes,2)==final_count
    tracked=collections.Counter()
    for stage in component.stages:tracked.update(stage['tracked_entries'])
    assert tracked['0x34850']==tracked['0xa5614']==tracked['0x935b4']==1024
    assert tracked['0x34880']==tracked['0x1df00']==tracked['0x1df18']==tracked['0x1df28']==1
    result=dict(status='PASS_FRESH_COLD_RESOURCE_POOL_1024',new_original_instructions=sum(s['instructions']for s in component.stages),
        configuration=hex(CFG),configuration_count=1024,pool=hex(pool),queue=hex(queue),cells=hex(cells),queue_capacity=1025,
        cell_stride=9,buffer_allocation=9225,inventory=initial_count,after_two_actual_allocations=final_count,
        actual_config_mutexes=[hex(value(bus,CFG+off))for off in (0x40,0x48)],all_1024_mutexes_target_initialized=True,
        callback_registry=hex(callback_registry),callback_registry_vptr='0xd4eb8',
        actual_callback_globals=dict(lock='0x1e190',unlock='0x1e1c8',context=hex(ids[1])),
        cold_callback_registry_ABI='S_ZEROFILL508728..508747 after retaining native330b0 read Frame',
        allocation_count=len(component.allocations),raw_allocation_bytes=sum(a['size']for a in component.allocations),
        native_heap_supplied=False,old_live_bus_loaded=False,old_exhausted_pool_modified=False,independent_C_model=True,
        caller_return=hex(done.pc),caller_complete=True,next='native cfg/base/heap lifecycle; connect consumers on this new Bus',
        target_entry_counts=dict(tracked),stages=component.stages)
    probes=[]
    for path in sorted(out.glob('native-*.json.gz')):
        if '-target' in path.name:continue
        saved=read(path)
        probes.append(dict(file=path.name,pc=saved['frame']['pc'],detail=saved['detail'],instructions=saved['check']['instructions']))
    result.update(native_probes=probes,new_native_probe_instructions=sum(p['instructions']for p in probes))
    result['total_checked_original_instructions']=result['new_original_instructions']+result['new_native_probe_instructions']
    write(out/'services.json',component.services);write(out/'checks.json',result)
    write(out/'checkpoint.json',dict(schema=1,lifecycle='FRESH_COLD_MUTEX_RESOURCE_POOL',frame=frame_json(done),
        frame_error=int(done.error),frame_detail=hex(done.detail),ram_overlay=pack_overlay({},bus.bytes),
        code_map='map',source='source.json',services='services.json',allocations=component.allocations,
        original_native_base_and_allocator_stops='native-*.json.gz',check=result,
        native_callback_registry_stop='actual-lazy-tail-native-callback-registry-stop.json.gz',
        allowed_continuation='this new cold Bus only; no replacement of propagated failure in old live Bus'))
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--base-map',type=Path,default=Path('../../ane-target-task/dma-map'))
    p.add_argument('--output',type=Path,default=Path('../../ane-resource-pool'))
    run(p.parse_args())
