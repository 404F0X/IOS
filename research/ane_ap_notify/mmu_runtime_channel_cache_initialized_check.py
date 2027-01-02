"""Ordered cache -> alignment -> pools -> callbacks -> actual host consumer."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ,UC_HOOK_MEM_READ_UNMAPPED,UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn import arm64_const as A
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_timer_check import pack,unpack,frame,REGS
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_environment_check import Invoke
from mmu_runtime_gpio_io_check import LeafBus,Missing,DEVICE
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_channel_cache_state_check import Result as CacheResult,Architecture as CacheArchitecture
from mmu_runtime_channel_initialized_check import PublishedInitializedResult,original_suffix

class Result(C.Structure):
    _fields_=[('cache',CacheResult),('maintenance',CacheResult),('initialized',PublishedInitializedResult)]+[
        (n,U)for n in 'value stop missing width daif reads writes actions maintenance_calls'.split()]+[
        (n,C.c_uint)for n in 'status returned cache_completed initialized_entered'.split()]

class Architecture(CacheArchitecture):
    def __init__(self,data,instructions,code):
        super().__init__(data,instructions,code);self.daif=data['daif']
        state=data.get('initial_cache_architecture',{})
        self.selected=state.get('selected');self.values=copy.deepcopy(state.get('values',{}))
    def operation(self,kind,pc,operand):
        if kind==8 and operand==0xd53b4228:value=self.daif
        elif kind==1:self.daif|=operand<<6;value=0
        elif kind==2:self.daif&=~(operand<<6);value=0
        else:return super().operation(kind,pc,operand)
        self.events.append([kind,pc,operand,value]);return value

def original(code,ins,data):
    bus=LeafBus(data['ram'],data['port']);arch=Architecture(data,ins,code)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    for p in {a&~0xfff for a in bus.memory}|{a&~0xfff for a in code}|{DEVICE&~0xfff,data['return_pc']&~0xfff}:uc.mem_map(p,0x1000)
    for pc,word in code.items():uc.mem_write(pc,word)
    for row in data['ram']:uc.mem_write(number(row['address']),bytes.fromhex(row['data']))
    for reg,value in zip(REGS,data['registers'],strict=True):uc.reg_write(reg,value)
    for j,value in enumerate(data['q']):uc.reg_write(getattr(A,'UC_ARM64_REG_Q'+str(j)),number(value))
    uc.reg_write(A.UC_ARM64_REG_SP,data['sp']);uc.reg_write(A.UC_ARM64_REG_PC,data['entry']);uc.reg_write(A.UC_ARM64_REG_NZCV,data['nzcv'])
    initial=frame(uc);trace=[];status=missing=width=0;strict=None;atomic_store=True;uncommitted=0
    def scratch(machine,access,address,width,value,_):
        for p in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if not any(a<=p<=b for a,b,_ in machine.mem_regions()):machine.mem_map(p,0x1000)
        return True
    def memory(machine,access,address,width,value,_):
        nonlocal uncommitted
        pc=machine.reg_read(A.UC_ARM64_REG_PC)
        if access==UC_MEM_READ:machine.mem_write(address,bus.read(pc,address,width))
        else:
            if ins[pc][0]=='cas'and not atomic_store:uncommitted+=1;return
            if width==16:
                reg=ins[pc][1].split(',')[0];assert reg.startswith('q'),(hex(pc),ins[pc])
                value=machine.reg_read(getattr(A,'UC_ARM64_REG_Q'+reg[1:]))
            bus.write(pc,address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED,scratch)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    for _ in range(50000):
        pc=uc.reg_read(A.UC_ARM64_REG_PC)
        if pc==data['return_pc']:break
        before=frame(uc)
        if pc not in code:status=4;missing=pc;strict=before;break
        mnemonic,operands=ins[pc]
        if mnemonic in('mrs','msr','dsb','dmb','isb','dc'):
            if mnemonic=='msr'and operands.startswith(('daifset,','daifclr,')):
                kind=1 if operands.startswith('daifset')else 2;operand=int(operands.split('#')[1],0)
            else:
                kind={'mrs':8,'msr':9,'dsb':3,'isb':4,'dc':11,'dmb':12}[mnemonic]
                operand=int.from_bytes(code[pc],'little')if kind==8 else uc.reg_read(REGS[int(operands.rsplit('x',1)[1])])if kind in(9,11)else 0
            try:value=arch.operation(kind,pc,operand)
            except KeyError:status=3;missing=operand;strict=before;arch.strict.append([kind,pc,operand]);break
            if kind==8:uc.reg_write(REGS[int(operands.split(',')[0][1:])],value)
            uc.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if mnemonic=='cas':
                expected=operands.split(',')[0].strip();base=operands.split('[')[1].split(']')[0].strip()
                n=4 if expected.startswith('w')else 8;address=uc.reg_read(REGS[int(base[1:])])
                atomic_store=(uc.reg_read(REGS[int(expected[1:])])&((1<<(8*n))-1))==int.from_bytes(uc.mem_read(address,n),'little')
            try:uc.emu_start(pc,data['return_pc'],count=1)
            except Missing as e:
                access,_,missing,width=e.detail;status=1 if access=='read'else 2;strict=before;break
        trace.append([pc,code[pc].hex()])
    else:raise RuntimeError('new affected suffix finite budget')
    final=strict or frame(uc)
    return dict(status=status,stop=number(final['pc']),missing=missing,width=width,returned=not status,value=number(final['x'][0]),
        initial_frame=initial,frame=final,initial_ram=data['ram'],ram_overlay=pack(bus.memory),accesses=bus.accesses,
        strict=bus.strict,architecture=arch.state(),actions=arch.events,architecture_strict=arch.strict,initial_device_io=data['port'],device_io=bus.port,
        initial_daif=data['daif'],daif=arch.daif,trace=trace,instructions_retired=len(trace),uncommitted_failed_CAS_hooks=uncommitted,
        target_saved_before_C=True,native_hardware_inputs=0,old_ancestor_reexecution=0)

def prepare(a):
    a.output.mkdir(exist_ok=True,parents=True);assert(a.output/'experiment.json').exists()
    source_path=a.output/'source.json';input_path=a.output/'input.json.gz'
    parent_input=load(a.parent/'composition-input.json.gz')
    cache_input=load(a.cache/'produced-range-missing-DC-input.json.gz');cached=load(a.cache/'produced-range-missing-DC-target.json.gz')
    pool=load(a.pools/'producer-target-complete.json.gz');callback=load(a.callbacks/'actual-caller-publishes-table-target.json.gz')
    host=[load(a.initialized/'actual-host-to-11898.json.gz'),load(a.lifecycle/'target.json.gz')]
    paths=[a.parent/'composition-source.json',a.cache/'source.json'];words={}
    for path in paths:
        for row in load(path)['words']:
            if row[0]in words:assert words[row[0]][1]==row[1]
            words[row[0]]=row
    code={p:bytes.fromhex(w)for p,w,_,_ in words.values()};ins={p:(m,o)for p,_,m,o in words.values()}
    if not source_path.exists():save(source_path,dict(words=sorted(words.values()),sources=[str(p)for p in paths],
        explicit_ABI_order=['cache94AC0','alignment2B86C','all-pools1DC84','callbacks7314','host7478'],
        old_no_backing_target=str(a.initialized/'published/composition-target.json.gz'),first_record_storage=parent_input['buffer_prefix_fixture']))
    if not input_path.exists():
        initial=unpack(parent_input['ram']);extra=unpack(cache_input['ram'])
        # Add only missing declared cache table/constant/loader bytes. Existing
        # cold alignment source8 is retained until the real writer overwrites it.
        added={p:v for p,v in extra.items()if p not in initial}
        assert all((0xd9d68<=p<0xd9dc4)or(0xb4120<=p<0xb4138)or(0x950bc<=p<0x950cc)or(0xda91b<=p<0xda923)for p in added)
        initial.update(added);data=copy.deepcopy(parent_input);data.update(ram=pack(initial),architecture=cache_input['architecture'])
        data['origin']='new ordered cache producer before real alignment -> pools -> callbacks -> host; only initial ABI inputs, no completed target RAM'
        data['cache_declared_storage']=dict(added_bytes=len(added),loader_override=0,register_profile=cache_input['software_cache_profile'],
            existing_alignment_file8_preserved_until_real_writer=True,payload_backing_added=0)
        compressed(input_path,data)
    data=load(input_path);shadow=unpack(data['ram']);arch=Architecture(data,ins,code);proofs=[];stages=[]
    device=LeafBus([],data['port'])
    def project(t,label):
        reads=writes=device_records=0
        for kind,pc,address,width,content in t['accesses']:
            raw=bytes.fromhex(content)
            if address&~0xfff==DEVICE&~0xfff:
                if kind=='r':assert device.read(pc,address,width)==raw,(label,'changed finite Device observation',hex(pc))
                else:device.write(pc,address,raw)
                device_records+=1;continue
            if kind=='r':
                actual=bytes(shadow[p]for p in range(address,address+width));assert actual==raw,(label,'changed successful read',hex(pc),hex(address),actual.hex(),raw.hex())
                reads+=1
            else:
                assert all(p in shadow for p in range(address,address+width)),(label,'write storage missing',hex(address))
                shadow.update(enumerate(raw,address));writes+=1
        for kind,pc,operand,value in t['actions']:assert arch.operation(kind,pc,operand)==value,(label,'architecture changed',hex(pc))
        proofs.append(dict(stage=label,successful_reads=reads,committed_writes=writes,finite_Device_records=device_records,all_reads_including_stack_identical=True,original_words_reexecuted=0))
        stages.append(t)
    cache_stage=cached['stages'][0]
    cache_target=dict(cached,frame=cache_stage['frame'],stop=0x94c24,status=0,missing=0,width=0,returned=True,
        accesses=cached['accesses'][:cache_stage['access_count']],trace=cached['trace'][:cache_stage['instructions']],
        actions=cached['actions'][:6],instructions_retired=cache_stage['instructions'],strict=[],architecture_strict=[])
    project(cache_target,'cache197')
    alignment_input=load(a.alignment/'cold-file-publisher-input.json.gz');alignment_input.update(ram=pack(shadow),port=data['port'],daif=data['daif'])
    alignment_path=a.output/'actual-alignment64.json.gz'
    if not alignment_path.exists():
        compressed(a.output/'alignment64-input.json.gz',alignment_input)
        compressed(alignment_path,original_suffix(code,ins,alignment_input))
    alignment=load(alignment_path);assert alignment['returned']and alignment['value']==64
    project(alignment,'new-alignment64-12')
    assert int.from_bytes(bytes(shadow[0x508710+j]for j in range(8)),'little')==64
    project(pool,'reused-all-pools44574');project(callback,'reused-callbacks30')
    for i,t in enumerate(host):project(t,'reused-host-prefix'+str(i))
    assert host[-1]['stop']==0x11be8
    proof_path=a.output/'prefix-input-independence.json'
    if not proof_path.exists():save(proof_path,dict(status='PROVEN_ALL_SUCCESSFUL_READS_IDENTICAL',stages=proofs,
        stack_reads_included=True,Device_preserved='all inherited Device observations/writes validated in order against original initial finite plan',
        reuse='apply only recorded writes after matching every successful read; never install a target RAM snapshot',
        first_affected_read=dict(pc='11BE8',address='508710',old=8,new=64)))
    f=host[-1]['frame'];resume=dict(entry=number(f['pc']),registers=[number(x)for x in f['x']],sp=number(f['sp']),q=f['q'],nzcv=number(f['nzcv']),
        ram=pack(shadow),port=device.port,daif=arch.daif,return_pc=data['consumer']['return_pc'],architecture=data['architecture'],initial_cache_architecture=arch.state(),
        origin='literal11BE8 before-Frame after byte-exact cached-prefix read proof; new alignment64 now consumed')
    suffix_path=a.output/'actual-affected-suffix.json.gz'
    if not suffix_path.exists():
        compressed(a.output/'affected-suffix-input.json.gz',resume);compressed(suffix_path,original(code,ins,resume))
    suffix=load(suffix_path);stages.append(suffix)
    target_path=a.output/'target-ordered-frame.json.gz'
    if not target_path.exists():
        merged=dict(suffix,initial_frame=cache_target['initial_frame'],initial_ram=data['ram'],initial_device_io=data['port'],initial_daif=data['daif'],
            trace=[r for s in stages for r in s['trace']],accesses=[r for s in stages for r in s['accesses']],
            actions=[r for s in stages for r in s['actions']],instructions_retired=sum(s['instructions_retired']for s in stages),
            explicit_software_ABIs=['cache','alignment','all-pools','callbacks','host'],new_raw_words=alignment['instructions_retired']+suffix['instructions_retired'],
            reused_original_words=sum(s['instructions_retired']for s in stages)-alignment['instructions_retired']-suffix['instructions_retired'],
            prefix_proof=proof_path.name,final_cache_architecture=suffix['architecture'],
            stage_initial_frames=dict(cache=cache_target['initial_frame'],alignment=alignment['initial_frame'],
                all_pools=pool['initial_frame'],callbacks=callback['initial_frame'],host=host[0]['initial_frame']),
            metadata_correction='ordered initial Frame is the cache entry, with separate declared ABI incoming Frames; original target.json.gz retained')
        compressed(target_path,merged)
    return data,load(target_path),code,ins

def reference(lib,data,code,ins):
    memory=LeafBus(data['ram'],data['port']);arch=Architecture(data,ins,code);errors=[];invokes=[]
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:out[0]=arch.operation(kind,pc,operand);return 1
        except KeyError:arch.strict.append([kind,pc,operand]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target;out.contents.missing=call.contents.target;out.contents.daif=arch.daif;return 0
    bus=Bus(None,read,read,write,action);r=Result();consumer=data['consumer']
    status=lib.runtime_channel_cache_initialized_reference(C.byref(bus),data['environment'],(U*8)(*data['callback_registers']),consumer['entry'],
        (U*31)(*consumer['registers']),consumer['sp'],consumer['return_pc'],data['daif'],1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,invokes=invokes,ram_overlay=pack(memory.memory),
        accesses=memory.accesses,strict=memory.strict,actions=arch.events,architecture_strict=arch.strict,architecture=arch.state(),device_io=memory.port,daif=arch.daif)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key,path in [('output','../../ane-channel-cache-initialized'),('parent','../../ane-channel-initialized/published-buffer-prefix'),
        ('cache','../../ane-channel-cache-state'),('pools','../../ane-channel-pool-bootstrap/all-pools'),('callbacks','../../ane-channel-callbacks'),
        ('initialized','../../ane-channel-initialized'),('alignment','../../ane-channel-alignment'),('lifecycle','../../ane-channel-object-lifecycle')]:p.add_argument('--'+key,type=Path,default=Path(path))
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    data,target,code,ins=prepare(a)
    if a.targets_only:print(dict(stop=hex(target['stop']),missing=hex(target['missing']),new_raw_words=target['new_raw_words']));return
    cache=a.output/'C.json.gz'
    if not cache.exists():
        assert not a.cached_reference
        d=Path(__file__).parent;units=['mmu_runtime_channel_cache_initialized','mmu_runtime_channel_cache_state','mmu_runtime_channel_initialized',
            'mmu_runtime_channel_pool_bootstrap','mmu_runtime_channel_connected','mmu_runtime_channel_handshake','mmu_runtime_channel_ipc',
            'mmu_runtime_channel_objects','mmu_runtime_memory','mmu_runtime_memory_release','mmu_runtime_environment_pools','mmu_runtime_object_registry',
            'mmu_runtime_environment_hooks','mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_gpio_io','mmu_runtime_channel_alignment','mmu_runtime_channel_callbacks']
        library=a.output/'reference.so';built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(d/(u+'.c'))for u in units]+['-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_cache_initialized_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        compressed(cache,reference(lib,data,code,ins))
    c=load(cache);r=c['result'];assert not c['errors'],c['errors']
    assert(r['status'],r['stop'],r['missing'],r['width'])==(target['status'],target['stop'],target['missing'],target['width']),(r,target['status'],hex(target['stop']),hex(target['missing']))
    actual,wanted=beats(ipc.nonstack(c['accesses'])),beats(ipc.nonstack(target['accesses']))
    if actual!=wanted:
        i=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
        save(a.output/'access-difference.json',dict(index=i,actual=actual[max(0,i-3):i+7],expected=wanted[max(0,i-3):i+7],counts=[len(actual),len(wanted)]));raise AssertionError(('ordered access',i,len(actual),len(wanted)))
    assert ipc.nonstack_ram(c['ram_overlay'])==ipc.nonstack_ram(target['ram_overlay']),'complete nonstack RAM'
    for key in ['strict','actions','architecture_strict','device_io','daif']:assert c[key]==target[key],(key,c[key],target[key])
    assert c['architecture']==target['final_cache_architecture'],'cache banks/profile'
    assert r['cache_completed']==r['initialized_entered']==1 and r['initialized']['alignment']['value']==64
    assert r['initialized']['producer_completed']==r['initialized']['callbacks_completed']==r['initialized']['consumer_entered']==1
    checks=dict(status='PASS_ORDERED_CACHE_ALIGNMENT_POOLS_HOST',target='target-ordered-frame.json.gz',new_raw_words=target['new_raw_words'],retained_original_words=target['instructions_retired'],
        old_unchanged_raw_executed=0,ordered_nonstack_beats=len(actual),complete_nonstack_RAM_bytes=len(ipc.nonstack_ram(c['ram_overlay'])),
        cache_guard=r['cache']['guard'],cache_capacity=r['cache']['threshold'],alignment=r['initialized']['alignment']['value'],
        architecture_actions=len(c['actions']),maintenance_calls=r['maintenance_calls'],strict_stop=hex(r['stop']),missing=hex(r['missing']),
        payload_backing_added=0,native_register_observations=0,stages='explicit software function ABIs on one initial Bus, C executes every producer',
        comparison='all ordered nonstack accesses/RAM/Device/DAIF/architecture and precise stop; function ABI rather than full C CPU state')
    save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
