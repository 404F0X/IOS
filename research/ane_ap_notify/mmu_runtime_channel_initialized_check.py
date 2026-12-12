"""New raw host consumer on the completed ordered pool-producer Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Invoke
from mmu_runtime_gpio_io_check import LeafBus,Missing
from mmu_runtime_channel_pool_bootstrap_check import AllResult
from mmu_runtime_channel_connected_check import Result as ConnectedResult
from unicorn import UC_HOOK_MEM_READ_UNMAPPED,UC_HOOK_MEM_WRITE_UNMAPPED

WINDOWS=((0x6f80,0x7234),(0x79e8,0x7a54))

def original_suffix(code,instructions,data):
    """Map emulator scratch pages; only the strict Bus admits actual bytes.

    Unlike the earlier finite harness, new pointer-bearing suffixes can
    touch a page with no supplied Bus bytes. Let its normal read/write hook
    report that exact missing access, rather than losing the Frame to a
    Unicorn unmapped-page exception. No scratch contents become Bus data.
    """
    constructor=ipc.Uc
    def create(*args,**kwargs):
        uc=constructor(*args,**kwargs)
        def scratch(machine,access,address,width,value,opaque):
            del access,value,opaque
            for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
                if not any(start<=page<=end for start,end,_ in machine.mem_regions()):machine.mem_map(page,0x1000)
            return True
        configure=uc.ctl_set_cpu_model
        def after_model(model):
            result=configure(model)
            uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED,scratch)
            return result
        uc.ctl_set_cpu_model=after_model
        return uc
    ipc.Uc=create
    try:return ipc.original(code,instructions,data)
    finally:ipc.Uc=constructor

class InitializedResult(C.Structure):
    _fields_=[('producer',AllResult),('consumer',ConnectedResult)]+[(n,U)for n in
        'value stop missing width daif reads writes actions'.split()]+[
            (n,C.c_uint)for n in 'status returned producer_completed consumer_entered'.split()]
class AlignmentResult(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes'.split()]+[
        (n,C.c_uint)for n in 'status returned'.split()]
class AlignedInitializedResult(C.Structure):
    _fields_=[('alignment',AlignmentResult),('initialized',InitializedResult)]+[(n,U)for n in
        'value stop missing width daif reads writes actions'.split()]+[
            (n,C.c_uint)for n in 'status returned alignment_completed initialized_entered'.split()]
class CallbacksResult(C.Structure):
    _fields_=[('arguments',U*8)]+[(n,U)for n in 'value stop missing width writes'.split()]+[
        (n,C.c_uint)for n in 'status returned'.split()]
class PublishedInitializedResult(C.Structure):
    _fields_=[('alignment',AlignmentResult),('producer',AllResult),('callbacks',CallbacksResult),
        ('consumer',ConnectedResult)]+[(n,U)for n in 'value stop missing width daif reads writes actions'.split()]+[
        (n,C.c_uint)for n in 'status returned alignment_completed producer_completed callbacks_completed consumer_entered'.split()]

def composition_reference(lib,data,aligned=False,published=False):
    bus=LeafBus(data['ram'],data['port']);errors=[];invokes=[];actions=[];daif=data['daif']
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(bus.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:bus.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        nonlocal daif
        if kind==8 and operand==0xd53b4228:out[0]=daif
        elif kind==1:daif|=operand<<6;out[0]=0
        elif kind==2:daif&=~(operand<<6);out[0]=0
        else:errors.append(('undeclared architecture input',kind,pc,operand));return 0
        actions.append([kind,pc,operand,out[0]]);return 1
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.missing=call.contents.target;return 0
    callbacks=Bus(None,read,read,write,action);c=data['consumer']
    if published:
        r=PublishedInitializedResult();fn=lib.runtime_channel_published_initialized_reference
        status=fn(C.byref(callbacks),data['environment'],(U*8)(*data['callback_registers']),c['entry'],
            (U*31)(*c['registers']),c['sp'],c['return_pc'],data['daif'],1,invoke,None,C.byref(r))
    else:
        r=AlignedInitializedResult()if aligned else InitializedResult()
        fn=lib.runtime_channel_aligned_initialized_reference if aligned else lib.runtime_channel_initialized_reference
        status=fn(C.byref(callbacks),data['environment'],c['entry'],
            (U*31)(*c['registers']),c['sp'],c['return_pc'],data['daif'],1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,invokes=invokes,
        accesses=bus.accesses,strict=bus.strict,ram_overlay=pack(bus.memory),device_io=bus.port,actions=actions,daif=daif)

def prepare_aligned(a):
    """Transport saved retired words only after a byte-exact input proof.

    This is a normal-memory replay of observations for a dependency proof,
    not execution or a C input. The C still starts with pre-writer RAM.
    """
    a.output.mkdir(parents=True,exist_ok=True)
    prefix=load(a.initialized_base/'composition-target.json.gz')
    old_input=load(a.producer/'producer-input.json.gz')
    writer_input=load(a.alignment/'cold-file-publisher-input.json.gz')
    writer=load(a.alignment/'cold-file-publisher-target.json.gz')
    next_pool=load(a.alignment/'all-pools-input-after-alignment.json.gz')
    original_composition=load(a.initialized_base/'composition-input.json.gz')
    input_path=a.output/'composition-input.json.gz';source_path=a.output/'composition-source.json'
    if not input_path.exists():
        assert writer['returned']and writer['stop']==0x2b878 and writer['instructions_retired']==12
        assert writer['device_io']==prefix['initial_device_io']and writer['daif']==prefix['initial_daif']
        assert not writer['actions']
        for key in ['entry','registers','sp','q','nzcv','daif','port']:
            assert old_input.get(key)==next_pool.get(key),('pool incoming software CPU/bank changed',key)
        assert unpack(next_pool['ram'])==unpack(writer['ram_overlay'])
        initial=unpack(prefix['initial_ram']);transported=unpack(next_pool['ram'])
        changed={p for p in initial.keys()|transported.keys()if initial.get(p)!=transported.get(p)}
        allowed=set(range(0xd9d7c,0xd9d80))|set(range(0x508710,0x508718))|set(range(writer_input['sp']-16,writer_input['sp']))
        assert changed<=allowed,('unexpected changed input bytes',sorted(changed-allowed))
        touches={};read_records=write_records=0
        for kind,pc,address,width,content in prefix['accesses']:
            if address&~0xfff==ipc.DEVICE&~0xfff:continue
            expected=bytes.fromhex(content);assert len(expected)==width
            for p in range(address,address+width):
                if p in changed and p not in touches:touches[p]=dict(kind=kind,pc=hex(pc),address=hex(address),width=width)
            if kind=='r':
                observed=bytes(transported[p]for p in range(address,address+width))
                assert observed==expected,('saved-prefix read depends on writer change',hex(pc),hex(address),expected.hex(),observed.hex())
                read_records+=1
            else:
                assert kind=='w';transported.update(enumerate(expected,address));write_records+=1
        for p in changed:
            if ipc.STACK<=p<ipc.STACK+0x2000:assert touches[p]['kind']=='w',('alignment spill read before overwrite',hex(p),touches[p])
            else:assert p not in touches,('new alignment global touched before old strict point',hex(p),touches[p])
        save(a.output/'prefix-input-independence.json',dict(
            status='PROVEN_RETIRED_PREFIX_INPUTS_IDENTICAL',normal_read_records=read_records,normal_write_records=write_records,
            prefix_retired_words=prefix['instructions_retired'],pool_incoming_CPU_preserved=True,Device_and_DAIF_preserved=True,
            added_nonstack_input_bytes=[hex(p)for p in sorted(changed)if not ipc.STACK<=p<ipc.STACK+0x2000],
            changed_private_spill_bytes=[dict(address=hex(p),first_access=touches[p])for p in sorted(changed)if ipc.STACK<=p<ipc.STACK+0x2000],
            argument='identical incoming pool CPU/code/bank; every saved successful read sees exactly its recorded bytes, including all private stack reads; each changed spill byte is overwritten before first read; writer globals are untouched until the unretired11BE8 instruction',
            target_effect_replay_as_C_input=False))
        base=dict(original_composition,ram=writer_input['ram'],port=writer_input['port'],daif=writer_input['daif'],
            origin='new pre-alignment-writer Bus; C executes actual writer then all pools then host; original ABI CPU handoffs remain explicit')
        compressed(input_path,base)
        # The original missing11BE8 load retired no instruction. Its saved
        # before-Frame remains valid under the proved identical prefix.
        f=prefix['frame'];resume=dict(entry=number(f['pc']),return_pc=base['consumer']['return_pc'],
            registers=[number(v)for v in f['x']],sp=number(f['sp']),q=f['q'],nzcv=number(f['nzcv']),
            ram=pack(transported),port=prefix['device_io'],daif=prefix['daif'],
            origin='proved transported retired prefix; actual next instruction11BE8 has not executed on the new alignment input')
        compressed(a.output/'aligned-11be8-input.json.gz',resume)
        paths=[a.initialized_base/'composition-source.json',a.alignment/'source.json',a.lifecycle/'source.json'];words={}
        for path in paths:
            for row in load(path)['words']:
                if row[0]in words:assert words[row[0]][1]==row[1]
                words[row[0]]=row
        save(source_path,dict(words=sorted(words.values()),original_sources=[str(p)for p in paths],
            original_alignment_target=str(a.alignment/'cold-file-publisher-target.json.gz'),
            reused_retired_prefix=str(a.initialized_base/'composition-target.json.gz'),
            proof='prefix-input-independence.json',software_ABI_stages=['2B86C alignment publication','1DC84 all pools','7478 host'],
            producer_native=False,prefix_raw_words_reexecuted=0))
        save(a.output/'composition-experiment.json',dict(
            hypothesis='actual alignment publication before pool construction enables the real11BE8 row-buffer consumer',
            expected='cached retired prefix remains input-identical; only new raw suffix is executed before whole new C composition',
            C_initial_RAM='cold4-byteD9D7C plus rawCC508710 destination before writer; no ready value or target heap state supplied',
            private_spill_proof='all16 actual writer spill bytes included in first-touch/write-before-read proof',
            native_main_independent='88F4',old_C_replayed=0))
    suffix_path=a.output/'actual-after-alignment-11be8.json.gz';source=load(source_path)
    if not suffix_path.exists():
        code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
        compressed(suffix_path,original_suffix(code,ins,load(a.output/'aligned-11be8-input.json.gz')))
    tail=load(suffix_path);target_path=a.output/'composition-target.json.gz'
    if not target_path.exists():
        merged=dict(tail,initial_frame=writer['initial_frame'],initial_ram=writer['initial_ram'],
            initial_device_io=writer['initial_device_io'],initial_daif=writer['initial_daif'],
            trace=writer['trace']+prefix['trace']+tail['trace'],accesses=writer['accesses']+prefix['accesses']+tail['accesses'],
            actions=writer['actions']+prefix['actions']+tail['actions'],
            instructions_retired=writer['instructions_retired']+prefix['instructions_retired']+tail['instructions_retired'],
            uncommitted_failed_CAS_hooks=sum(t['uncommitted_failed_CAS_hooks']for t in [writer,prefix,tail]),
            software_CPU_handoffs='alignment fragment -> original declared pool CPU -> original declared host CPU',
            reused_prefix_proof='prefix-input-independence.json')
        compressed(target_path,merged)
        source.update(original_stage_counts=[writer['instructions_retired'],prefix['instructions_retired'],tail['instructions_retired']],
            new_raw_suffix_words=tail['instructions_retired']);save(source_path,source)
    report=dict(status='SAVED_ALIGNED_SUFFIX',new_suffix_words=tail['instructions_retired'],stop=hex(tail['stop']),
        missing=hex(tail['missing']),strict_status=tail['status'],retired_prefix_words_reexecuted=0)
    save(a.output/'aligned-suffix-summary.json',report)
    if a.targets_only:print(report);return False
    return True

def prepare_published(a):
    """Alignment -> real pools -> actual callback stores -> original host."""
    a.output.mkdir(parents=True,exist_ok=True)
    source_path=a.output/'composition-source.json';input_path=a.output/'composition-input.json.gz'
    writer_input=load(a.alignment/'cold-file-publisher-input.json.gz')
    writer=load(a.alignment/'cold-file-publisher-target.json.gz')
    callback_input=load(a.callbacks/'actual-caller-publishes-table-input.json.gz')
    callback=load(a.callbacks/'actual-caller-publishes-table-target.json.gz')
    pool=load(a.producer/'producer-target-complete.json.gz')
    hostparts=[load(a.initialized_base/'actual-host-to-11898.json.gz'),load(a.lifecycle/'target.json.gz'),
        load(a.initialized_base/'aligned/actual-after-alignment-11be8.json.gz')]
    if not input_path.exists():
        storage=set(range(0x50be48,0x50be88));old_callback_input=unpack(callback_input['ram']);after_writer=unpack(writer['ram_overlay'])
        delta={p for p in old_callback_input.keys()|after_writer.keys()if old_callback_input.get(p)!=after_writer.get(p)}
        assert delta==storage and all(old_callback_input[p]==0xcc for p in storage),'callback input must add raw storage only'
        assert callback['returned']and callback['stop']==0x7370 and callback['instructions_retired']==30
        assert callback['actions']==[]and callback['strict']==[]and len(callback['accesses'])==8
        assert all(kind=='w'and address in storage and width==8 for kind,pc,address,width,v in callback['accesses'])
        assert callback['initial_device_io']==callback['device_io']==writer['device_io']==pool['initial_device_io']
        assert callback['initial_daif']==callback['daif']==writer['daif']==pool['initial_daif']
        initial=unpack(writer_input['ram']);initial.update((p,0xcc)for p in storage)
        shadow=dict(after_writer);shadow.update((p,0xcc)for p in storage)
        def project(targets,label):
            reads=writes=0
            for target in targets:
                for kind,pc,address,width,content in target['accesses']:
                    if address&~0xfff==ipc.DEVICE&~0xfff:continue
                    expected=bytes.fromhex(content)
                    if kind=='r':
                        actual=bytes(shadow[p]for p in range(address,address+width))
                        assert actual==expected,(label,'read differs',hex(pc),hex(address),actual.hex(),expected.hex())
                        reads+=1
                    else:
                        assert kind=='w';shadow.update(enumerate(expected,address));writes+=1
            return dict(normal_read_records=reads,normal_write_records=writes,every_recorded_read_identical=True)
        pool_proof=project([pool],'pool')
        # Apply exactly the actual eight code stores to the *new pool output*.
        # Never load the callback target's old heap/pool RAM into this state.
        for kind,pc,address,width,content in callback['accesses']:shadow.update(enumerate(bytes.fromhex(content),address))
        host_proof=project(hostparts,'host')
        save(a.output/'prefix-input-independence.json',dict(status='PROVEN_SEPARATE_POOL_AND_HOST_PREFIX_INPUTS_IDENTICAL',
            order=['alignment12','all-pools44574','callbacks30','host5028'],pool=pool_proof,host=host_proof,
            private_spills='all original stack reads included in exact read validation',
            callback_application='only the eight actual stores applied to newly produced pool output; callback target heap/RAM never substituted',
            original_Frame_handoffs='each explicit software ABI incoming CPU retained;11898 and11BE8 continuations literal',
            raw_prefix_reexecuted=0,C_initial_RAM_comes_from='pre-writer alignment input plus64B rawCC callback destination'))
        old=load(a.initialized_base/'composition-input.json.gz')
        data=dict(old,ram=pack(initial),port=writer_input['port'],daif=writer_input['daif'],
            callback_registers=callback_input['registers'][:8],
            origin='alignment -> actual pool producers -> actual7314 callbacks publication -> declared7478 host CPU, all on one Bus')
        compressed(input_path,data)
        end=hostparts[-1];f=end['frame']
        resume=dict(entry=number(f['pc']),registers=[number(v)for v in f['x']],sp=number(f['sp']),q=f['q'],
            nzcv=number(f['nzcv']),ram=pack(shadow),port=end['device_io'],daif=end['daif'],return_pc=old['consumer']['return_pc'],
            origin='unretired3C098 after separately proved pool/host prefixes; callback stores executed at their natural pre-host stage')
        compressed(a.output/'published-3c098-input.json.gz',resume)
        paths=[a.initialized_base/'aligned/composition-source.json',a.callbacks/'source.json',a.lifecycle/'source.json'];words={}
        for path in paths:
            for row in load(path)['words']:
                if row[0]in words:assert words[row[0]][1]==row[1]
                words[row[0]]=row
        raw=a.payload.read_bytes();segments,_=image(raw);windows=((0x7b24,0x7b2c),(0x61d0,0x6234),(0x95974,0x959ac))
        for lo,hi in windows:
            seg=next(s for s in segments if s[1]<=lo and hi<=s[1]+s[3]);off=seg[2]+lo-seg[1]
            for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[off:off+hi-lo],lo):words[i.address]=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
        save(source_path,dict(words=sorted(words.values()),extra_windows=windows,original_sources=[str(p)for p in paths],
            explicit_software_ABI_order=['alignment','all-pools','7314 callbacks','7478 host'],
            original_stage_counts=[12,44574,30,sum(t['instructions_retired']for t in hostparts)],
            proof='prefix-input-independence.json',prefix_raw_words_reexecuted=0))
        save(a.output/'composition-experiment.json',dict(
            hypothesis='the naturally ordered real callback table connects3C098 to the actual allocator and shared-buffer path',
            expected='unknown dependency stays strict with prior committed effects; no callback success/allocator value is supplied',
            order='alignment -> all-pools -> callbacks -> host',native_main_independent='88F4',old_C_replayed=0))
    source=load(source_path);suffix_path=a.output/'actual-after-callbacks-3c098.json.gz'
    if not suffix_path.exists():
        code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
        compressed(suffix_path,original_suffix(code,ins,load(a.output/'published-3c098-input.json.gz')))
    tail=load(suffix_path);target_path=a.output/'composition-target.json.gz'
    if not target_path.exists():
        stages=[writer,pool,callback]+hostparts+[tail]
        merged=dict(tail,initial_frame=writer['initial_frame'],initial_ram=load(input_path)['ram'],
            initial_device_io=writer['initial_device_io'],initial_daif=writer['initial_daif'],
            trace=[r for t in stages for r in t['trace']],accesses=[r for t in stages for r in t['accesses']],
            actions=[r for t in stages for r in t['actions']],instructions_retired=sum(t['instructions_retired']for t in stages),
            uncommitted_failed_CAS_hooks=sum(t['uncommitted_failed_CAS_hooks']for t in stages),
            software_CPU_handoffs='alignment -> all-pools -> callbacks7314 -> host7478',reused_prefix_proof='prefix-input-independence.json')
        compressed(target_path,merged);source['original_stage_counts'].append(tail['instructions_retired']);save(source_path,source)
    report=dict(status='SAVED_CALLBACK_PUBLISHED_SUFFIX',new_suffix_words=tail['instructions_retired'],stop=hex(tail['stop']),
        missing=hex(tail['missing']),strict_status=tail['status'],retired_prefix_words_reexecuted=0)
    save(a.output/'published-suffix-summary.json',report)
    if a.targets_only:print(report);return False
    return True

def prepare_buffer_prefix(a):
    """New software ABI storage only: the first64-byte shared record."""
    a.output.mkdir(parents=True,exist_ok=True)
    parent=a.initialized_base/'published';prefix=load(parent/'composition-target.json.gz')
    input_path=a.output/'composition-input.json.gz';source_path=a.output/'composition-source.json'
    if not input_path.exists():
        assert(prefix['status'],prefix['stop'],prefix['width'])==(2,0x3c0ec,8)
        base=prefix['missing']-8;assert base&63==0
        data=copy.deepcopy(load(parent/'composition-input.json.gz'));memory=unpack(data['ram'])
        assert not(set(range(base,base+64))&memory.keys()),'this fixture must be new raw backing'
        memory.update((base+j,0xcc)for j in range(64));data['ram']=pack(memory)
        data['buffer_prefix_fixture']=dict(address=hex(base),length=64,initial_byte='CC',
            origin='explicit new first-record writable software function-ABI storage; original3C0EC has STP at buffer+8 and callback length40 hex',
            native_shared_buffer_mapping=False,VM_or_AP_producer_claim=False,guard_or_cache_success_input=False)
        compressed(input_path,data)
        reads=writes=0;touches=[]
        for kind,pc,address,width,content in prefix['accesses']:
            if address&~0xfff==ipc.DEVICE&~0xfff:continue
            assert not(address<base+64 and address+width>base),'record backing intersects old retired prefix'
            expected=bytes.fromhex(content)
            if kind=='r':
                actual=bytes(memory[p]for p in range(address,address+width))
                assert actual==expected,('record-prefix changed saved read',hex(pc),hex(address))
                reads+=1
            else:
                assert kind=='w';memory.update(enumerate(expected,address));writes+=1
        save(a.output/'prefix-input-independence.json',dict(status='PROVEN_NEW_RECORD_STORAGE_DISJOINT',
            storage=data['buffer_prefix_fixture'],normal_read_records=reads,normal_write_records=writes,
            every_saved_successful_read_identical=True,all_retired_accesses_disjoint_from_new64B=True,
            original3C0EC_failure_preserved=str(parent/'composition-target.json.gz'),cached_prefix_reexecuted=0))
        f=prefix['frame'];resume=dict(entry=0x3c0ec,registers=[number(v)for v in f['x']],sp=number(f['sp']),q=f['q'],
            nzcv=number(f['nzcv']),ram=pack(memory),port=prefix['device_io'],daif=prefix['daif'],return_pc=data['consumer']['return_pc'],
            origin='new software record-prefix profile, original3C0EC before-Frame with proved identical prefix')
        compressed(a.output/'buffer-3c0ec-input.json.gz',resume)
        source=load(parent/'composition-source.json');source.update(parent_source=str(parent/'composition-source.json'),
            buffer_prefix_fixture=data['buffer_prefix_fixture'],proof='prefix-input-independence.json')
        save(source_path,source)
        save(a.output/'composition-experiment.json',dict(
            hypothesis='declared64B first-record ABI storage permits the original stores and reaches the real cache-wrapper dependency',
            expected='real3C0EC/3C0F0 stores followed by61D0/95978 strict guard read; no guard/cache success supplied',
            native_shared_mapping_claim=False,VM_producer_claim=False,new_software_inputs_after_this_case=False))
    source=load(source_path);tail_path=a.output/'actual-buffer-prefix.json.gz'
    if not tail_path.exists():
        code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
        compressed(tail_path,original_suffix(code,ins,load(a.output/'buffer-3c0ec-input.json.gz')))
    tail=load(tail_path);target_path=a.output/'composition-target.json.gz'
    if not target_path.exists():
        merged=dict(tail,initial_frame=prefix['initial_frame'],initial_ram=load(input_path)['ram'],
            initial_device_io=prefix['initial_device_io'],initial_daif=prefix['initial_daif'],
            trace=prefix['trace']+tail['trace'],accesses=prefix['accesses']+tail['accesses'],actions=prefix['actions']+tail['actions'],
            instructions_retired=prefix['instructions_retired']+tail['instructions_retired'],
            uncommitted_failed_CAS_hooks=prefix['uncommitted_failed_CAS_hooks']+tail['uncommitted_failed_CAS_hooks'],
            new_storage_kind='explicit software first-record ABI backing, no native/AP/VM mapping claim')
        compressed(target_path,merged);source['original_stage_counts']=source['original_stage_counts']+[tail['instructions_retired']];save(source_path,source)
    report=dict(status='SAVED_BUFFER_PREFIX_SUFFIX',new_suffix_words=tail['instructions_retired'],stop=hex(tail['stop']),
        missing=hex(tail['missing']),strict_status=tail['status'],retired_prefix_words_reexecuted=0,software_storage_bytes=64)
    save(a.output/'buffer-prefix-summary.json',report)
    if a.targets_only:print(report);return False
    return True

def compare_composition(a):
    a.output.mkdir(parents=True,exist_ok=True)
    input_path=a.output/'composition-input.json.gz';target_path=a.output/'composition-target.json.gz'
    source_path=a.output/'composition-source.json';cache=a.output/(a.reference_name+'.json.gz')
    if not input_path.exists():
        producer_input=load(a.producer/'producer-input.json.gz');consumer=load(a.producer/'consumer-original-input.json.gz')
        stages=[load(a.producer/'producer-target-complete.json.gz'),load(a.output/'actual-host-to-11898.json.gz'),load(a.lifecycle/'target.json.gz')]
        assert unpack(stages[0]['ram_overlay'])==unpack(stages[1]['initial_ram']),'producer/host Bus discontinuity'
        assert stages[0]['device_io']==stages[1]['initial_device_io']and stages[0]['daif']==stages[1]['initial_daif']
        assert stages[1]['frame']==stages[2]['initial_frame'],'literal11898 CPU discontinuity'
        assert unpack(stages[1]['ram_overlay'])==unpack(stages[2]['initial_ram']),'literal11898 RAM discontinuity'
        assert stages[1]['device_io']==stages[2]['initial_device_io']and stages[1]['daif']==stages[2]['initial_daif']
        cpu={k:consumer[k]for k in ['entry','registers','sp','return_pc','q','nzcv']if k in consumer}
        compressed(input_path,dict(environment=producer_input['registers'][19],ram=producer_input['ram'],
            port=producer_input['port'],daif=producer_input['daif'],consumer=cpu,
            origin='only all-pools initial software Bus and the separately declared incoming host CPU; no producer/consumer target RAM used as C input',
            producer_entry='1DC84',producer_boundary='1DCE0',consumer_entry='7478',native_main_independent='88F4'))
        last=stages[-1]
        merged=dict(last,initial_frame=stages[0]['initial_frame'],initial_ram=stages[0]['initial_ram'],
            initial_device_io=stages[0]['initial_device_io'],initial_daif=stages[0]['initial_daif'],
            trace=[r for t in stages for r in t['trace']],accesses=[r for t in stages for r in t['accesses']],
            actions=[r for t in stages for r in t['actions']],instructions_retired=sum(t['instructions_retired']for t in stages),
            uncommitted_failed_CAS_hooks=sum(t['uncommitted_failed_CAS_hooks']for t in stages),
            software_CPU_handoff='producer1DCE0 -> explicitly declared host7478 incoming function ABI',
            scope='ordered software function-ABI composition; full nonstack effects, not native startup or complete C CPU/private-stack model')
        compressed(target_path,merged)
        paths=[a.producer/'source.json',a.output/'source.json',a.lifecycle/'source.json'];words={}
        for path in paths:
            for r in load(path)['words']:
                if r[0]in words:assert words[r[0]][1]==r[1]
                words[r[0]]=r
        save(source_path,dict(words=sorted(words.values()),original_stage_targets=[str(a.producer/'producer-target-complete.json.gz'),
            str(a.output/'actual-host-to-11898.json.gz'),str(a.lifecycle/'target.json.gz')],original_stage_sources=[str(p)for p in paths],
            original_stage_counts=[t['instructions_retired']for t in stages],all_raw_replayed=0,old_C_replayed=0,
            dependency_at_stop='508710 is minimum channel-buffer alignment, produced by2B874 from9595C/D9D7C',
            C_input='composition-input.json.gz: initial producer RAM plus original declared host CPU only'))
        save(a.output/'composition-experiment.json',dict(
            hypothesis='actual production of all three pools and registry hooks on this initial Bus permits the original host consumer to execute to the same strict minimum-alignment input boundary',
            expected='49443 cached raw words, strict11BE8/read508710, complete cumulative nonstack memory/access/Device/DAIF/architecture equality',
            producer_initial_RAM_only=True,target_writes_as_input=False,pool_or_allocator_services=0,
            explicit_software_ABI_stages=['1DC84 pool producers','7478 incoming host ABI'],native_main_independent='88F4'))
    target=load(target_path);data=load(input_path)
    if not a.cached_reference:
        assert not cache.exists(),'preserve this first C output; compare with --cached-reference or name a new corrected result'
        directory=Path(__file__).parent;library=a.output/(a.reference_name+'.so')
        units=['mmu_runtime_channel_initialized','mmu_runtime_channel_pool_bootstrap','mmu_runtime_channel_connected',
            'mmu_runtime_channel_handshake','mmu_runtime_channel_ipc','mmu_runtime_channel_objects',
            'mmu_runtime_memory','mmu_runtime_memory_release','mmu_runtime_environment_pools','mmu_runtime_object_registry',
            'mmu_runtime_environment_hooks','mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_gpio_io',
            'mmu_runtime_channel_alignment','mmu_runtime_channel_callbacks']
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(name+'.c'))for name in units]+['-o',str(library)]
        build=subprocess.run(command,capture_output=True,text=True);(a.output/(a.reference_name+'-build.log')).write_text(build.stdout+build.stderr)
        assert not build.returncode,build.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_initialized_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(InitializedResult)]
        lib.runtime_channel_initialized_reference.restype=C.c_int
        lib.runtime_channel_aligned_initialized_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(AlignedInitializedResult)]
        lib.runtime_channel_aligned_initialized_reference.restype=C.c_int
        lib.runtime_channel_published_initialized_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(PublishedInitializedResult)]
        lib.runtime_channel_published_initialized_reference.restype=C.c_int
        compressed(cache,composition_reference(lib,data,a.aligned,a.publish_callbacks))
    c=load(cache);r=c['result'];assert not c['errors'],c['errors']
    assert(c['status'],r['status'],r['stop'],r['missing'],r['width'])==(target['status'],target['status'],target['stop'],target['missing'],target['width']),(r,target['status'],hex(target['stop']),hex(target['missing']))
    actual,wanted=beats(ipc.nonstack(c['accesses'])),beats(ipc.nonstack(target['accesses']))
    if actual!=wanted:
        index=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
        save(a.output/(a.reference_name+'-difference.json'),dict(index=index,actual=actual[max(0,index-3):index+12],expected=wanted[max(0,index-3):index+12],counts=[len(actual),len(wanted)]))
        raise AssertionError(('complete ordered nonstack accesses',index,len(actual),len(wanted)))
    assert ipc.nonstack_ram(c['ram_overlay'])==ipc.nonstack_ram(target['ram_overlay']),'complete cumulative nonstack RAM'
    assert(c['strict'],c['device_io'],c['actions'],c['daif'])==(target['strict'],target['device_io'],target['actions'],target['daif']),'strict/Device/architecture'
    initialized=r['initialized']if a.aligned else r
    assert initialized['producer_completed']==initialized['consumer_entered']==1 and initialized['producer']['pools']['returned']==1
    if a.aligned:assert r['alignment_completed']==r['initialized_entered']==r['alignment']['returned']==1
    if a.publish_callbacks:assert r['alignment_completed']==r['callbacks_completed']==r['callbacks']['returned']==1
    assert bool(r['returned'])==target['returned']
    if target['returned']:assert r['value']==target['value']
    checks=dict(status='PASS_INITIALIZED_POOL_HOST_COMPOSITION',cached_original_words=target['instructions_retired'],
        original_stage_counts=load(source_path)['original_stage_counts'],nonstack_beats=len(actual),
        complete_nonstack_RAM_bytes=len(ipc.nonstack_ram(target['ram_overlay'])),architecture_actions=len(c['actions']),
        strict_stop=hex(r['stop']),missing=hex(r['missing']),width=r['width'],producer_completed=True,consumer_entered=True,
        software_ABI_stages=4 if a.publish_callbacks else 3 if a.aligned else 2,producer_allocations=initialized['producer']['pools']['allocations'],
        raw_instructions_replayed=load(source_path).get('failed_new_suffix_replayed_words',0),
        old_cached_prefix_words_replayed=0,old_C_replayed=0,target_writes_as_C_input=False,main_native_continued=False,
        C_result=cache.name)
    save(a.output/(a.reference_name+'-checks.json'),checks);print(checks)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--producer',type=Path,default=Path('../../ane-channel-pool-bootstrap/all-pools'))
    p.add_argument('--connected',type=Path,default=Path('../../ane-channel-connected'))
    p.add_argument('--objects',type=Path,default=Path('../../ane-channel-ipc-objects'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-initialized'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--lifecycle',type=Path,default=Path('../../ane-channel-object-lifecycle'))
    p.add_argument('--compare',action='store_true');p.add_argument('--cached-reference',action='store_true')
    p.add_argument('--reference-name',default='composition-C')
    p.add_argument('--alignment',type=Path,default=Path('../../ane-channel-alignment'))
    p.add_argument('--aligned',action='store_true');p.add_argument('--targets-only',action='store_true')
    p.add_argument('--callbacks',type=Path,default=Path('../../ane-channel-callbacks'))
    p.add_argument('--publish-callbacks',action='store_true')
    p.add_argument('--buffer-prefix',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    if a.buffer_prefix:
        assert not a.aligned and not a.publish_callbacks,'buffer-prefix includes alignment and callbacks'
        a.publish_callbacks=True;a.initialized_base=a.output;a.output=a.output/'published-buffer-prefix'
        if not prepare_buffer_prefix(a):return
        return compare_composition(a)
    if a.publish_callbacks:
        assert not a.aligned,'published mode includes its own alignment stage'
        a.initialized_base=a.output;a.output=a.output/'published'
        if not prepare_published(a):return
        return compare_composition(a)
    if a.aligned:
        a.initialized_base=a.output;a.output=a.output/'aligned'
        if not prepare_aligned(a):return
        return compare_composition(a)
    if a.compare:return compare_composition(a)
    source_path=a.output/'source.json';input_path=a.output/'host-input.json.gz';target_path=a.output/'actual-host-to-11898.json.gz'
    source_inputs=[a.connected/'source.json',a.objects/'source.json',a.producer/'source.json']
    words={}
    for path in source_inputs:
        for row in load(path)['words']:
            if row[0]in words:assert words[row[0]][1]==row[1],'original words disagree'
            words[row[0]]=row
    raw=a.payload.read_bytes();segments,_=image(raw)
    for lo,hi in WINDOWS:
        row=next(r for r in segments if r[1]<=lo and hi<=r[1]+r[3]);start=row[2]+lo-row[1]
        for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[start:start+hi-lo],lo):words[i.address]=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
    source=dict(words=sorted(words.values()),source_inputs=[str(p)for p in source_inputs],extra_text_windows=WINDOWS,
        producer_initial=str(a.producer/'producer-input.json.gz'),producer_target=str(a.producer/'producer-target-complete.json.gz'),
        consumer_ancestor=str(a.producer/'consumer-input-after-producer.json.gz'),
        entry='7478',waypoint='11898 before fetch',native_main='independent88F4, untouched',
        handoff='two explicit ordered software function ABIs: real pool producers then the originally declared host7478 incoming CPU',
        producer_words_reexecuted=0,old_cases_replayed=0,new_RAM_admissions=0,new_Device_admissions=0)
    if not source_path.exists():save(source_path,source)
    else:
        retained=load(source_path)
        assert retained['words']==source['words'],'save a separate source addition before extending the retained raw scope'
    if not input_path.exists():
        data=copy.deepcopy(load(a.producer/'consumer-input-after-producer.json.gz'))
        assert data['entry']==0x7478
        data['caller_return_pc']=data['return_pc'];data['return_pc']=0x11898
        data['raw_scope']='new host7478 consumer; stop before the first11898 instruction, not a function-return claim'
        compressed(input_path,data)
        save(a.output/'experiment.json',dict(
            hypothesis='the real ordered pool/registry producer output permits the same original host consumer to reach its first actual SemaphorePool acquisition site',
            expected='original11898 Frame and all prior committed RAM/Device/ordered access effects saved before consuming that instruction',
            input='producer output RAM/Device/DAIF plus the explicitly saved original host function-ABI incoming CPU; no activeNative RAM',
            producer_reexecuted=False,old_ABIs_rerun=0,new_hardware_inputs=0,new_RAM_admissions=0,C_executions=0))
    data=load(input_path)
    if not target_path.exists():
        code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
        target=ipc.original(code,ins,data)
        target['scope_kind']='waypoint before11898; returned means harness waypoint reached, not host function returned'
        compressed(target_path,target)
    target=load(target_path);reached=target['status']==0 and target['stop']==0x11898
    if reached:
        f=target['frame'];continued=copy.deepcopy(data)
        continued.update(entry=0x11898,return_pc=data['caller_return_pc'],registers=[number(v)for v in f['x']],
            sp=number(f['sp']),q=f['q'],nzcv=number(f['nzcv']),ram=target['ram_overlay'],port=target['device_io'],daif=target['daif'])
        continued['origin']='literal first11898 waypoint Frame/Bus; continue original instruction next; no storage or Device admission'
        compressed(a.output/'continuation-input.json.gz',continued)
    report=dict(status='SAVED_FIRST11898_WAYPOINT'if reached else'SAVED_STRICT_BEFORE11898',
        entry='0x7478',stop=hex(target['stop']),strict_status=target['status'],missing=hex(target['missing']),
        new_original_words=target['instructions_retired'],producer_words_reexecuted=0,C_executions=0,
        old_ABIs_replayed=0,main_native_continued=False,new_RAM_admissions=0,new_Device_admissions=0,
        continuation=str(a.output/'continuation-input.json.gz')if reached else None)
    save(a.output/'waypoint.json',report);print(report)

if __name__=='__main__':main()
