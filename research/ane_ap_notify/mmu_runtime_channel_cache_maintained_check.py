"""Finite exact cache request receivers; continue saved93068 on the same Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_timer_check import pack
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_environment_check import Invoke
from mmu_runtime_gpio_io_check import LeafBus,Missing
import mmu_runtime_channel_ipc_check as ipc
import mmu_runtime_channel_cache_initialized_check as prior

class Result(C.Structure):
    _fields_=[('initialized',prior.Result),('accepted_requests',U),('request_domain_completed',C.c_uint)]

class Architecture(prior.Architecture):
    def __init__(self,data,ins,code):
        super().__init__(data,ins,code);self.receivers=copy.deepcopy(data['maintenance_receivers']);self.accepted=0
    def operation(self,kind,pc,operand):
        bound=(0<self.accepted<len(self.receivers))or pc==0x93068 or kind in(3,11,12)
        if bound:
            if self.accepted>=len(self.receivers)or self.receivers[self.accepted]!=[kind,pc,operand]:raise KeyError('finite exact maintenance request')
        result=super().operation(kind,pc,operand)
        if bound:self.accepted+=1
        return result
    def state(self):
        state=super().state();state['maintenance_domain']=dict(receivers=self.receivers,accepted=self.accepted)
        return state

def prepare(a):
    assert(a.output/'experiment.json').exists()
    parent_input=load(a.parent/'input.json.gz');prefix=load(a.parent/'target-ordered-frame.json.gz');source=load(a.parent/'source.json')
    code={pc:bytes.fromhex(word)for pc,word,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
    contract=load(a.cache/'produced-whole-finite-requests-target.json.gz')
    receivers=[[kind,pc,operand]for kind,pc,operand,value in contract['actions'][6:]]
    assert len(receivers)==8 and receivers[0]==[12,0x93068,0]and receivers[-1]==[3,0x93158,0]
    assert(prefix['status'],prefix['stop'],prefix['missing'])==(3,0x93068,0)
    path=a.output/'input.json.gz'
    if not path.exists():
        data=copy.deepcopy(parent_input);data['architecture']['permit']+=['dmb','dc csw','dsb']
        data['maintenance_receivers']=receivers
        data['origin']='derived finite exact software maintenance domain on the unchanged initial ordered cache/alignment/pools/callbacks/host Bus'
        compressed(path,data)
        save(a.output/'source.json',dict(words=source['words'],parent=str(a.parent),
            contract_target=str(a.cache/'produced-whole-finite-requests-target.json.gz'),
            exact_ordered_requests=receivers,extra_CPU_or_MMIO_counter_observations=0,payload_backing_added=0,
            preserved_missing_receiver_target=str(a.parent/'target-ordered-frame.json.gz')))
    data=load(path)
    assert data['ram']==parent_input['ram']and data['port']==parent_input['port']and data['daif']==parent_input['daif']
    assert data['architecture']['reads']==parent_input['architecture']['reads']and data['architecture']['ccsidr_banks']==parent_input['architecture']['ccsidr_banks']
    proof=Architecture(data,ins,code)
    for kind,pc,operand,value in prefix['actions']:assert proof.operation(kind,pc,operand)==value
    assert proof.accepted==0 and proof.events==prefix['actions']
    if not(a.output/'prefix-input-independence.json').exists():
        save(a.output/'prefix-input-independence.json',dict(status='IDENTICAL_RAM_DEVICE_DAIF_AND_ALL_OLD_ARCHITECTURE_READS',
            retained_original_words=prefix['instructions_retired'],all_old_successful_architecture_receipts_identical=True,
            new_request_receivers_consumed_before93068=0,changed_inputs='only exact finite maintenance receiver permissions; no read-value or RAM change',
            inherited_read_proof=str(a.parent/'prefix-input-independence.json'),raw_prefix_reexecution=0))
    suffix_path=a.output/'actual-maintenance-objects.json.gz'
    if not suffix_path.exists():
        f=prefix['frame'];resume=dict(entry=0x93068,registers=[number(x)for x in f['x']],sp=number(f['sp']),q=f['q'],nzcv=number(f['nzcv']),
            ram=prefix['ram_overlay'],port=prefix['device_io'],daif=prefix['daif'],return_pc=data['consumer']['return_pc'],
            architecture=data['architecture'],initial_cache_architecture=prefix['final_cache_architecture'],maintenance_receivers=receivers,
            origin='literal93068 before-Frame on same computed Bus, with exact eight-request software domain admitted here')
        compressed(a.output/'maintenance-suffix-input.json.gz',resume)
        previous=prior.Architecture;prior.Architecture=Architecture
        try:target=prior.original(code,ins,resume)
        finally:prior.Architecture=previous
        compressed(suffix_path,target)
    suffix=load(suffix_path);target_path=a.output/'target.json.gz'
    if not target_path.exists():
        merged=dict(suffix,initial_frame=prefix['initial_frame'],initial_ram=data['ram'],initial_device_io=data['port'],initial_daif=data['daif'],
            trace=prefix['trace']+suffix['trace'],accesses=prefix['accesses']+suffix['accesses'],actions=prefix['actions']+suffix['actions'],
            instructions_retired=prefix['instructions_retired']+suffix['instructions_retired'],new_raw_words=suffix['instructions_retired'],
            stage_initial_frames=prefix['stage_initial_frames'],prefix_proof='prefix-input-independence.json',native_Bus_continued=False)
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
    callbacks=Bus(None,read,read,write,action);r=Result();c=data['consumer']
    status=lib.runtime_channel_cache_maintained_reference(C.byref(callbacks),data['environment'],(U*8)(*data['callback_registers']),c['entry'],
        (U*31)(*c['registers']),c['sp'],c['return_pc'],data['daif'],1,invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),result_bytes=bytes(r).hex(),errors=errors,invokes=invokes,ram_overlay=pack(memory.memory),accesses=memory.accesses,
        strict=memory.strict,actions=arch.events,architecture_strict=arch.strict,architecture=arch.state(),device_io=memory.port,daif=arch.daif)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-cache-initialized'));p.add_argument('--cache',type=Path,default=Path('../../ane-channel-cache-state'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-cache-maintained'));p.add_argument('--cached-reference',action='store_true');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    a.output.mkdir(exist_ok=True,parents=True);data,target,code,ins=prepare(a)
    if a.targets_only:print(dict(stop=hex(target['stop']),missing=hex(target['missing']),new_raw_words=target['new_raw_words']));return
    cache=a.output/'C.json.gz'
    if not cache.exists():
        assert not a.cached_reference;d=Path(__file__).parent
        units=['mmu_runtime_channel_cache_maintained','mmu_runtime_channel_cache_initialized','mmu_runtime_channel_cache_state','mmu_runtime_channel_initialized',
            'mmu_runtime_channel_pool_bootstrap','mmu_runtime_channel_connected','mmu_runtime_channel_handshake','mmu_runtime_channel_ipc','mmu_runtime_channel_objects',
            'mmu_runtime_memory','mmu_runtime_memory_release','mmu_runtime_environment_pools','mmu_runtime_object_registry','mmu_runtime_environment_hooks',
            'mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_gpio_io','mmu_runtime_channel_alignment','mmu_runtime_channel_callbacks']
        library=a.output/'reference.so';built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(d/(u+'.c'))for u in units]+['-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_cache_maintained_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        compressed(cache,reference(lib,data,code,ins))
    c=load(cache);r=c['result'];i=r['initialized'];assert not c['errors'],c['errors']
    assert(i['status'],i['stop'],i['missing'],i['width'])==(target['status'],target['stop'],target['missing'],target['width']),(i,target['status'],hex(target['stop']),hex(target['missing']))
    actual,wanted=beats(ipc.nonstack(c['accesses'])),beats(ipc.nonstack(target['accesses']))
    if actual!=wanted:
        k=next((k for k,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
        save(a.output/'access-difference.json',dict(index=k,actual=actual[max(0,k-3):k+7],expected=wanted[max(0,k-3):k+7]));raise AssertionError(('ordered accesses',k,len(actual),len(wanted)))
    assert ipc.nonstack_ram(c['ram_overlay'])==ipc.nonstack_ram(target['ram_overlay']),'complete nonstack RAM'
    for key in ['strict','actions','architecture_strict','architecture','device_io','daif']:assert c[key]==target[key],(key,c[key],target[key])
    assert r['accepted_requests']==8 and r['request_domain_completed']==1
    checks=dict(status='PASS_FINITE_CACHE_REQUESTS_AND_OBJECT_CONTINUATION',new_original_words=target['new_raw_words'],retained_original_words=target['instructions_retired'],
        old50107_prefix_words_executed=0,ordered_nonstack_beats=len(actual),complete_nonstack_RAM_bytes=len(ipc.nonstack_ram(c['ram_overlay'])),
        exact_maintenance_requests=r['accepted_requests'],architecture_actions=len(c['actions']),strict_stop=hex(i['stop']),missing=hex(i['missing']),width=i['width'],
        cache_guard=i['cache']['guard'],cache_capacity=i['cache']['threshold'],alignment=i['initialized']['alignment']['value'],
        payload_backing_added=0,new_CPU_MMIO_counter_observations=0,physical_cache_effect_claim=False,C_first_execution=True)
    save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
