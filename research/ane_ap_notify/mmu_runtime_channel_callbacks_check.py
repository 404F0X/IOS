"""New72F4 callback-argument/publication fragment before the pool ancestor."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_device_mapper_check import U,Write,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_gpio_io_check import LeafBus,Missing
from mmu_runtime_thread_svc_check import beats

WINDOWS=((0x7314,0x7370),(0x3c03c,0x3c058))
class Result(C.Structure):
    _fields_=[('arguments',U*8)]+[(n,U)for n in 'value stop missing width writes'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def reference(lib,data):
    memory=LeafBus(data['ram'],data['port']);errors=[]
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    bus=Bus();bus.write=write;r=Result()
    status=lib.runtime_channel_callbacks_reference(C.byref(bus),data['entry'],(U*8)(*data['registers'][:8]),data['return_pc'],C.byref(r))
    return dict(status=status,result=plain(r),errors=errors,accesses=memory.accesses,
        strict=memory.strict,ram_overlay=pack(memory.memory),device_io=memory.port,daif=data['daif'],actions=[])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ancestor',type=Path,default=Path('../../ane-channel-alignment/all-pools-input-after-alignment.json.gz'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-callbacks'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    source_path=a.output/'source.json';raw=a.payload.read_bytes();segments,_=image(raw)
    def decode(lo,hi):
        s=next(s for s in segments if s[1]<=lo and hi<=s[1]+s[3]);offset=s[2]+lo-s[1]
        return [[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[offset:offset+hi-lo],lo)]
    if not source_path.exists():
        words=[i for lo,hi in WINDOWS for i in decode(lo,hi)]
        save(source_path,dict(words=words,windows=WINDOWS,ancestor=str(a.ancestor),
            cases=['actual-caller-publishes-table','publisher-partial-missing-write'],
            callback_boundaries=decode(0x7b24,0x7b2c)+decode(0x61d0,0x6234)+decode(0x95974,0x959ac),
            argument_registers_consumed='X0..X6; X7 is only preserved by caller, not used by3C03C',
            native_host_ready_observation=False))
        save(a.output/'experiment.json',dict(
            hypothesis='actual72F4 caller constants plus original3C03C STPs produce the callback table before the post-ready7478 function ABI',
            expected='eight actual writes in STP order; missing second half of a pair retains earlier committed writes',
            old_handshake_or_pool_or_host_cases_replayed=0,shared_buffer_backing_added=0,callee_success_services=0))
    source=load(source_path)
    if not(a.output/'actual-caller-publishes-table-input.json.gz').exists():
        ancestor=load(a.ancestor);base=unpack(ancestor['ram'])
        assert all(0x50be48+j not in base for j in range(0x40))
        for name in source['cases']:
            data=copy.deepcopy(ancestor);memory=dict(base)
            memory.update((0x50be48+j,0xcc)for j in range(0x40))
            data['entry']=0x7314;data['return_pc']=0x7370
            if name=='publisher-partial-missing-write':
                data['entry']=0x3c03c;data['return_pc']=0x7370
                data['registers'][:8]=[0x1122334455667788,0x8877665544332211,0xaabbccddeeff0011,
                    0x1020304050607080,0xabcdef1234567890,0x123456789abcdef0,0xfedcba9876543210,0xffffffffffffffff]
                for j in range(8):memory.pop(0x50be60+j)
            data['ram']=pack(memory)
            data['origin']='new pre-pool caller/publication ABI on alignment producer same ancestor; destination only CC raw writable storage; no shared buffers'
            compressed(a.output/(name+'-input.json.gz'),data)
    code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
    for name in source['cases']:
        path=a.output/(name+'-target.json.gz')
        if not path.exists():
            assert not a.cached_reference
            compressed(path,ipc.original(code,ins,load(a.output/(name+'-input.json.gz'))))
    if a.targets_only:
        print([(name,load(a.output/(name+'-target.json.gz'))['instructions_retired'])for name in source['cases']]);return
    if not a.cached_reference:
        library=a.output/'reference.so';unit=Path(__file__).with_name('mmu_runtime_channel_callbacks.c')
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),'-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_callbacks_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(Result)]
        lib.runtime_channel_callbacks_reference.restype=C.c_int
        for name in source['cases']:
            path=a.output/(name+'-C.json.gz')
            if not path.exists():compressed(path,reference(lib,load(a.output/(name+'-input.json.gz'))))
    rows=[]
    for name in source['cases']:
        t=load(a.output/(name+'-target.json.gz'));c=load(a.output/(name+'-C.json.gz'));r=c['result']
        assert not c['errors'],c['errors']
        assert(r['status'],r['stop'],r['missing'],r['width'])==(t['status'],t['stop'],t['missing'],t['width'])
        assert beats(ipc.nonstack(c['accesses']))==beats(ipc.nonstack(t['accesses']))
        assert ipc.nonstack_ram(c['ram_overlay'])==ipc.nonstack_ram(t['ram_overlay'])
        assert(c['strict'],c['device_io'],c['actions'],c['daif'])==(t['strict'],t['device_io'],t['actions'],t['daif'])
        assert bool(r['returned'])==t['returned']
        if t['returned']:assert r['value']==t['value']
        rows.append(dict(name=name,status='PASS',new_original_words=t['instructions_retired'],writes=r['writes'],
            stop=hex(t['stop']),missing=hex(t['missing']),returned=t['returned']))
    ancestor=load(a.ancestor);target=load(a.output/'actual-caller-publishes-table-target.json.gz')
    continued=copy.deepcopy(ancestor);continued.update(ram=target['ram_overlay'],port=target['device_io'],daif=target['daif'])
    continued['callbacks_predecessor']=dict(target=str(a.output/'actual-caller-publishes-table-target.json.gz'),
        caller_fragment='7314..7370',actual_publisher='3C03C',caller_frame_restored_from=str(a.ancestor),
        full_handshake_not_executed=True)
    compressed(a.output/'all-pools-input-after-callbacks.json.gz',continued)
    checks=dict(status='PASS_CHANNEL_CALLBACK_PRODUCER',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),
        old_cases_replayed=0,allocation_or_flush_calls=0,shared_buffer_backing_added=0,TaskPool_or_IRQ_successes=0)
    save(a.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
