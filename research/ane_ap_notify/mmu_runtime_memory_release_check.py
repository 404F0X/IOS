"""Compare immutable release targets; execute only corrected scratch C."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_channel_ipc_check as ipc
import mmu_runtime_channel_handshake_host_check as host
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Bus,compressed
from mmu_runtime_environment_check import Invoke
from mmu_runtime_thread_svc_check import beats

NAMES=['actual-allocation-missing-range','actual-visited-release','actual-scratch-coalesce']
CACHE={NAMES[0]:NAMES[0]+'-C.json.gz',NAMES[1]:NAMES[1]+'-C-return-fixed.json.gz',NAMES[2]:NAMES[2]+'-C-ordered-fixed.json.gz'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-runtime-release'))
    p.add_argument('--parent',type=Path,default=Path('../../ane-channel-connected'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    executed=0
    # Saved initial states and raw targets are immutable. Never invoke original.
    for name in NAMES:
        assert(a.output/(name+'-target.json.gz')).exists(),name
        assert(a.output/(name+'-input.json.gz')).exists(),name
    destination=a.output/CACHE[NAMES[2]]
    if not destination.exists()and not a.cached_reference:
        save(a.output/'ordered-access-experiment.json',dict(
            hypothesis='9A1F0 reads the current header before9A318 reads the previous free block; separate C temporaries preserve original order',
            evidence='actual-scratch-coalesce-difference.json index54 and original9A1F0/9A1F8/9A318',
            expected='all ordered nonstack accesses/RAM/IO and return0 match',
            execution='only corrected scratch C, unchanged first two saved C outputs reused',raw_guest_replays=0))
        directory=Path(__file__).parent;library=a.output/'reference-ordered-fixed.so'
        b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(directory/'mmu_runtime_memory_release.c'),'-o',str(library)],capture_output=True,text=True)
        (a.output/'build-ordered-fixed.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_memory_release_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(ipc.Result)]
        lib.runtime_memory_release_reference.restype=C.c_int
        def invoke(bus,entry,regs,sp,ret,daif,profile,callback,opaque,result):
            return lib.runtime_memory_release_reference(bus,regs[0],ret,daif,profile,callback,opaque,result)
        adapter=types.SimpleNamespace(runtime_channel_ipc_reference=invoke)
        observed=ipc.c_reference(adapter,load(a.output/(NAMES[2]+'-input.json.gz')))
        observed['saved_before_comparison']=True
        observed['fix']='sequence9A1C8/9A1F0 neighbor loads before9A318 get; no target-final/receipt input'
        compressed(destination,observed);executed=1
    rows=[]
    for name in NAMES:
        t=load(a.output/(name+'-target.json.gz'));c=load(a.output/CACHE[name]);r=c['result']
        assert not c['errors'],c['errors']
        assert(c['status'],r['stop'],r['missing'],r['width'])==(t['status'],t['stop'],t['missing'],t['width']),(name,r,t['stop'])
        want,got=beats(host.nonstack(t['accesses'])),beats(host.nonstack(c['accesses']))
        if want!=got:
            i=next((i for i,(x,y)in enumerate(zip(want,got))if x!=y),min(len(want),len(got)))
            save(a.output/(name+'-ordered-fixed-difference.json'),dict(index=i,wanted=want[max(0,i-2):i+5],actual=got[max(0,i-2):i+5],counts=[len(want),len(got)]));raise AssertionError((name,'access',i))
        assert host.nonstack_ram(t['ram_overlay'])==host.nonstack_ram(c['ram_overlay']),(name,'RAM')
        assert(t['device_io'],t['strict'],t['actions'],t['daif'])==(c['device_io'],c['strict'],c['actions'],c['daif']),(name,'IO')
        assert bool(r['returned'])==t['returned']
        if t['returned']:assert r['value']==t['value'],(name,'actual release return',r['value'],t['value'])
        rows.append(dict(name=name,status='PASS',instructions=t['instructions_retired'],stop=hex(t['stop']),
            missing=hex(t['missing']),width=t['width'],ordered_beats=len(got),
            reads=sum(x[0]=='r'for x in got),writes=sum(x[0]=='w'for x in got),
            complete_nonstack_RAM_bytes=len(host.nonstack_ram(t['ram_overlay'])),
            returned=t['returned'],value=t.get('value'),C_output=CACHE[name],
            C_execution_this_invocation=executed if name==NAMES[2]else 0))
    checks=dict(status='PASS_ACTUAL_HEAP_CLASSIFICATION_RELEASE',cases=3,rows=rows,
        new_original_instructions=sum(x['instructions']for x in rows),old_cases_replayed=0,
        raw_guest_or_Unicorn_replays=0,C_executions_this_invocation=executed,cached_C_outputs_reused=3-executed,
        preserved_earlier_outputs=True,fix='sequence9A1F0 before9A318; normal9B988->A51D0 returnsW0=0',
        input_scope='explicit function calls on host-produced visited/scratch allocations; last two coherent method-range inventory ABIs',
        native_caller_continuation=False)
    save(a.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
