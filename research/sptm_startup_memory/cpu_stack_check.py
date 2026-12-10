"""New first caller allocation, with no added pool/TLB/physical-page inputs."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.cpu_caller_check import restore as restore_caller
from research.sptm_startup_memory.cpu_stack import CPUStackArch,B,ENTRY,STACK_STORES
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.boot_layout_check import raw_original
from research.sptm.owner_pac_checks import lab_config

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Service=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('service',Service)]
class Allocation(C.Structure):_fields_=[('physical',U),('stop_pc',U)]
class Result(C.Structure):
    _fields_=[('allocation',Allocation),('page',U),('pte_slot',U),('pte',U),
        ('diagnostic_format',U),('diagnostic_call',U),('lookup_levels',C.c_uint32),('diagnostic',C.c_uint32)]


def compare_recorded(out):
    """Add an independent C result to the saved, already compared new raw run."""
    raw=json.loads((out/'raw-checks.json').read_text())
    assert raw['result']=='RAW_PASS'
    entry=json.loads((out/'entry.json').read_text());saved=json.loads((out/'continued.json').read_text())
    before=(out/'entry.ram.bin').read_bytes();expected=(out/'continued.ram.bin').read_bytes()
    effects=json.loads((out/'raw-effects.json').read_text())
    so=out/'cpu_stack.so';directory=Path(__file__).parent
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(directory/'cpu_stack.c'),str(directory/'allocator.c')],check=True)
    lib=C.CDLL(str(so));lib.sptm_cpu_stack_allocate.argtypes=[C.POINTER(Services),U,
        C.c_uint32,C.c_uint32,C.c_uint32,C.POINTER(Result)]
    ram=bytearray(before);errors=[];writes=[]
    @Read
    def read(ctx,address,value,width):
        if not B<=address<=B+len(ram)-width:errors.append(['read',address,width]);return -1
        C.memmove(value,bytes(ram[address-B:address-B+width]),width);return 0
    @Write
    def write(ctx,address,value,width):
        if not B<=address<=B+len(ram)-width:errors.append(['write',address,width]);return -1
        data=C.string_at(value,width);ram[address-B:address-B+width]=data
        writes.append((address,data));return 0
    services=Services(None,read,write,Service());result=Result()
    rc=lib.sptm_cpu_stack_allocate(C.byref(services),B,*entry['x'][:3],C.byref(result))
    assert rc==1 and not errors and result.allocation.stop_pc==int(raw['stop']['pc'],16)
    assert (result.page,result.pte_slot,result.pte,result.lookup_levels,result.diagnostic)==(
        B+0x174000,B+0x16e2e8,0xa5a5a5a5a5a5a5a5,3,2)
    assert (result.diagnostic_format,result.diagnostic_call)==(saved['frame']['x'][0],B+0x879e4)
    # C abstracts PAC/callee-save/diagnostic stack bookkeeping. Compare every
    # byte outside the original target's actual stack-write interval, and all
    # persistent writes in their original order, expanding coalesced bzero.
    stack=[(a,len(bytes.fromhex(q)))for kind,pc,a,q in effects
        if kind=='w' and B+0x3d0000<=a<entry['sp']]
    lo=min(a for a,n in stack)-B;hi=max(a+n for a,n in stack)-B
    assert bytes(ram[:lo])==expected[:lo] and bytes(ram[hi:])==expected[hi:]
    native=[(a,bytes.fromhex(q))for kind,pc,a,q in effects
        if kind=='w' and not B+lo<=a<B+hi]
    def beats(rows):return[(a+i,v)for a,q in rows for i,v in enumerate(q)]
    assert beats(writes)==beats(native)
    (out/'c-persistent.ram.bin').write_bytes(ram)
    integer=lambda data,off,n=8:int.from_bytes(data[off:off+n],'little')
    fields={f'+{off:x}':dict(address=hex(B+0x9c030+off),
        before=hex(integer(before,0x9c030+off)),after=hex(integer(expected,0x9c030+off)))
        for off in (0x420,0x428,0x430)}
    alias=dict(table_physical='0x8001ac000',region_virtual=hex(B+0x16c000),
        existing_linear_virtual=hex(B+0x1ac000),slot=hex(result.pte_slot),
        translated_slot_value=hex(result.pte),
        existing_linear_slot_value=hex(integer(before,0x1ae2e8)),
        aliases_projected=False)
    c=dict(result='PASS',stop_pc=hex(result.allocation.stop_pc),diagnostic_call=hex(result.diagnostic_call),
        diagnostic_format=hex(result.diagnostic_format),pte_slot=hex(result.pte_slot),pte=hex(result.pte),
        lookup_levels=result.lookup_levels,persistent_ram_and_ordered_writes_equal=True,
        excluded_actual_stack_write_interval=[hex(B+lo),hex(B+hi)],target_replayed=False,
        c_valid_leaf_boundary=hex(B+0x87908))
    visited=json.loads((out/'visited-pcs.json').read_text())
    checks=dict(raw,result='PASS',c=c,unique_executed_original_words=len(set(visited)),
        pool2_used=dict(before=integer(before,0x59204,4),after=integer(expected,0x59204,4)),
        allocated_page=dict(index=109,physical='0x8001b4000',virtual=hex(B+0x174000),
            metadata_kind_address=hex(B+0x1806d2),kind=expected[0x1806d2],zeroed_bytes=0x4000),
        cpu_fields=fields,table_alias_observation=alias,
        next='invalid level3 PTE in current saved VA backing;947d4 diagnostic service; CPU stack publishers not reached')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',output=str(out),instructions=raw['instructions'],
        stop=raw['stop'],c_persistent_ram=True,stack_stores=raw['actual_stack_stores'],table_alias_observation=alias)))


def prepare(a):
    saved=json.loads(a.checkpoint.read_text())
    # The caller restore routine checks its natural896c0 entry. Reuse only its
    # saved-world construction with that source, then install the new snapshot.
    parent=Path(saved['cpu_caller']['source_checkpoint'])
    from types import SimpleNamespace
    p,old,_=restore_caller(SimpleNamespace(checkpoint=parent,artifact_root=a.artifact_root))
    p.backing.data[:]=(a.checkpoint.parent/saved['ram']['path']).read_bytes()
    frame=copy.deepcopy(saved['frame']);frame['q']=[bytes.fromhex(q)for q in frame['q']]
    p.state.clear();p.state.update(frame)
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    arch=CPUStackArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=copy.deepcopy(saved['cpu_register_context']),finite=p.finite,
        pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory)
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(getattr(old,name)))
    p.route.a=arch;arch.token=p.token
    assert p.state['pc']==ENTRY and p.state['x'][:3]==[1,1,2]
    return p,arch,saved


def target(a,out):
    p,arch,saved=prepare(a);initial=copy.deepcopy(p.state);before=bytes(p.backing.data);first=len(p.domain.events)
    (out/'entry.ram.bin').write_bytes(before)
    (out/'entry.json').write_text(json.dumps(dict(initial,q=[q.hex()for q in initial['q']]),indent=2)+'\n')
    try:resume(p.route,p.token,limit=1000000)
    except Exception as exc:
        assert hasattr(exc,'pc')and hasattr(exc,'why')
        boundary=exc.pc if exc.pc>=B else B+exc.pc;stop=dict(pc=hex(boundary),reason=exc.why)
    else:raise AssertionError('expected a real missing architecture/resource boundary')
    # Preserve the exact native stop before any oracle or expectation check.
    (out/'native-stop.json').write_text(json.dumps(stop,indent=2)+'\n')
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=dict(p.state,q=[q.hex()for q in p.state['q']]),
        ram=dict(base=hex(B),path='continued.ram.bin'),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        fetch_token=p.token,finite_context=p.finite.context,finite_entries=p.finite.entries,
        finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline,
        maintenance=dict(local_epoch=arch.local_epoch,window=arch.window,last_dsb=arch.last_dsb,
            completed_requests=arch.completed_requests,layout_dmb=arch.layout_dmb,unmap_window=arch.unmap_window),
        cpu_stack=dict(source_checkpoint=str(a.checkpoint),entry=hex(ENTRY),stop=stop,
            added_pool_or_tlb_inputs=False),source='actual caller87334(1,1,2) on the saved boot layout, no additional inventory')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    key=lab_config();ka=dict(key,key_name='APIA',enia=key['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    original,frame,effects,visited,auth=raw_original(before,initial,key,ka,arch.code_words,boundary)
    assert {k:p.state[k]for k in frame}==frame and bytes(p.backing.data)==original
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    def beats(rows):return[(k,pc,a+i,v)for k,pc,a,q in rows for i,v in enumerate(bytes.fromhex(q))]
    assert beats(native)==beats(effects)
    (out/'raw-effects.json').write_text(json.dumps(effects)+'\n')
    (out/'visited-pcs.json').write_text(json.dumps([hex(pc)for pc in visited])+'\n')
    allocations=[e for e in p.domain.events[first:]if e['kind']=='cpu-stack-actual-allocation-entry']
    stores=[dict(pc=hex(pc),address=hex(address),value=q)for kind,pc,address,q in effects if kind=='w'and pc in STACK_STORES]
    result=dict(result='RAW_PASS',new_cases=1,instructions=len(visited),stop=stop,
        raw_full_frame_ram_ordered_bytes_equal=True,actual_allocations=allocations,actual_stack_stores=stores,
        source_checkpoint=str(a.checkpoint),added_inventory=[],old_cpu_or_caller_checks_rerun=False)
    (out/'raw-checks.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result='RAW_PASS',output=str(out),instructions=len(visited),stop=stop,stack_stores=stores)))
    compare_recorded(out)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-cpu-caller/20261210T095417.259880Z/continued.json')
    parser.add_argument('--compare-recorded',type=Path)
    a=parser.parse_args()
    if a.compare_recorded:compare_recorded(a.compare_recorded);sys.exit(0)
    out=ROOT/'runs/sptm-cpu-stack'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='existing87334 body consumes the actual next pool page and reaches CPU stack publishers or its first real unsupported dependency',
        expected='preserve any counter/metadata/PTE effects and stop at the actual missing architecture/resource; no new inventory; raw/C agree',
        reject='host-filled pages/CPU fields, fabricated service success, replayed oldCPU/caller cases'),indent=2)+'\n')
    try:target(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
