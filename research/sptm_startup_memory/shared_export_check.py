"""One new original-word/C export case on the accepted88770 metadata RAM."""
import argparse
import copy
import ctypes as C
from collections import Counter,defaultdict
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import adapter
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm_startup_memory.boot_layout_check import phase
from research.sptm_startup_memory.shared_export import SharedExportArch,B,ENTRY,BOUNDARY,ARGS,FIELDS
from research.sptm_startup_memory.shared_export_words import WORDS,SPANS
from research.sptm_startup_memory.sort_check import state_json

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write)]
class Result(C.Structure):
    _fields_=[('stop_pc',U),('fault_pc',U)]


def restore(a):
    saved=json.loads(a.checkpoint.read_text())
    p=prepare_owner_return(adapter.load_artifacts(a.artifact_root))
    p.backing.data[:]=(a.checkpoint.parent/saved['ram']['path']).read_bytes()
    frame=copy.deepcopy(saved['frame']);frame['q']=[bytes.fromhex(v)for v in frame['q']]
    p.state.clear();p.state.update(frame)
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    p.token.clear();p.token.update(saved['fetch_token'])
    p.finite.context.clear();p.finite.context.update(copy.deepcopy(saved['finite_context']))
    p.finite.entries[:]=copy.deepcopy(saved['finite_entries'])
    p.finite.accesses[:]=copy.deepcopy(saved['finite_accesses'])
    p.finite.requests[:]=copy.deepcopy(saved['finite_requests'])
    pipeline=p.route.a
    pipeline.pipeline.clear();pipeline.pipeline.update(copy.deepcopy(saved['pipeline']))
    kb=lab_config();ka=dict(kb,key_name='APIA',enia=kb['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    inventory=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete',other_async_operations=[])
    arch=SharedExportArch(pipeline,p.bank_arch,p.memory,p.state,key_b=kb,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=pipeline,scope_inventory=inventory)
    p.route.a=arch
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(saved['maintenance'][name]))
    arch.token=p.token
    # These are live address registers at the actual constructor suffix. No
    # source global, result field, metadata row or physical address is seeded.
    p.state['pc']=ENTRY
    for register,offset in((8,0xa5070),(19,0x59000),(20,0x5b000)):
        p.state['x'][register]=B+offset
    arch.admit_compiled_fetch(ENTRY,p.token,p.state)
    return p,arch,kb,ka,saved


def compare_c(out,initial,target,effects):
    so=out/'shared_export.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('shared_export.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_shared_export.argtypes=[C.POINTER(Services),U,C.POINTER(Result)]
    ram=bytearray(initial);accesses=[];errors=[]
    @Read
    def read(ctx,address,value,n):
        if not B<=address<=B+len(ram)-n:errors.append(['read',hex(address),n]);return -1
        data=bytes(ram[address-B:address-B+n]);C.memmove(value,data,n)
        accesses.append(['r',address,data.hex()]);return 0
    @Write
    def write(ctx,address,value,n):
        if not B<=address<=B+len(ram)-n:errors.append(['write',hex(address),n]);return -1
        data=C.string_at(value,n);ram[address-B:address-B+n]=data
        accesses.append(['w',address,data.hex()]);return 0
    services=Services(None,read,write);result=Result()
    rc=lib.sptm_shared_export(C.byref(services),B,C.byref(result))
    assert rc==0 and result.stop_pc==BOUNDARY and not result.fault_pc and not errors
    assert bytes(ram)==target,'C complete RAM'
    def beats(rows):
        return[(kind,address+i,v)for kind,address,data in rows for i,v in enumerate(bytes.fromhex(data))]
    assert beats(accesses)==beats([[kind,address,data]for kind,pc,address,data in effects]),'C ordered access bytes'
    (out/'c-accesses.json').write_text(json.dumps(accesses)+'\n')
    return dict(result=rc,stop_pc=hex(result.stop_pc),complete_ram_ordered_bytes_equal=True)


def producer_evidence(prior,data):
    def get(off,n=8):return int.from_bytes(data[off:off+n],'little')
    phys=get(0x5bb40);end=get(0x5bb48);metadata=get(0x594e0)
    size=((end-phys)>>14)*16
    rows=data[metadata-B:metadata-B+size]
    writers=defaultdict(lambda:dict(events=0,bytes=0,byte_offsets=set()))
    global_writes=[]
    for name in('layout-metadata-root-producer','layout-mapping-continuation'):
        for kind,pc,address,value in json.loads((prior/(name+'-raw-effects.json')).read_text()):
            if kind!='w':continue
            n=len(bytes.fromhex(value))
            if address<metadata+size and metadata<address+n:
                record=writers[pc];record['events']+=1;record['bytes']+=n
                record['byte_offsets'].update((address+i-metadata)%16 for i in range(n))
            if address in(B+0x594e0,B+0x594d0,B+0x5bb30,B+0x594c8):
                global_writes.append(dict(phase=name,pc=hex(pc),address=hex(address),value=value))
    return dict(source='accepted saved original-word accesses; no producer re-execution',
        physical_start=hex(phys),physical_end=hex(end),dense_rows=hex(metadata),row_count=len(rows)//16,
        inflight_halfword_histogram=dict(Counter(int.from_bytes(rows[i:i+2],'little')for i in range(0,len(rows),16))),
        kind_byte_histogram=dict(Counter(rows[2::16])),global_writes=global_writes,
        dense_writes=[dict(pc=hex(pc),events=v['events'],bytes=v['bytes'],byte_offsets=sorted(v['byte_offsets']))
            for pc,v in sorted(writers.items())],
        layout_producers=dict(pointer='88af8 (pre-MMU);89428 (later alias)',
            initial_zero='88bac ->6dcbc ->6b9e0/shared tail',
            descriptor_kind='88c08; pool metadata88c68/6c/70/74 or88ca0',
            root_metadata='88db0 byte+a;88dc0 release byte+9',
            sparse_pointer='88d84 (pre-MMU);89488 (later alias)',root_pa='88da8'))


def run(a,out):
    p,arch,kb,ka,saved=restore(a)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    sources=images(a.artifact_root)
    for pc,(word,_)in WORDS.items():assert image_read(sources,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    report,before,initial=phase(p,arch,kb,ka,BOUNDARY,'metadata-export',out)
    effects=json.loads((out/'metadata-export-raw-effects.json').read_text())
    readable=compare_c(out,before,bytes(p.backing.data),effects)
    # Execute the next instruction through the finite architecture model only.
    # Its real unsupported timer read must remain at760f0 with unchanged RAM.
    from research.sptm_startup_memory.boot_layout import resume
    try:resume(p.route,p.token)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(BOUNDARY,BOUNDARY-B)
        assert getattr(exc,'why',None)=='NEED_STARTUP_ARCH_REGISTER_cntvctss_el0'
        stop=exc.why
    else:raise AssertionError('missing architectural timer boundary')
    assert bytes(p.backing.data)!=b'' and bytes(p.backing.data)==compare_bytes(out,'metadata-export-entry.ram.bin',effects)
    data=bytes(p.backing.data)
    fields=[dict(args_offset=hex(off),size=n,store_pc=hex(B+pc),source=hex(B+source)if source else None,
        name=name,value=hex(int.from_bytes(data[ARGS-B+off:ARGS-B+off+n],'little')))
        for off,n,pc,source,name in FIELDS]
    evidence=producer_evidence(a.checkpoint.parent,before)
    (out/'producer-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    (out/'fields.json').write_text(json.dumps(fields,indent=2)+'\n')
    (out/'continued.ram.bin').write_bytes(data)
    checkpoint=copy.deepcopy(saved)
    checkpoint.update(frame=state_json(p.state),ram=dict(base=hex(B),path='continued.ram.bin'),
        stack_banks=p.bank_arch.stack_context,execution_context=p.context,fetch_token=p.token,
        finite_context=p.finite.context,finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,
        finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline,
        args=hex(ARGS),libsptm_args=hex(ARGS+0xd0),args_exported_offsets=[hex(row[0])for row in FIELDS],
        staged_entry=dict(pc=hex(ENTRY),registers={'x8':hex(B+0xa5070),'x19':hex(B+0x59000),'x20':hex(B+0x5b000)},
            source_checkpoint=str(a.checkpoint),reason='required loader queries precede this independently staged suffix'),
        remaining_constructor_inputs=['selected CPU context+e38','TXM-ro','BootKC-ro','BootKC-le','CNTVCTSS_EL0'],
        source='same88770 RAM/Frame/domain; explicit constructor suffix register ABI')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,phase=report,c=readable,stop=stop,
        old376152_prefix_rerun=False,source_checkpoint=str(a.checkpoint),entry=hex(ENTRY),boundary=hex(BOUNDARY),
        full_constructor_executed=False,spans=SPANS,source_words=len(WORDS),fields=fields,
        metadata=evidence,libsptm_args=hex(ARGS+0xd0),explicit_ram_inputs=[],
        remaining=checkpoint['remaining_constructor_inputs'])
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,output=str(out),args=hex(ARGS),libsptm_args=hex(ARGS+0xd0),boundary=hex(BOUNDARY))))


def compare_bytes(out,name,effects):
    data=bytearray((out/name).read_bytes())
    for kind,pc,address,value in effects:
        if kind=='w':data[address-B:address-B+len(bytes.fromhex(value))]=bytes.fromhex(value)
    return bytes(data)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z/continued.json')
    a=parser.parse_args()
    out=ROOT/'runs/sptm-shared-export'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='actual88770 dense metadata and globals feed the real75e14 export suffix without result seeding',
        expected='76024..760ec publishes version3 and pointers; original words/C fullRAM/access bytes agree;760f0 strict timer stop',
        reject='different pointer/row bytes, added host RAM values or leaving original closure'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
