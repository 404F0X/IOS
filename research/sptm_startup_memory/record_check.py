"""New staged pool0 record-table producer on the saved real DT consumer RAM."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm import adapter
from research.sptm_startup_memory.check import prepare,ARENA,METADATA,Services,Result,Read,Write,Service
from research.sptm_startup_memory.device_tree import DeviceTreeArch,B
from research.sptm_startup_memory.record_table import RecordTableMixin,resume,ENTRY,BOUNDARY
from research.sptm_startup_memory.record_words import WORDS
from research.sptm_startup_memory.sort_check import raw_original,state_json

RECORD_PA=0x280000
RECORD_VA=B+0x50000


class Arch(RecordTableMixin,DeviceTreeArch):pass


def restore(a):
    saved=json.loads(a.checkpoint.read_text())
    ram=(a.checkpoint.parent/saved['ram']['path']).read_bytes()
    p,_,old,key=prepare(adapter.load_artifacts(a.artifact_root),mmu=True)
    p.backing.data[:]=ram
    frame=copy.deepcopy(saved['frame']);frame['q']=[bytes.fromhex(q) for q in frame['q']]
    p.state.clear();p.state.update(frame)
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    p.token.clear();p.token.update(saved['fetch_token'])
    p.finite.context.clear();p.finite.context.update(copy.deepcopy(saved['finite_context']))
    p.finite.entries[:]=copy.deepcopy(saved['finite_entries'])
    p.finite.accesses[:]=copy.deepcopy(saved['finite_accesses'])
    p.finite.requests[:]=copy.deepcopy(saved['finite_requests'])
    old.pipeline_arch.pipeline.clear();old.pipeline_arch.pipeline.update(copy.deepcopy(saved['pipeline']))
    ka=dict(key,key_name='APIA',enia=key['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    arch=Arch(old.pipeline_arch,p.bank_arch,p.memory,p.state,key_b=key,key_a=ka,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory)
    p.route.a=arch
    # Restore the startup executor's saved epoch. Its published epochs after
    # local maintenance are separate from the older owner's ISB wrapper.
    maintenance=saved['maintenance']
    arch.local_epoch=maintenance['local_epoch'];arch.token=p.token
    arch.window=maintenance['window'];arch.last_dsb=maintenance['last_dsb']
    arch.completed_requests=copy.deepcopy(maintenance['completed_requests'])
    arch.unmap_window=copy.deepcopy(maintenance.get('unmap_window'))
    arch.admit_compiled_fetch(p.state['pc'],p.token,p.state)
    return p,arch,key,ka


def phase(p,arch,kb,ka,boundary,name,out):
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state);first=len(p.domain.events)
    try:outcome=resume(p.route,p.token,return_pc=boundary)
    except BaseException:
        (out/(name+'-partial.json')).write_text(json.dumps(dict(frame=state_json(p.state),tail=p.domain.events[-100:]),indent=2)+'\n');raise
    raw,frame,effects,visited,auth=raw_original(before,initial,kb,ka,code_words=arch.code_words,boundary=boundary)
    assert {k:p.state[k] for k in frame}==frame,name+' all Frame'
    assert bytes(p.backing.data)==raw,name+' complete RAM'
    native=[[('w' if e['kind']=='write' else 'r'),e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:] if e['kind'] in ('read','write','completed-acquire') and e['address']!=e['pc']]
    beats=lambda rows:[(kind,pc,a+i,v)for kind,pc,a,data in rows for i,v in enumerate(bytes.fromhex(data))]
    assert beats(native)==beats(effects),name+' all ordered access bytes'
    (out/(name+'-raw-effects.json')).write_text(json.dumps(effects)+'\n')
    return dict(name=name,result='PASS',outcome=outcome,instructions=len(visited),data_effects=len(effects))


def readable(lib,data):
    ram=bytearray(data);calls=[]
    def integer(a,n=8):return int.from_bytes(ram[a-B:a-B+n],'little')
    def put(a,v,n=8):ram[a-B:a-B+n]=v.to_bytes(n,'little')
    @Read
    def read(ctx,a,out,n):
        assert B<=a<=B+len(ram)-n
        C.memmove(out,bytes(ram[a-B:a-B+n]),n);return 0
    @Write
    def write(ctx,a,source,n):
        assert B<=a<=B+len(ram)-n
        ram[a-B:a-B+n]=C.string_at(source,n);return 0
    @Service
    def service(ctx,pc,x0,x1,out):
        calls.append([pc,x0,x1])
        assert pc==B+0x877a8
        table=integer(B+0x5bb30)
        for level in (1,2,3):
            shift=integer(B+0xfc80+level*0x38+0x10);mask=integer(B+0xfc80+level*0x38+0x18)
            slot=ARENA+table-0x200000+((x0&mask)>>shift)*8
            pte=integer(slot);assert pte&3==3
            if level<3:table=pte&0xfffffffff000
        put(slot,(pte&0xff9fffffffffff23)|((x1<<4)&0xc0)|((x1&3)<<53))
        out[0]=0;return 0
    services=Services(None,read,write,service);result=Result()
    rc=lib.sptm_record_table_publish(C.byref(services),B,C.byref(result))
    assert rc==0,(rc,result.stop_pc)
    return ram,services,result,calls,(read,write,service)


def run(a,out):
    p,arch,kb,ka=restore(a)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    sources=images(a.artifact_root)
    for pc,(word,_) in WORDS.items():assert image_read(sources,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    inputs=[]
    def seed(address,value,n=8,reason=''):
        data=value if isinstance(value,bytes) else value.to_bytes(n,'little')
        before=p.backing.data[address-B:address-B+len(data)].hex()
        p.memory.write(0,address,data)
        inputs.append(dict(address=hex(address),before=before,value=data.hex(),reason=reason))
    assert p.state['pc']==B+0x8a264 and p.backing.integer(B+0x594d0)==0
    page_before=bytes(p.backing.data[0x50000:0x54000])
    assert page_before==bytes(0x4000),'explicit pool0 reservation requires an initially empty page'
    # Source and checkpoint show the chosen __DATA_CONST padding page is empty.
    # This is a declared stage reservation, not a recovered M4 pool0 address.
    assert image_read(sources,RECORD_VA,0x4000)==bytes(0x4000)
    seed(B+0x59208,32,4,'explicit missing pool0 first page; actual producer chooses pool0')
    seed(B+0x5920c,0,4,'explicit pool0 initially unused')
    seed(B+0x5bb48,0x284000,reason='explicit enlarged physical inventory; changes later overlap bounds')
    seed(B+0xa5a58,2,4,'complete existing arena row plus reserved pool0 alias row')
    seed(B+0xa5a78,RECORD_PA,reason='reserved pool0 physical page, separate from pool2')
    seed(B+0xa5a80,RECORD_VA,reason='declared empty boot page below actual pool0 limit B58000')
    seed(B+0xa5a88,1,4,'one reserved pool0 alias page')
    seed(B+0xa5a8c,0,4,'explicit complete region row padding')
    shift=p.backing.integer(B+0xfc80+3*0x38+0x10);mask=p.backing.integer(B+0xfc80+3*0x38+0x18)
    slot=ARENA+0x60000+((RECORD_VA&mask)>>shift)*8
    assert p.backing.integer(slot)==0
    seed(slot,RECORD_PA|0xff,reason='explicit initial leaf for reserved boot page')
    refcount=METADATA+((0x260000-0x200000)>>14)*16+8
    seed(refcount,p.backing.integer(refcount,2)+1,2,'initial root L3 gains declared pool0 alias')
    entry=copy.deepcopy(p.finite.entries[0]);entry.update(id='record-pool0-reserved-leaf',va=RECORD_VA,valid=True)
    p.finite.entries.append(entry)
    consumer=copy.deepcopy(p.state);banks=copy.deepcopy(p.bank_arch.stack_context)
    before_identity=id(p.state),id(p.backing),id(p.memory),id(p.domain),id(p.finite)
    p.state['pc']=ENTRY;p.state['x'][21]=B+0xa53f8;p.state['x'][24]=B+0xa5000
    arch.set_sp(ENTRY,B+0xd8000)
    data=bytes(p.backing.data)
    (out/'producer-entry.ram.bin').write_bytes(data)
    (out/'producer-entry.json').write_text(json.dumps(state_json(p.state),indent=2)+'\n')
    phases=[phase(p,arch,kb,ka,BOUNDARY,'record-producer',out)]
    assert p.state['x'][22]==RECORD_PA
    assert p.backing.integer(B+0x594d0)==RECORD_VA
    assert p.backing.integer(B+0xa53f8)==0x342
    assert p.backing.integer(B+0x5920c,4)==1 and p.backing.integer(B+0x59204,4)==22
    assert bytes(p.backing.data[0x50000:0x54000])==bytes(0x4000)
    lib_path=out/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(lib_path),
        str(Path(__file__).with_name('allocator.c')),str(Path(__file__).with_name('record_table.c'))],check=True)
    lib=C.CDLL(str(lib_path));lib.sptm_record_table_publish.argtypes=[C.POINTER(Services),C.c_uint64,C.POINTER(Result)]
    lib.sptm_record_first_range.argtypes=[C.POINTER(Services),C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint32]
    model,services,cresult,calls,callbacks=readable(lib,data)
    for address,n in ((B+0x5920c,4),(B+0x594d0,8),(B+0xa53f8,8),(METADATA,0x1000),(slot,8),(RECORD_VA,0x4000)):
        assert bytes(p.backing.data[address-B:address-B+n])==bytes(model[address-B:address-B+n]),hex(address)
    # The existing8a264 Frame already lost its count register to pointer math.
    # Re-enter the same first record's read-only validation at8a2a0, so all
    # derived pointers are recomputed by target words after real publication.
    p.state.clear();p.state.update(consumer);p.bank_arch.stack_context=banks
    p.state['pc']=B+0x8a2a0
    phases.append(phase(p,arch,kb,ka,B+0x8a27c,'record-consumer',out))
    assert lib.sptm_record_first_range(C.byref(services),B,0,p.state['x'][0],p.state['x'][1])==0
    assert bytes(p.backing.data[0x50000:0x54000])==bytes(model[0x50000:0x54000])
    assert before_identity==(id(p.state),id(p.backing),id(p.memory),id(p.domain),id(p.finite))
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    saved=dict(frame=dict(p.state,q=[q.hex() for q in p.state['q']]),ram=dict(base=hex(B),path='continued.ram.bin'),
        stack_banks=p.bank_arch.stack_context,execution_context=p.context,fetch_token=p.token,
        finite_context=p.finite.context,finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,
        finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline,
        maintenance=dict(window=arch.window,unmap_window=arch.unmap_window,local_epoch=arch.local_epoch,
            last_dsb=arch.last_dsb,completed_requests=arch.completed_requests),explicit_inputs=inputs)
    (out/'continued.json').write_text(json.dumps(saved,indent=2)+'\n')
    report=dict(result='PASS',new_cases=1,uid=os.getuid(),prior_checkpoint=str(a.checkpoint),phases=phases,
        source_words=len(WORDS),source_enclosing_function='88770..89d5c; normal RETAB89a8c',
        producer='88d10..88d94; 87334(kind2,pages1,pool0); X22 physical result',
        physical=hex(RECORD_PA),published=hex(RECORD_VA),flags='0x302->0x342',pool0_used=1,pool2_used=22,
        empty_static_and_checkpoint_page=True,c_model_persistent_state_equal=True,
        complete_raw_frame_ram_access_bytes_equal=True,model_mapping_services=calls,
        stage='late insertion of earlier producer on auxiliary stack; original88770 order not connected',
        stage_registers=dict(pc=hex(ENTRY),x21=hex(B+0xa53f8),x24=hex(B+0xa5000),sp=hex(B+0xd8000)),
        input_changes=inputs,next='8a27c BL8829c real I/O mapping helper; first16B record written',
        first_record=p.backing.data[0x50000:0x50010].hex())
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,phases=phases,table=hex(RECORD_VA),output=str(out))))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-startup-dt/20261210T075516.435460Z/continued.json')
    a=p.parse_args();out=ROOT/'runs/sptm-record-table'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
