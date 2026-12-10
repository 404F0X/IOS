"""Only fourteen new tail instructions from the saved89e4c producer stop."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm.owner_pac import authenticate48
from research.sptm_startup_memory.cpu_constructor_input_check import prepare as prepare_source,raw
from research.sptm_startup_memory.cpu_constructor_tail import CPUConstructorTailArch,B,CPU_ARRAY,ENTRY,RETURN,SIGN,TAIL_WORDS
from research.sptm_startup_memory.boot_layout import resume

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_void_p,U)
ArchRead=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint32,C.c_char_p,C.POINTER(U))
Authenticate=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
class Frame(C.Structure):
    _fields_=[('x',U*31),('q',(C.c_ubyte*16)*32),('sp',U),('pc',U),('nzcv',U)]
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('arch_read',ArchRead),('authenticate',Authenticate)]
class Result(C.Structure):_fields_=[('stop_pc',U),('reason',C.c_uint32)]


def restore(a):
    saved=json.loads(a.checkpoint.read_text());source=Path(saved['source_checkpoint'])
    p,old,key,base=prepare_source(SimpleNamespace(checkpoint=source,artifact_root=a.artifact_root))
    p.backing.data[:]=(a.checkpoint.parent/saved['ram']['path']).read_bytes()
    frame=copy.deepcopy(saved['frame']);frame['q']=[bytes.fromhex(q)for q in frame['q']]
    p.state.clear();p.state.update(frame)
    p.bank_arch.stack_context['sp_banks'][frame['active_sp_bank']]=frame['sp']
    arch=CPUConstructorTailArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory,register_projection=old.register_projection)
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(getattr(old,name)))
    p.route.a=arch;arch.token=p.token
    entry=json.loads((a.checkpoint.parent/'cpu-producer-entry.json').read_text())
    effects=json.loads((a.checkpoint.parent/'cpu-producer-raw-effects.json').read_text())
    address=frame['sp']+0x48
    candidates=[row for row in effects if row[0]=='w'and row[1]==B+0x89d68 and row[2]==address]
    assert len(candidates)==1 and len(bytes.fromhex(candidates[0][3]))==8
    receipt=dict(pc=B+0x89d68,address=address,value=int.from_bytes(bytes.fromhex(candidates[0][3]),'little'))
    arch.restore_produced_pac_context(entry_sp=entry['sp'],saved_lr=receipt['value'],receipt=receipt)
    return p,arch,key,base,receipt,entry['sp']


def c_frame(state):
    f=Frame()
    for i,v in enumerate(state['x']):f.x[i]=v
    for i,q in enumerate(state['q']):
        for j,v in enumerate(q):f.q[i][j]=v
    for name in('sp','pc','nzcv'):setattr(f,name,state[name])
    return f


def readable(out,data,initial,key,sample,receipt,entry_sp):
    so=out/'cpu_constructor_tail.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('cpu_constructor_tail.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_cpu_constructor_tail.argtypes=[C.POINTER(Services),U,C.POINTER(Frame),C.POINTER(Result)]
    empty=Services(None,Read(),Write(),ArchRead(),Authenticate());f=c_frame(initial);prior=bytes(f);result=Result()
    rc=lib.sptm_cpu_constructor_tail(C.byref(empty),B,C.byref(f),C.byref(result))
    assert rc==1 and result.reason==1 and result.stop_pc==ENTRY and bytes(f)==prior
    missing=dict(pc=hex(result.stop_pc),reason='CPU_TAIL_NEED_ARCH_SAMPLE',frame_unchanged=True,callbacks_absent=True)
    ram=bytearray(data);effects=[];operations=[];errors=[]
    @Read
    def read(ctx,pc,address,value,n):
        if not B<=address<=B+len(ram)-n:errors.append(['read',hex(address),n]);return -1
        q=bytes(ram[address-B:address-B+n]);C.memmove(value,q,n);effects.append(['r',pc,address,q.hex()]);return 0
    @Write
    def write(ctx,pc,address,value,n):
        if not B<=address<=B+len(ram)-n:errors.append(['write',hex(address),n]);return -1
        q=C.string_at(value,n);ram[address-B:address-B+n]=q;effects.append(['w',pc,address,q.hex()]);return 0
    @ArchRead
    def arch_read(ctx,pc,word,name,value):
        if(pc,word,name)!=(ENTRY,sample['word'],b'mpidr_el1'):errors.append('architecture sample mismatch');return -2
        value[0]=sample['value'];operations.append(dict(pc=hex(pc),register='mpidr_el1',value=hex(value[0])));return 0
    @Authenticate
    def authenticate(ctx,pc,pointer,modifier,value):
        if(pc,pointer,modifier)!=(B+0x89e80,receipt['value'],entry_sp):errors.append('PAC context mismatch');return -3
        target,ok=authenticate48(pointer,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
        if not ok or target!=RETURN:errors.append('PAC authentication failure');return -4
        value[0]=target;return 0
    services=Services(None,read,write,arch_read,authenticate);frame=c_frame(initial);result=Result()
    rc=lib.sptm_cpu_constructor_tail(C.byref(services),B,C.byref(frame),C.byref(result))
    assert rc==0 and not result.reason and result.stop_pc==RETURN and not errors
    output=dict(x=list(frame.x),q=[bytes(q)for q in frame.q],sp=frame.sp,pc=frame.pc,nzcv=frame.nzcv)
    (out/'c-effects.json').write_text(json.dumps(effects)+'\n')
    return bytes(ram),output,effects,operations,missing


def run(a,out):
    p,arch,key,base,receipt,entry_sp=restore(a)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for off,(word,text)in TAIL_WORDS.items():assert image_read(source,B+off,4)==word.to_bytes(4,'little')
    initial=copy.deepcopy(p.state);before=bytes(p.backing.data)
    (out/'entry.json').write_text(json.dumps(dict(initial,q=[q.hex()for q in initial['q']]),indent=2)+'\n')
    (out/'entry.ram.bin').write_bytes(before)
    try:resume(p.route,p.token,limit=30)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(ENTRY,ENTRY-B)
        assert getattr(exc,'why',None)=='NEED_EXPLICIT_CPU_CONSTRUCTOR_TAIL_ARCH_SAMPLE'
        assert p.state==initial and bytes(p.backing.data)==before
        missing=dict(pc=hex(ENTRY),reason=exc.why,full_frame_ram_unchanged=True)
    else:raise AssertionError('missing architectural input must stop')
    sample=dict(pc=ENTRY,word=TAIL_WORDS[0x89e4c][0],register='mpidr_el1',value=0x80000000)
    arch.architectural_reads=dict(complete=True,world_bank=p.context['bank'],
        provenance=dict(kind='LAB',description='declared synthetic CPU0 MPIDR observation; no device-register claim'),
        cpu_binding=dict(cpu_pointer=CPU_ARRAY,logical_index=0,mpidr_el1=sample['value']),samples=[sample])
    first=len(p.domain.events)
    outcome=resume(p.route,p.token,boundary=RETURN,limit=30)
    original,frame,effects,visited,observations=raw(before,initial,key,arch.code_words,RETURN,
        {(ENTRY,sample['word'],'mpidr_el1'):sample['value']})
    assert len(visited)==14 and {k:p.state[k]for k in frame}==frame
    assert bytes(p.backing.data)==original
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write')and e['pc']!=e['address']]
    def beats(rows):return[(k,pc,a+i,v)for k,pc,a,q in rows for i,v in enumerate(bytes.fromhex(q))]
    assert beats(native)==beats(effects),'native/original ordered bytes'
    (out/'raw-effects.json').write_text(json.dumps(effects)+'\n')
    model,cframe,ceffects,cobservations,cmissing=readable(out,before,initial,key,sample,receipt,entry_sp)
    assert model==bytes(p.backing.data)and {k:p.state[k]for k in cframe}==cframe
    assert ceffects==effects and cobservations==observations
    allowed={0xa53f2,0xa53f3,CPU_ARRAY-B+2}
    differences=[i for i,(x,y)in enumerate(zip(before,original))if x!=y]
    assert set(differences)<=allowed
    assert p.state['pc']==RETURN and p.state['sp']==entry_sp and not arch.local_signers[SIGN]
    fields=dict(cluster_mask_before=hex(int.from_bytes(before[0xa53f2:0xa53f4],'little')),
        cluster_mask_after=hex(p.backing.integer(B+0xa53f2,2)),
        cpu_flag_before=before[CPU_ARRAY-B+2],cpu_flag_after=p.backing.integer(CPU_ARRAY+2,1),
        cpu_e38=hex(p.backing.integer(CPU_ARRAY+0xe38)),arena_pa=hex(p.backing.integer(B+0x59268)))
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    checkpoint=copy.deepcopy(base);checkpoint.update(frame=dict(p.state,q=[q.hex()for q in p.state['q']]),
        ram=dict(base=hex(B),path='continued.ram.bin'),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        cpu_constructor_tail=dict(source_checkpoint=str(a.checkpoint),entry=hex(ENTRY),return_pc=hex(RETURN),
            architectural_reads=arch.architectural_reads,produced_pac_receipt=receipt,
            original_sp=hex(entry_sp),signer_consumed=True,full_cpu_initializer_returned=True),
        remaining_constructor_inputs=['TXM-ro','BootKC-ro','BootKC-le','CNTVCTSS_EL0'],
        source='same saved CPU producer, fourteen-instruction LAB-MPIDR tail, real authenticated return')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,source_checkpoint=str(a.checkpoint),old_prefix_or_constructor_rerun=False,
        reused_function_words=95,executed_tail_words=len(visited),missing_input=missing,c_missing_input=cmissing,
        full_frame_ram_ordered_bytes_equal=True,c_full_frame_ram_ordered_bytes_equal=True,
        architectural_reads=arch.architectural_reads,raw_observations=observations,fields=fields,
        produced_pac_receipt=receipt,pac_context_restored_without_prologue_execution=True,
        return_state=dict(pc=hex(p.state['pc']),sp=hex(p.state['sp']),authenticated=True,remaining_signers=0),
        remaining='real MPIDR observation is unknown; caller896c0 and complete75e14 are outside this tail case')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,tail_words=14,output=str(out),return_pc=hex(RETURN),fields=fields)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-cpu-constructor-input/20261210T093507.860421Z/cpu-producer-checkpoint.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-cpu-constructor-tail'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='one explicit CPU0 MPIDR sample lets the saved89d5c tail update its halfword and return through the already produced PAC frame',
        expected='missing sample stops89e4c unchanged; LAB MPIDR80000000 tail updatesa53f2/CPU+2 and authenticates896c0; independent C and original words agree',
        reject='replayed producer/body, fabricated CPU/arena/region, stripped LR, different Frame/RAM/access order'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
