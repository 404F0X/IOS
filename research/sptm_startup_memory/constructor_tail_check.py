"""New tail only: missing sample stop, explicit LAB sample, real PAC return."""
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
from research.sptm import event5,adapter
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm.owner_pac import authenticate48
from research.sptm_startup_memory.sort_check import state_json
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.constructor_tail import ConstructorTailArch,B,ENTRY,RETURN
from research.sptm_startup_memory.constructor_tail_words import WORDS,SPANS
import unicorn
from unicorn import arm64_const as A

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_void_p,U)
ArchRead=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint32,C.c_char_p,C.POINTER(U))
PAC=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,U,U,C.POINTER(U))
class Frame(C.Structure):_fields_=[('x',U*31),('sp',U),('pc',U),('nzcv',U)]
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('arch_read',ArchRead),('pac',PAC)]
class Result(C.Structure):_fields_=[('stop_pc',U),('reason',C.c_uint32)]


def restore(a):
    saved=json.loads(a.checkpoint.read_text())
    p=prepare_owner_return(adapter.load_artifacts(a.artifact_root))
    p.backing.data[:]=(a.checkpoint.parent/saved['ram']['path']).read_bytes()
    p.context.clear();p.context.update(copy.deepcopy(saved['execution_context']))
    p.bank_arch.stack_context=copy.deepcopy(saved['stack_banks'])
    frame=copy.deepcopy(saved['frame']);frame['q']=[bytes.fromhex(v)for v in frame['q']]
    # The suffix checkpoint stores integer/SIMD Frame plus the complete world
    # and SP banks separately. Rejoin those saved architectural components.
    c=p.context;k=p.bank_arch.stack_context
    frame.update(current_el=c['current_el'],guarded=c['guarded'],pstate_bank=c['bank'],
        daif=c['banks'][c['bank']]['daif'],pstate_sp=k['pstate_sp'],sp_world_bank=k['world_bank'],
        active_sp_bank='SP_EL0'if k['pstate_sp']==0 else'SP_EL'+str(k['current_el']))
    p.state.clear();p.state.update(frame)
    p.token.clear();p.token.update(copy.deepcopy(saved['fetch_token']))
    for name,target in(('finite_context',p.finite.context),):target.clear();target.update(copy.deepcopy(saved[name]))
    p.finite.entries[:]=copy.deepcopy(saved['finite_entries'])
    p.finite.accesses[:]=copy.deepcopy(saved['finite_accesses'])
    p.finite.requests[:]=copy.deepcopy(saved['finite_requests'])
    pipeline=p.route.a;pipeline.pipeline.clear();pipeline.pipeline.update(copy.deepcopy(saved['pipeline']))
    kb=lab_config();ka=dict(kb,key_name='APIA',enia=kb['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    arch=ConstructorTailArch(pipeline,p.bank_arch,p.memory,p.state,key_b=kb,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=pipeline,scope_inventory=dict(complete=True,
            ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete',other_async_operations=[]))
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(saved['maintenance'][name]))
    arch.token=p.token;p.route.a=arch
    assert p.state['pc']==ENTRY
    return p,arch,kb,saved


def raw_original(data,initial,key,boundary,samples):
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(name):return getattr(A,'UC_ARM64_REG_'+name.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    effects=[];visited=[];operations=[];cursor=0
    def instruction(u,pc,size,context):
        nonlocal cursor
        if pc==boundary:u.emu_stop();return
        word,text=WORDS[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if text=='mrs x9, cntvctss_el0':
            sample=samples[cursor];assert sample['pc']==pc and sample['word']==word and sample['register']=='cntvctss_el0'
            cursor+=1;u.reg_write(reg('x9'),sample['value']);u.reg_write(reg('pc'),pc+4)
            operations.append(['read',pc,sample['value']])
        elif text=='pacibsp':
            lr=u.reg_read(reg('x30'));sp=u.reg_read(reg('sp'))
            pointer=event5.qarma.sign_canonical48(lr,sp,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            u.reg_write(reg('x30'),pointer);u.reg_write(reg('pc'),pc+4)
            operations.append(['sign',pc,lr,sp,pointer])
        elif text=='retab':
            pointer=u.reg_read(reg('x30'));sp=u.reg_read(reg('sp'))
            target,ok=authenticate48(pointer,sp,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            assert ok;u.reg_write(reg('pc'),target);operations.append(['authenticate',pc,pointer,sp,target])
    def memory(u,kind,address,width,value,context):
        pc=u.reg_read(reg('pc'))
        data=bytes(u.mem_read(address,width))if kind==unicorn.UC_MEM_READ else (value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',pc,address,data.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=100)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary
    return bytes(u.mem_read(B,len(data))),frame,effects,visited,operations


def phase(p,arch,key,boundary,name,out,samples=()):
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state);first=len(p.domain.events)
    (out/(name+'-entry.json')).write_text(json.dumps(state_json(initial),indent=2)+'\n')
    result=resume(p.route,p.token,boundary=boundary,limit=100)
    raw,frame,effects,visited,operations=raw_original(before,initial,key,boundary,samples)
    assert {k:p.state[k]for k in frame}==frame,name+' full Frame'
    assert bytes(p.backing.data)==raw,name+' complete RAM'
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write')and e['pc']!=e['address']]
    def beats(rows):return[(k,pc,a+i,v)for k,pc,a,value in rows for i,v in enumerate(bytes.fromhex(value))]
    assert beats(native)==beats(effects),name+' ordered access bytes'
    (out/(name+'-raw-effects.json')).write_text(json.dumps(effects)+'\n')
    return dict(name=name,instructions=len(visited),full_frame_ram_ordered_bytes_equal=True,
        outcome=result,architecture_operations=operations),effects


def readable(out,data,initial,key,sample):
    so=out/'constructor_tail.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('constructor_tail.c'))],check=True)
    lib=C.CDLL(str(so));args=[C.POINTER(Services),U,C.POINTER(Frame),C.POINTER(Result)]
    lib.sptm_constructor_lab_frame.argtypes=args;lib.sptm_constructor_tail.argtypes=args
    ram=bytearray(data);effects=[];architecture=[];errors=[];signed_context=[]
    @Read
    def read(ctx,pc,address,value,n):
        if not B<=address<=B+len(ram)-n:errors.append(['read',hex(address),n]);return -1
        v=bytes(ram[address-B:address-B+n]);C.memmove(value,v,n);effects.append(['r',pc,address,v.hex()]);return 0
    @Write
    def write(ctx,pc,address,value,n):
        if not B<=address<=B+len(ram)-n:errors.append(['write',hex(address),n]);return -1
        v=C.string_at(value,n);ram[address-B:address-B+n]=v;effects.append(['w',pc,address,v.hex()]);return 0
    @ArchRead
    def arch_read(ctx,pc,word,name,value):
        if(pc,word,name)!=(sample['pc'],sample['word'],b'cntvctss_el0'):errors.append('arch binding');return -2
        value[0]=sample['value'];architecture.append(['read',pc,value[0]]);return 0
    @PAC
    def pac(ctx,pc,operation,pointer,modifier,value):
        if operation==0 and pc==B+0x75e24:
            value[0]=event5.qarma.sign_canonical48(pointer,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            signed_context.append((pointer,modifier));architecture.append(['sign',pc,pointer,modifier,value[0]]);return 0
        if operation==1 and pc==B+0x76108 and signed_context:
            target,ok=authenticate48(pointer,modifier,key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            if ok and signed_context.pop()==(target,modifier):
                value[0]=target;architecture.append(['authenticate',pc,pointer,modifier,target]);return 0
        errors.append('PAC authentication');return -3
    services=Services(None,read,write,arch_read,pac);result=Result()
    frame=Frame((U*31)(*initial['x']),initial['sp'],initial['pc'],initial['nzcv'])
    assert lib.sptm_constructor_lab_frame(C.byref(services),B,C.byref(frame),C.byref(result))==0
    assert result.stop_pc==B+0x75e3c and not result.reason
    prologue_ram=bytes(ram);prologue_frame=dict(x=list(frame.x),sp=frame.sp,pc=frame.pc,nzcv=frame.nzcv)
    frame.pc=ENTRY
    assert lib.sptm_constructor_tail(C.byref(services),B,C.byref(frame),C.byref(result))==0
    assert result.stop_pc==RETURN and not result.reason and not errors
    return bytes(ram),dict(x=list(frame.x),sp=frame.sp,pc=frame.pc,nzcv=frame.nzcv),effects,architecture,prologue_ram,prologue_frame


def c_missing_arch(out,initial):
    """Missing C architecture service returns before any read/write/PAC call."""
    lib=C.CDLL(str(out/'constructor_tail.so'))
    lib.sptm_constructor_tail.argtypes=[C.POINTER(Services),U,C.POINTER(Frame),C.POINTER(Result)]
    services=Services(None,Read(),Write(),ArchRead(),PAC())
    frame=Frame((U*31)(*initial['x']),initial['sp'],ENTRY,initial['nzcv']);before=bytes(frame)
    result=Result();rc=lib.sptm_constructor_tail(C.byref(services),B,C.byref(frame),C.byref(result))
    assert rc==1 and result.reason==1 and result.stop_pc==ENTRY and bytes(frame)==before
    evidence=dict(result='PASS',rc=rc,stop_pc=hex(result.stop_pc),reason='CONSTRUCTOR_NEED_ARCH_READ',
        complete_integer_frame_unchanged=True,read_write_pac_callbacks_absent=True)
    (out/'c-missing-input.json').write_text(json.dumps(evidence,indent=2)+'\n')
    return evidence


def run(a,out):
    p,arch,key,saved=restore(a)
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for pc,(word,_)in WORDS.items():assert image_read(source,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state)
    try:resume(p.route,p.token,limit=100)
    except Exception as exc:
        assert getattr(exc,'pc',None)in(ENTRY,ENTRY-B)
        assert getattr(exc,'why',None)=='NEED_EXPLICIT_CONSTRUCTOR_ARCH_READ'
        missing=dict(pc=hex(ENTRY),reason=exc.why,full_frame_ram_unchanged=p.state==initial and bytes(p.backing.data)==before)
        assert missing['full_frame_ram_unchanged']
    else:raise AssertionError('default must stop without architectural sample')
    # A real prologue is needed: the accepted suffix was staged without one.
    # Produce a new explicit LAB caller frame through the actual BL/PAC/stores,
    # then resume the saved tail without re-executing any loader/metadata body.
    p.state['pc']=B+0x75d50;lab_initial=copy.deepcopy(p.state)
    (out/'lab-entry.ram.bin').write_bytes(before)
    (out/'lab-entry.json').write_text(json.dumps(state_json(lab_initial),indent=2)+'\n')
    reports=[];all_effects=[];all_arch=[]
    for boundary,name in((B+0x75e14,'real-caller-bl'),(B+0x75e3c,'lab-constructor-prologue')):
        if name=='lab-constructor-prologue':p.state['pc']=B+0x75e24
        report,effects=phase(p,arch,key,boundary,name,out)
        reports.append(report);all_effects+=effects;all_arch+=report['architecture_operations']
    prologue_ram=bytes(p.backing.data);prologue_frame=copy.deepcopy(p.state)
    sample=dict(pc=ENTRY,word=WORDS[0x760f0][0],register='cntvctss_el0',value=0x123456789abcdef0)
    arch.architectural_reads=dict(complete=True,world_bank=p.context['bank'],
        provenance=dict(kind='LAB',description='declared synthetic counter observation; no host/device clock claim'),samples=[sample])
    p.state['pc']=ENTRY
    report,effects=phase(p,arch,key,RETURN,'constructor-tail',out,[sample])
    reports.append(report);all_effects+=effects;all_arch+=report['architecture_operations']
    model,frame,c_effects,c_arch,c_prologue,c_frame=readable(out,before,lab_initial,key,sample)
    c_missing=c_missing_arch(out,initial)
    assert model==bytes(p.backing.data),'C complete RAM'
    assert {k:p.state[k]for k in frame}==frame,'C complete integer Frame'
    assert c_prologue==prologue_ram and {k:prologue_frame[k]for k in c_frame}==c_frame
    assert c_effects==all_effects and c_arch==all_arch,'C complete data and architecture order'
    assert arch.architectural_read_index==1 and not arch.local_signers[B+0x75e24]
    assert p.state['sp']==initial['sp'] and p.state['pc']==RETURN
    timer=int.from_bytes(p.backing.data[0xa5198:0xa51a0],'little')
    assert timer==sample['value'] # Args+a5018+180 = a5198
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),
        ram=dict(base=hex(B),path='continued.ram.bin'),stack_banks=p.bank_arch.stack_context,
        constructor_tail=dict(lab=True,entry=hex(ENTRY),return_pc=hex(RETURN),counter=arch.architectural_reads,
            prologue='actual75d50 BL then staged75e24..75e38, same Frame/RAM/domain',
            body_executed=False,source_checkpoint=str(a.checkpoint)),
        source='LAB constructor tail return; original CPU/loader-dependent body remains absent')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,source_checkpoint=str(a.checkpoint),old_prefix_or_export_rerun=False,
        target_words=len(WORDS),new_tail_words=7,spans=SPANS,missing_input=missing,c_missing_input=c_missing,phases=reports,
        lab_architectural_inputs=arch.architectural_reads,c_complete_frame_ram_data_architecture_order_equal=True,
        args_counter_offset='0x180',args_counter_address=hex(B+0xa5198),args_counter_value=hex(timer),
        returned=dict(pc=hex(RETURN),sp=hex(p.state['sp']),authenticated=True,remaining_signers=0),
        full_constructor_executed=False,remaining=['CPU+e38','TXM-ro','BootKC-ro','BootKC-le','real hardware counter observation'])
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,target_words=len(WORDS),tail_words=7,output=str(out),pc=hex(RETURN),counter=hex(timer))))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-shared-export/20261210T091840.862618Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-constructor-tail'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='tail requires one explicit bound counter sample and a real PAC-produced constructor frame',
        expected='missing sample stops760f0 unchanged; LAB original BL/prologue/tail returns75d54 and storesArgs+180; independent C agrees',
        reject='host clock inference, unauthenticated LR, different Frame/RAM/ordering or replay of passed prefix'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
