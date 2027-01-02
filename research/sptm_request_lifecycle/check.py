"""One new request lifecycle: actual entry, admission, callback and return."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm import adapter,startup,event5,dispatch
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm.owner_pac import authenticate48
from research.sptm_startup_memory.sort_check import state_json
from research.sptm_request_lifecycle.lifecycle import RequestArch,resume,B,ENTRY,RETURN_BOUNDARY
from research.sptm_request_lifecycle.words import WORDS,SPANS
import unicorn
from unicorn import arm64_const as A


def prepare(a):
    p=prepare_owner_return(a);s=p.state
    # Existing saved region/PTE inventory is reused, not rediscovered or tested.
    prior=ROOT/'runs/sptm-startup/20261209T224652.422515Z/checks.json'
    rows=json.loads(prior.read_text())['experimental_memory_inputs']
    for row in rows:p.memory.write(0,int(row['address'],16),int(row['value'],16).to_bytes(row['width'],'little'))
    entry=copy.deepcopy(p.finite.entries[0]);entry.update(id='request-xs0-leaf',valid=True)
    p.finite.entries.append(entry)
    for access in p.finite.accesses:access['complete']=True
    s.update(pstate_sp=1,active_sp_bank='SP_EL1',sp_world_bank=p.context['bank'])
    s['sp']=B+0xc8000
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,world_bank=p.context['bank'],
        pstate_sp=1,sp_banks={'SP_EL0':B+0xc6000,'SP_EL1':s['sp']})
    args=[p.backing.integer(B+0xb8448+i*8) for i in range(8)]
    s['x'][:8]=args;s['x'][16]=dispatch.REQUEST;s['pc']=ENTRY
    # Nesting is produced by 60900/60904. CPU saved contexts are produced below.
    assert p.backing.integer(B+0xb8440)==0
    assert p.backing.integer(B+0xb8438,1)==2
    for i in range(8,16):s['q'][i]=bytes([i])*16
    kb=lab_config();ka=dict(kb,key_name='APIA',enia=True);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    publications=[]
    # The same explicit loader signing used previously; new state rows are from
    # the target image, and their real next-state/domain/flags bytes stay intact.
    for slot,target,modifier in ((dispatch.SLOT,dispatch.ENTRY,0),
        (B+0x59af8+2*0x180+2*32+8,B+0x6021c,0xd7e1),
        (B+0x59af8+3*0x180+5*32+8,B+0x60b64,0xd7e1)):
        value=event5.qarma.sign_canonical48(target,modifier,ka['key_lo'],ka['key_hi'],
            algorithm=ka['algorithm'],version=ka['version'])
        p.memory.write(0,slot,value.to_bytes(8,'little'))
        publications.append(dict(slot=hex(slot),target=hex(target),modifier=hex(modifier)))
    registers={'s3_6_c15_c10_3':0x13c5,'s3_6_c15_c10_6':B+0x6093c}
    arch=RequestArch(p.route.a,p.bank_arch,p.memory,s,key_b=kb,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=p.route.a,entry_registers=registers,
        scope_inventory=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete',other_async_operations=[]))
    p.route.a=arch;arch.begin(s['pc'],p.token)
    return p,arch,kb,ka,publications,registers


def raw(data,initial,kb,ka,words,boundary,context,stack,registers):
    """Original words with only declared architectural inputs/PAC intercepted."""
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(name):return getattr(A,'UC_ARM64_REG_'+name.upper())
    def get(name):return u.reg_read(reg(name))
    def put(name,value):u.reg_write(reg(name),value)
    for k,v in enumerate(initial['x']):put('x'+str(k),v)
    for k,v in enumerate(initial['q']):put('q'+str(k),int.from_bytes(v,'little'))
    put('sp',initial['sp']);put('nzcv',initial['nzcv']<<28)
    banks=copy.deepcopy(stack);daif=initial['daif'];effects=[];visited=[];arch_events=[]
    def code(u,pc,size,unused):
        nonlocal daif
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc);op=text.split(' ',1)[0]
        args=text.split(' ',1)[1].split(', ') if ' ' in text else []
        if op in ('pacibsp','retab','autibsp'):
            if op=='pacibsp':put('x30',event5.qarma.sign_canonical48(get('x30'),get('sp'),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version']));put('pc',pc+4)
            else:
                target,ok=authenticate48(get('x30'),get('sp'),kb['key_lo'],kb['key_hi'],
                    algorithm=kb['algorithm'],version=kb['version']);assert ok
                if op=='autibsp':put('x30',target)
                put('pc',target if op=='retab' else pc+4)
        elif op in ('braa','blraaz'):
            modifier=get(args[1]) if op=='braa' else 0
            target,ok=authenticate48(get(args[0]),modifier,ka['key_lo'],ka['key_hi'],
                algorithm=ka['algorithm'],version=ka['version']);assert ok
            if op=='blraaz':put('x30',pc+4)
            arch_events.append([pc,target]);put('pc',target)
        elif op=='mrs':
            name=args[1]
            value=(context['cpu_data_pointer'] if name=='s3_6_c15_c11_1' else 1 if name=='s3_6_c15_c8_0'
                else banks['sp_banks']['SP_EL0'] if name=='sp_el0' else registers[name])
            put(args[0],value);put('pc',pc+4)
        elif op=='msr':
            name=args[0]
            if name=='spsel':
                mode=int(args[1].lstrip('#'),0)
                old='SP_EL'+str(banks['pstate_sp']);new='SP_EL'+str(mode)
                banks['sp_banks'][old]=get('sp');put('sp',banks['sp_banks'][new]);banks['pstate_sp']=mode
            elif name=='daif':daif=get(args[1])
            elif name=='daifset':daif|=int(args[1].lstrip('#'),0)<<6
            else:raise AssertionError(('unexpected raw architecture write',hex(pc),text))
            put('pc',pc+4)
    def memory(u,kind,address,width,value,unused):
        pc=get('pc');part=bytes(u.mem_read(address,width)) if kind==unicorn.UC_MEM_READ else (value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r' if kind==unicorn.UC_MEM_READ else 'w',pc,address,part.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,code)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=300000)
    result=dict(x=[get('x'+str(i)) for i in range(31)],q=[get('q'+str(i)).to_bytes(16,'little') for i in range(32)],
        sp=get('sp'),pc=get('pc'),nzcv=get('nzcv')>>28,daif=daif)
    assert result['pc']==boundary,hex(result['pc'])
    banks['sp_banks']['SP_EL'+str(banks['pstate_sp'])]=result['sp']
    return bytes(u.mem_read(B,len(data))),result,effects,visited,banks,arch_events


def phase(p,arch,kb,ka,registers,boundary,out,label):
    initial=copy.deepcopy(p.state);before=bytes(p.backing.data)
    stack=copy.deepcopy(p.bank_arch.stack_context);start=len(p.domain.events)
    if boundary==RETURN_BOUNDARY:
        stopped=p.stop(lambda:resume(p.route,p.token))
        assert stopped==dict(pc=hex(boundary),reason='NEED_GXF_RETURN_REGISTER_WRITE_s3_6_c15_c10_3'),stopped
    else:assert resume(p.route,p.token,return_pc=boundary)['status']=='RETURNED'
    ram,state,effects,visited,banks,auths=raw(before,initial,kb,ka,arch.code_words,boundary,p.context,stack,registers)
    assert bytes(p.backing.data)==ram,('full RAM',label)
    assert state_json(p.state)==state_json(state),('full Frame',label)
    assert p.state['daif']==state['daif']
    assert p.bank_arch.stack_context==banks,('SP banks',label)
    observed=[]
    for e in p.domain.events[start:]:
        if e['kind']=='completed-acquire':
            observed.append(['r',e['pc'],e['address'],e['value']]);continue
        if e['kind'] not in ('read','write'):continue
        if e['kind']=='read' and e['address']==e['pc'] and e['width']==4:continue
        observed.append(['r' if e['kind']=='read' else 'w',e['pc'],e['address'],e['value']])
    if observed!=effects:
        (out/(label+'-access-diff.json')).write_text(json.dumps(dict(model=observed,raw=effects),indent=2))
        mismatch=next((i for i,(a,b) in enumerate(zip(observed,effects)) if a!=b),min(len(observed),len(effects)))
        raise AssertionError(('ordered data effects',label,mismatch,observed[mismatch:mismatch+2],effects[mismatch:mismatch+2]))
    (out/(label+'-ram.bin')).write_bytes(ram)
    return dict(phase=label,instructions=len(visited),state=state_json(state),architectural_auths=auths,
        full_frame_ram_accesses_and_stack_banks_equal=True,visited=[hex(v) for v in visited])


def run(a,out):
    # Bind new words and the two state rows against this target firmware image.
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    source=images(a.artifact_root)
    for pc,(word,_) in WORDS.items():assert image_read(source,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    p,arch,kb,ka,publications,registers=prepare(a)
    for state,event,target in ((2,2,0x6021c),(3,5,0x60b64)):
        row=0x59af8+state*0x180+event*32
        original=image_read(source,B+row,32)
        live=bytes(p.backing.data[row:row+32])
        assert original[:8]==live[:8] and original[16:]==live[16:]
        assert (int.from_bytes(original[8:16],'little')&0xffffffff)+0x4000==target
    initial=copy.deepcopy(p.state)
    cpu_input=bytes(p.backing.data[0xb8000:0xb8600])
    first=phase(p,arch,kb,ka,registers,B+0x8efc8,out,'request-admission')
    assert p.backing.integer(B+0xb8438,1)==3
    assert p.backing.integer(B+0xb8440)==1
    assert p.state['x'][0]==dispatch.REQUEST and p.state['x'][30]==B+0x6026c
    cpu_admitted=bytes(p.backing.data[0xb8000:0xb8600])
    second=phase(p,arch,kb,ka,registers,RETURN_BOUNDARY,out,'callback-return')
    assert p.backing.integer(B+0xb8438,1)==2
    assert p.backing.integer(B+0xb8440)==0
    assert p.state['x'][19:31]==initial['x'][19:31]
    assert all(p.state['q'][i]==initial['q'][i][:8]+bytes(8) for i in range(8,16))
    assert B+0x75cc8 not in [int(v,16) for v in second['visited']]
    assert p.backing.integer(B+0xa53f8)==0x4100
    libpath=out/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(libpath),str(Path(__file__).with_name('lifecycle.c'))],check=True)
    lib=C.CDLL(str(libpath))
    lib.request_save.argtypes=[C.c_void_p]*4
    lib.request_finish.argtypes=[C.c_void_p]*4
    lib.request_transition.argtypes=[C.c_void_p,C.c_void_p,C.c_uint]
    lib.request_transition.restype=C.c_uint64
    # Independent C saves into the real CPU layout, then restores from those
    # bytes over deliberately clobbered registers. Callback internals use raw.
    regs=(C.c_uint64*31)(*initial['x']);simd=C.create_string_buffer(b''.join(initial['q']),512)
    cpu=C.create_string_buffer(cpu_input,len(cpu_input))
    special=(C.c_uint64*3)(registers['s3_6_c15_c10_3'],B+0xc6000,registers['s3_6_c15_c10_6'])
    table=C.create_string_buffer(bytes(p.backing.data[0x59af8:0x59af8+17*0x180]))
    lib.request_save(regs,simd,special,cpu)
    assert lib.request_transition(cpu,table,2)==0x6021c
    assert cpu.raw==cpu_admitted,'C full CPU data after entry/admission'
    assert lib.request_transition(cpu,table,5)==0x60b64
    for i in range(19,31):regs[i]=0xeeeeeeeeeeeeeeee
    for i in range(8,16):C.memset(C.addressof(simd)+i*16,0xcc,16)
    results=(C.c_uint64*8)(*[p.backing.integer(B+0xb8448+i*8) for i in range(8)])
    lib.request_finish(cpu,results,regs,simd)
    assert cpu.raw==bytes(p.backing.data[0xb8000:0xb8600]),'C full CPU data after completion'
    assert list(regs)[19:31]==p.state['x'][19:31]
    assert simd.raw==b''.join(p.state['q'])
    report=dict(result='PASS',new_cases=1,phases=[first,second],new_words=len(WORDS),spans=SPANS,
        state_transitions=[2,3,2],nesting=[0,1,0],return_action=hex(B+0x60b64),
        next_boundary=dict(pc=hex(RETURN_BOUNDARY),reason='GXF return system register write'),
        explicit_inputs=dict(entry=hex(ENTRY),request=hex(dispatch.REQUEST),register_snapshot=registers,
            runtime_dispatch='existing explicit fixture 59508=8efc8,mask4; registration producer pending',
            loader_fixups=publications,world='experiment-guarded-EL1',effective_keys='lab_config',
            region_pte_tlb='previous recorded input reused'),
        independent_c_state_and_context_equal=True)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('result','new_cases','state_transitions','return_action','next_boundary')}))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True);args=parser.parse_args()
    out=ROOT/'runs/sptm-request-lifecycle'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    try:run(adapter.load_artifacts(args.artifact_root),out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
