"""Only new SEP discovery/registration words; original A64 + readable C."""
import argparse
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A

import endpoint_registry as r
from endpoint_registry import B
import send as common

OBJECT,WORKLOOP,GATE,THREAD,MANAGER,MESSAGE=0x510000,0x520000,0x530000,0x540000,0x550000,0x560000
STACK,SP,RETURN=0x730000,0x737f00,0x7fffa200
LAB='SEP discovery catalog function-entry ABI; independent explicit LAB object/workloop/gate/thread state'


def put(state,address,width,value):
    for n,byte in enumerate(value.to_bytes(width,'little')):state.memory[address+n]=byte


def fixture(source,abi,*,initializer=False):
    state=r.State(source=source)
    for base,width in ((STACK,0x8000),(OBJECT,0xa98),(MESSAGE,8)):
        for n in range(width):state.memory[base+n]=0xa5
    put(state,OBJECT,8,r.sign('DA',r.DISCOVERY_VTABLE,common.blend(OBJECT,0xcda1)))
    put(state,OBJECT+0x30,8,WORKLOOP)
    put(state,OBJECT+0x70,8,MANAGER)
    put(state,WORKLOOP,8,r.sign('DA',r.WORKLOOP_VTABLE,common.blend(WORKLOOP,0xcda1)))
    put(state,WORKLOOP+0x10,8,GATE)
    put(state,GATE+0x18,8,THREAD)
    # Explicit callback-entry LAB precondition, not an executed _init result.
    # The separate true _init case preserves unknown +a90 and stops upstream.
    if not initializer:put(state,OBJECT+0xa90,8,0)
    frame=abi.Frame();frame.x[:]=[0xc300+n for n in range(31)]
    frame.sp=SP;frame.pc=r.DISCOVERY_INIT if initializer else r.DISCOVERY;frame.nzcv=5
    C.memset(C.addressof(frame.q),0xe3,C.sizeof(frame.q))
    frame.x[0]=OBJECT;frame.x[1]=MANAGER if initializer else 0
    frame.x[2]=MESSAGE;frame.x[30]=RETURN
    return state,frame


def samples(source,enabled):
    word=next(int.from_bytes(bytes.fromhex(w[1]),'little')for w in source['words']if int(w[0],16)==r.MRS_PC)
    return [dict(pc=r.MRS_PC,word=word,register='TPIDR_EL1',value=THREAD,
                 origin='explicit software LAB current-thread identity, equal to declared gate owner')]if enabled else[]


def ordered(state):
    return [(row['op'],row['pc'],row['address']+n,byte)
            for row in state.trace if row['op']in('load','store')and not STACK<=row['address']<STACK+0x8000
            for n,byte in enumerate(row['value'].to_bytes(row['width'],'little'))]


def persistent(state):
    return {a:v for a,v in state.memory.items()if not STACK<=a<STACK+0x8000}


def all_ordered_bytes(state):
    return [(row['op'],row['pc'],row['address']+n,byte)
            for row in state.trace if row['op']in('load','store')
            for n,byte in enumerate(row['value'].to_bytes(row['width'],'little'))]


def original(initial_state,initial_frame,source,abi,architecture_samples,expected,expected_state):
    state=copy.deepcopy(initial_state);frame=abi.Frame.from_buffer_copy(bytes(initial_frame))
    bus=common.Bus(state);arch=r.Architecture(source,architecture_samples)
    code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in code.items():admit(pc,4);uc.mem_write(pc,data)
    for address in state.memory:admit(address)
    for address in source['fixups']:admit(int(address,16),8)
    admit(int(expected['pc'],16),4)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0;fault=None
    def instruction(machine,pc,width,user):
        nonlocal count,fault
        if pc==RETURN:machine.emu_stop();return
        if pc not in code:
            fault=(2,pc);machine.emu_stop();return
        count+=1
        if pc not in arch.sites:return
        word,operation=arch.sites[pc]
        if operation in ('pacibsp','retab','autibsp'):
            pointer,modifier=machine.reg_read(regs[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation=='mrs':pointer=modifier=0
        elif operation=='blraa':
            pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
        else:pointer,modifier=machine.reg_read(regs[word&31]),machine.reg_read(regs[word>>5&31])
        try:value=arch.operation(pc,word,pointer,modifier)
        except KeyError:
            fault=(3,word);machine.emu_stop();return
        if operation in ('retab','blraa'):
            if operation=='blraa':machine.reg_write(regs[30],pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
        else:
            destination=regs[30]if operation in ('pacibsp','autibsp')else regs[word&31]
            machine.reg_write(destination,value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        data=bus.read(address,width);admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction)
    uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,0,count=20000)
    assert list(map(hex,(uc.reg_read(reg)for reg in regs)))==expected['x'],'original complete GPR'
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q']
    assert (fault or(0,0))==(expected['error'],int(expected['detail'],16))
    assert state.memory==expected_state.memory,'original complete RAM'
    assert all_ordered_bytes(state)==all_ordered_bytes(expected_state),'original ordered RAM bytes'
    shape_note=None
    if state.trace!=expected_state.trace:
        shape_note=dict(first_difference=next((dict(original=a,map=b)for a,b in zip(state.trace,expected_state.trace)if a!=b),None),
                        original_callbacks=len(state.trace),map_callbacks=len(expected_state.trace))
    return count,shape_note


def _message(endpoint,name,*,type=0):
    # Explicit new LAB protocol input; no SEP firmware response is synthesized.
    return int.from_bytes(bytes((0xfd,0x5a,type,endpoint))+name.to_bytes(4,'little'),'little')


def check(q,kernel,artifacts):
    output=q/'sep-endpoint-registry'
    source=r.build(kernel,artifacts,output)
    abi=common.load_abi(artifacts)
    library=output/'endpoint_registry.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),
                    str(Path(r.__file__).with_suffix('.c'))],check=True)
    receive_input=q/'sep-ap-receive/reserved-fd/checkpoint.json.gz'
    with gzip.open(receive_input,'rt')as stream:prior=json.load(stream)
    prior_raw=int(prior['initial_frame']['x'][8],16)
    cases=[
        dict(name='true-init-superclass-boundary',initializer=True),
        dict(name='default-current-thread-missing',message=_message(7,0x4c414230),sample=False),
        dict(name='existing-fd-type3',message=prior_raw,provenance=str(receive_input)),
        dict(name='advertise-7',message=_message(7,0x4c414230)),
        dict(name='advertise-31',message=_message(31,0x4c414231),continue_catalog=True),
        dict(name='name-endpoint-conflict',message=_message(7,0x4c414231),continue_catalog=True,branch=True),
        dict(name='duplicate-advertisement',message=_message(7,0x4c414230),continue_catalog=True,branch=True),
        dict(name='activate-7-typed-allocation-boundary',message=_message(7,0x04030201,type=1),continue_catalog=True),
    ]
    progress=output/'progress.json'
    rows=json.loads(progress.read_text())if progress.exists()else[]
    accepted={row['name']:row for row in rows}
    catalog_state=None
    for case in cases:
        if case['name']in accepted:
            if case['name']in('advertise-7','advertise-31'):
                _,catalog_state,_,_,_=r.restore(output/case['name']/'checkpoint.json.gz',source,artifacts)
                catalog_state.trace=[]
            continue
        state,frame=fixture(source,abi,initializer=case.get('initializer',False))
        if case.get('continue_catalog'):
            assert catalog_state is not None
            # Resume only this new catalog's own RAM; new callback invocation ABI.
            state=copy.deepcopy(catalog_state);state.trace=[]
        if 'message'in case:put(state,MESSAGE,8,case['message'])
        architecture_samples=samples(source,case.get('sample',True)and not case.get('initializer'))
        initial_state=copy.deepcopy(state);initial_frame=abi.Frame.from_buffer_copy(bytes(frame))
        initial=common.snapshot(frame);bus=common.Bus(state);arch=r.Architecture(source,architecture_samples)
        machine=abi.Native(bus,arch,frame,output/'map/map.so');machine.run(RETURN)
        need=r.required(frame,bus,arch,RETURN)
        count,shape_note=original(initial_state,initial_frame,source,abi,architecture_samples,common.snapshot(frame),state)
        other=copy.deepcopy(initial_state)
        result=r.readable(other,source,OBJECT,MANAGER if case.get('initializer')else MESSAGE,
                          library=library,samples=architecture_samples,initializer=case.get('initializer',False))
        assert persistent(other)==persistent(state),(case['name'],'C persistent RAM')
        assert ordered(other)==ordered(state),(case['name'],'C ordered persistent accesses')
        assert bool(result['result']['completed'])==(need is None)
        if need is not None:
            if need['kind']=='architecture':assert result['required']==need
            else:
                assert result['result']['stop_pc']==need['target'],(case['name'],result,need)
                assert result['result']['call_pc']==need['call_pc']
        assert not any(r.TABLE<=a<r.TABLE+256 for a in state.memory),'global AP table must remain absent'
        catalog_writes=[t for t in state.trace if t['op']=='store'and OBJECT+0xa9<=t['address']<OBJECT+0xa98]
        if case['name']in('advertise-7','advertise-31'):
            assert need is None and [t['pc']for t in catalog_writes]==[B+0x94f6ae0,B+0x94f6ae4,B+0x94f6ae8,B+0x94f6af0]
            catalog_state=copy.deepcopy(state);catalog_state.trace=[]
        elif case['name']=='activate-7-typed-allocation-boundary':
            assert need['target']==B+0x8581240 and need['call_pc']==B+0x94f6078
            assert list(frame.x[:2])==[B+0x7d00758,0x98]
            assert state.memory[OBJECT+0xa9]==1
            assert bytes(state.memory[OBJECT+0xaf+n]for n in range(4))==bytes((1,2,3,4))
        else:assert not catalog_writes
        destination=output/case['name'];destination.mkdir(exist_ok=True)
        common.save(destination/'checkpoint.json.gz',frame,state,dict(
            initial_frame=initial,explicit_component_input={**case,'fixture_addresses':dict(
                object=hex(OBJECT),workloop=hex(WORKLOOP),gate=hex(GATE),thread=hex(THREAD),manager=hex(MANAGER)),
                'catalog_entry_precondition':None if case.get('initializer')else
                'explicit LAB callback-entry count=0 or preceding own advertisement writes; full _init not completed'},
            required=need,LAB=LAB,software_LAB_keys={key:list(map(hex,pair))for key,pair in r.LAB_KEYS.items()},
            architecture_samples=architecture_samples,architecture_sample_index=arch.index,
            architecture_events=arch.events,source='../source.json',crypto_body_recovered=False))
        rows.append(dict(name=case['name'],original_instructions=count,pc=hex(frame.pc),required=need,
                         target_full_Frame_RAM_ordered_bytes_equal=True,
                         original_callback_beat_shape_difference=shape_note,
                         readable_C_persistent_RAM_ordered_accesses_equal=True,
                         catalog_writes=catalog_writes,global_endpoint_table_published=False))
        progress.write_text(json.dumps(rows,indent=2)+'\n')
        print(json.dumps(dict(case=case['name'],instructions=count,pc=hex(frame.pc),status='PASS')),flush=True)
    report=dict(status='PASS',target_words=source['word_count'],paths=rows,
                original_instructions=sum(row['original_instructions']for row in rows),
                scope='separate real _init/superclass stop and explicit LAB callback-entry catalog lifecycle',
                AP_endpoint_object_registration_completed=False,native_messages_or_keys_supplied=False,
                hardware_operations=0,old_send_receive_codec_cases_run=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({key:value for key,value in report.items()if key!='paths'}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('q','kernel','artifacts'):parser.add_argument('--'+key,type=Path,required=True)
    check(**vars(parser.parse_args()))
