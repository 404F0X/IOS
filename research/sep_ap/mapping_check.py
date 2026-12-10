"""New mapping inputs only: original A64, mapped A64 and readable C."""
import argparse
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
from types import FunctionType
import send as common
import mapping as m
from mapping_target import *
from transport_check import original as established_oracle

PROVIDER,DESCRIPTOR,MAP,TRANSPORT,TASK=0x610000,0x620000,0x630000,0x640000,0x650000
STACK,SIZE,SP,RETURN=0x740000,0x10000,0x74FE00,0x7FFF8400
LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}
CASES=[
    dict(name='provider-map-requires-live-vptr',entry=MAP_DEVICE,args=[PROVIDER,0,0]),
    dict(name='device-memory-key-requires-symbol-producer',entry=GET_DEVICE,args=[PROVIDER,0]),
    dict(name='descriptor-map-requires-kernel-task',entry=DESC_MAP,args=[DESCRIPTOR,0]),
    dict(name='map-allocation-requires-class-zone-state',entry=CREATE,args=[DESCRIPTOR,TASK,0,1,0,0x88000]),
    dict(name='map-address-not-produced',entry=GET_VA,args=[MAP]),
    dict(name='archived-SEP-reg0-to-physical-descriptor-factory',entry=PHYSICAL,args=[0x3AA600000,0x88000,0x800,0]),
    dict(name='device-memory-key-real-interner-request',entry=SYMBOL,args=[]),
    dict(name='null-map-real-publication-and-assertion',entry=CONSUME,args=[TRANSPORT,0]),
    dict(name='null-VA-real-publication-and-assertion',entry=PUBLISH,args=[TRANSPORT,0]),
    dict(name='actual-initial-address-writer',entry=INIT_FIELDS,args=[MAP,DESCRIPTOR,TASK,1,0,0,0x88000],probe_getter=True)]


def fixture(case,abi,source):
    state=m.State(source=source);state.memory.update((STACK+n,0xCC)for n in range(SIZE))
    if case['entry']==CONSUME:state.memory.update((TRANSPORT+0x160+n,0xCC)for n in range(8))
    if case['entry']==PUBLISH:state.memory.update((TRANSPORT+0x100+n,0xCC)for n in range(8))
    if case['entry']==INIT_FIELDS:state.memory.update((MAP+n,0xCC)for n in range(0x58))
    frame=abi.Frame();frame.x[:]=[0xD100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xB9,C.sizeof(frame.q))
    frame.sp,frame.pc,frame.nzcv,frame.x[30]=SP,case['entry'],5,RETURN
    if case['entry']in(CONSUME,PUBLISH):frame.x[20],frame.x[0]=TRANSPORT,case['args'][1]
    elif case['entry']==INIT_FIELDS:
        frame.x[25],frame.x[20],frame.x[19],frame.x[21],frame.x[22],frame.x[23],frame.x[24]=case['args']
    else:frame.x[:len(case['args'])]=case['args']
    return state,frame


def ordered(state,persistent=False,case=None):
    def retained(a):
        return not STACK<=a<STACK+SIZE or(case and case['entry']==PHYSICAL and SP-0x40<=a<SP-0x30)
    return[(r['op'],r['pc'],r['address']+n,v)for r in state.trace if r['op']in('load','store')
        for n,v in enumerate(r['value'].to_bytes(r['width'],'little'))if not persistent or retained(r['address']+n)]


def persistent(state,case):
    return{a:v for a,v in state.memory.items()if not STACK<=a<STACK+SIZE or(case['entry']==PHYSICAL and SP-0x40<=a<SP-0x30)}


def oracle(fixture_fn=fixture):
    # Reuse the established original-Unicorn comparison algorithm as code.
    # Its prior SEP inputs/suites are never invoked and its globals are unmodified.
    namespace=dict(established_oracle.__globals__,fixture=fixture_fn,ordered=ordered,LAB_KEYS=LAB_KEYS)
    return FunctionType(established_oracle.__code__,namespace,'mapping_original_oracle')


def required(frame,bus,arch):
    if not frame.error and frame.pc==RETURN:return None
    if frame.error==1:return bus.required
    if frame.error==3:return arch.required
    if frame.error==2:
        pc=frame.x[30]-4;argc,role=m.CALLS[pc-B]
        return dict(kind='service',pc=pc,target=frame.pc,args=list(frame.x[:argc]),role=role)
    raise AssertionError((hex(frame.pc),frame.error,hex(frame.detail)))


def check(q,kernel=DEFAULT_KERNEL,resume=False):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';output=q/'sep-asc-mapping'
    source=build(kernel,artifacts,output);abi=common.load_abi(artifacts);library=m.build_readable(output/'mapping.so')
    code={};sites={}
    for fn in source['functions']:
        for address,word,mnemonic,operands in fn['words']:
            pc=int(address,16);data=bytes.fromhex(word);code[pc]=data
            if mnemonic in('pacibsp','retab','autibsp','autda','braa','blraa'):sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    rows=[]
    for case in CASES:
        destination=output/case['name'];checkpoint=destination/'checkpoint.json.gz'
        if resume and checkpoint.exists():
            with gzip.open(checkpoint,'rt')as stream:saved=json.load(stream)
            if case.get('probe_getter')and not(destination/'getter-checkpoint.json.gz').exists():
                raise ValueError('writer passed but getter is pending; resume exact source checkpoint explicitly')
            if case.get('probe_getter'):
                with gzip.open(destination/'getter-checkpoint.json.gz','rt')as stream:saved=json.load(stream)
            rows.append(saved['check_result']);continue
        state,frame=fixture(case,abi,source);initial=common.snapshot(frame);bus=common.Bus(state)
        arch=m.Architecture(state,sites,LAB_KEYS);machine=abi.Native(bus,arch,frame,output/'map/map.so');machine.run(RETURN)
        need=required(frame,bus,arch);count=oracle()(case,source,abi,code,sites,frame,state)
        readable_state,_=fixture(case,abi,source)
        result=m.readable(readable_state,case['entry'],case['args'],SP,library=library)
        assert result['required']==need,(case['name'],result,need)
        assert persistent(readable_state,case)==persistent(state,case),(case['name'],'readable RAM')
        assert ordered(readable_state,True,case)==ordered(state,True,case),(case['name'],'readable ordered RAM')
        assert result['status']==0
        assert result['stop_pc']==(need['pc']if need['kind']=='service'else frame.pc)
        row=dict(name=case['name'],original_instructions=count,pc=hex(frame.pc),required=need,
            original_full_Frame_RAM_order_equal=True,readable_C_persistent_RAM_order_equal=True)
        destination.mkdir(exist_ok=True)
        extra=dict(initial_frame=initial,explicit_component_input=case,required=need,check_result=row,
            LAB='independent SEP mapping component ABI; software QARMA5 IB; no native map/VA/bootstrap fabricated',
            software_LAB_keys={k:list(map(hex,v))for k,v in LAB_KEYS.items()},source='../source.json')
        common.save(checkpoint,frame,state,extra)
        if case.get('probe_getter'):
            # A separately declared direct field-access method call on the same
            # LAB Bus. The stopped makeMapping Frame remains in checkpoint.json.gz;
            # the initialized map is not returned as a completed device mapping.
            getter_frame=abi.Frame();C.memmove(C.addressof(getter_frame),C.addressof(frame),C.sizeof(frame))
            getter_frame.x[0]=MAP;getter_frame.x[30]=RETURN;getter_frame.pc=GET_VA;getter_frame.error=0;getter_frame.detail=0
            baseline=copy.deepcopy(state);template=bytes(getter_frame)
            def probe_fixture(ignored_case,probe_abi,ignored_source):
                f=probe_abi.Frame();C.memmove(C.addressof(f),template,len(template));return copy.deepcopy(baseline),f
            getter_machine=abi.Native(bus,arch,getter_frame,output/'map/map.so');getter_machine.run(RETURN)
            probe_count=oracle(probe_fixture)(case,source,abi,code,sites,getter_frame,state)
            probe=m.readable(readable_state,GET_VA,[MAP],SP,library=library)
            assert not getter_frame.error and getter_frame.pc==RETURN and getter_frame.x[0]==probe['x0']==0
            assert probe['status']==1 and probe['required']is None
            assert persistent(readable_state,case)==persistent(state,case)
            assert ordered(readable_state,True,case)==ordered(state,True,case)
            row['same_Bus_initialized_address_getter']=dict(original_instructions=probe_count,returned='0x0',
                native_mapping_completed=False,transport_consumer_invoked=False)
            common.save(destination/'getter-checkpoint.json.gz',getter_frame,state,dict(extra,check_result=row,
                required=None,explicit_component_input=dict(entry=GET_VA,args=[MAP],origin='same Bus actual initial field writer')))
            # Keep the original stopped Frame/RAM checkpoint unchanged; the row
            # below records the separate field-access ABI result in checks.json.
        rows.append(row)
    report=dict(status='PASS',kernel=str(kernel),new_words=source['word_count'],paths=rows,
        native_mapping_produced=False,old_send_receive_mapping_cases_rerun=False,
        initial_address='actual +865d6f4 store produces wrapper-requested atAddress=0; makeMapping still pending')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL);p.add_argument('--resume',action='store_true')
    check(**vars(p.parse_args()))
