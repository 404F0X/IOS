"""One new 88-row DT qsort differential: dict engine, original words, C sort."""
import argparse
from collections import Counter
import copy
import ctypes as C
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm import adapter, startup, event5
from research.sptm.owner_pac import authenticate48, OwnerPACError
from research.sptm.owner_pac_checks import lab_config
from research.sptm.caller_checks import prepare_owner_return
from research.sptm_startup_memory.sort import SortMixin, resume
from research.sptm_startup_memory.sort_words import WORDS, SPANS
import unicorn
from unicorn import arm64_const as A

B=startup.B
ARRAY=B+0x100000
RETURN=B+0x8a234


def dt_ranges(raw):
    """Apple DT property lengths carry a flag in bit31; payload uses low31."""
    cursor=0; found=[]; flagged=[]; nodes=0
    def node(parent):
        nonlocal cursor,nodes
        start=cursor;props,children=struct.unpack_from('<II',raw,cursor);cursor+=8
        values={}
        for _ in range(props):
            key=raw[cursor:cursor+32].split(b'\0')[0].decode('ascii')
            declared=struct.unpack_from('<I',raw,cursor+32)[0]
            length=declared&0x7fffffff
            if declared&0x80000000:flagged.append([cursor+32,key,declared])
            cursor+=36
            values[key]=(cursor,raw[cursor:cursor+length])
            cursor+=(length+3)&~3
        name=values.get('name',(0,b''))[1].split(b'\0')[0].decode('ascii')
        path=parent+'/'+name;nodes+=1
        if name=='defaults' and 'pmap-io-ranges' in values:
            found.append((path,*values['pmap-io-ranges']))
        for _ in range(children):node(path)
        assert cursor>start and cursor<=len(raw)
    node('');assert cursor==len(raw) and len(found)==1
    path,offset,payload=found[0]
    assert len(payload)==88*24
    return payload,dict(path=path,offset=offset,length=len(payload),records=88,nodes=nodes,
        flagged_property_lengths=len(flagged),length_mask='0x7fffffff')


class Arch(SortMixin,startup.StartupArch):
    function_entries=()


def prepare(api,payload):
    p=prepare_owner_return(api)
    s=p.state
    s.update(pstate_sp=1,active_sp_bank='SP_EL1',sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,
        world_bank=p.context['bank'],pstate_sp=1,
        sp_banks={'SP_EL0':B+0xc6000,'SP_EL1':s['sp']})
    if len(p.backing.data)<0x110000:p.backing.data.extend(bytes([0xa5])*(0x110000-len(p.backing.data)))
    p.memory.write(0,ARRAY,payload)
    kb=lab_config();ka=dict(kb,key_name='APIA',enia=True);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    arch=Arch(p.route.a,p.bank_arch,p.memory,s,key_b=kb,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=p.route.a)
    p.route.a=arch
    # Explicit staged entry after 89ed8's range-copy loop. Signing and the call
    # are actual instructions; X2/X3 and comparator result are never installed.
    s['pc']=B+0x8a218;s['x'][0]=ARRAY;s['x'][1]=88
    arch.begin(s['pc'],p.token)
    return p,arch,ka


def raw_original(data,initial,key_b,key_a,*,code_words=None,boundary=RETURN):
    """Raw-word oracle; callers may supply a larger admitted closure/boundary.

    Returns (full_RAM_bytes, state_dict, data_effects, visited_PCs, auth_calls).
    Keys are the same explicitly admitted APIA/APIB context as the dict engine.
    All ordinary instructions, including original LDSETL, execute in Unicorn.
    """
    words=WORDS if code_words is None else code_words
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(k):return getattr(A,'UC_ARM64_REG_'+k.upper())
    for k,v in enumerate(initial['x']):u.reg_write(reg('x'+str(k)),v)
    for k,v in enumerate(initial['q']):u.reg_write(reg('q'+str(k)),int.from_bytes(v,'little'))
    u.reg_write(A.UC_ARM64_REG_SP,initial['sp']);u.reg_write(A.UC_ARM64_REG_NZCV,initial['nzcv']<<28)
    effects=[];visited=[];auths=[]
    def instruction(u,pc,size,ctx):
        if pc==boundary:u.emu_stop();return
        assert pc-B in words,('unknown original PC',hex(pc))
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if text=='pacibsp':
            signed=event5.qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                key_b['key_lo'],key_b['key_hi'],algorithm=key_b['algorithm'],version=key_b['version'])
            u.reg_write(reg('x30'),signed);u.reg_write(reg('pc'),pc+4)
        elif text=='retab':
            target,ok=authenticate48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                key_b['key_lo'],key_b['key_hi'],algorithm=key_b['algorithm'],version=key_b['version'])
            assert ok;u.reg_write(reg('pc'),target)
        elif text=='pacia x16, x17':
            signed=event5.qarma.sign_canonical48(u.reg_read(reg('x16')),u.reg_read(reg('x17')),
                key_a['key_lo'],key_a['key_hi'],algorithm=key_a['algorithm'],version=key_a['version'])
            u.reg_write(reg('x16'),signed);u.reg_write(reg('pc'),pc+4)
        elif text.startswith('blraa '):
            rn=text.split()[1].rstrip(',');pointer=u.reg_read(reg(rn));modifier=u.reg_read(reg('x17'))
            target,ok=authenticate48(pointer,modifier,key_a['key_lo'],key_a['key_hi'],
                algorithm=key_a['algorithm'],version=key_a['version'])
            assert ok and target==B+0x86660
            auths.append([pc,pointer,modifier,target]);u.reg_write(reg('x30'),pc+4);u.reg_write(reg('pc'),target)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(A.UC_ARM64_REG_PC)
        part=bytes(u.mem_read(address,width)) if kind==unicorn.UC_MEM_READ else (value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r' if kind==unicorn.UC_MEM_READ else 'w',pc,address,part.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=300000)
    result=dict(x=[u.reg_read(reg('x'+str(k))) for k in range(31)],
        q=[u.reg_read(reg('q'+str(k))).to_bytes(16,'little') for k in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert result['pc']==boundary,hex(result['pc'])
    return bytes(u.mem_read(B,len(data))),result,effects,visited,auths


def source_binding(a):
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    sources=images(a.artifact_root)
    for pc,(word,_) in WORDS.items():assert image_read(sources,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    return dict(words=len(WORDS),spans=SPANS,source='firmware/sptm.t8132.release.im4p.payload')


def state_json(s):
    return {k:([bytes(v).hex() for v in s[k]] if k=='q' else s[k]) for k in ('x','q','sp','pc','nzcv')}


def run(a,out):
    binding=source_binding(a)
    payload,dt=dt_ranges(a.device_tree.read_bytes())
    (out/'input-ranges.bin').write_bytes(payload)
    lib_path=out/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(lib_path),str(Path(__file__).with_name('sort.c'))],check=True)
    lib=C.CDLL(str(lib_path));lib.sptm_range_sort.argtypes=[C.c_void_p,C.c_size_t]
    crows=C.create_string_buffer(payload,len(payload));lib.sptm_range_sort(crows,88)
    p,arch,key_a=prepare(adapter.load_artifacts(a.artifact_root),payload)
    initial=copy.deepcopy(p.state);before=bytes(p.backing.data)
    # Freeze only the new start state; producer helpers merely construct the
    # existing context and do not rerun any previous check entrypoints.
    (out/'entry-state.json').write_text(json.dumps(state_json(initial),indent=2)+'\n')
    (out/'entry-ram.bin').write_bytes(before)
    event_start=len(p.memory.domain.events)
    try:result=resume(p.route,p.token)
    except BaseException:
        (out/'partial.json').write_text(json.dumps(dict(state=state_json(p.state),
            events=p.memory.domain.events[event_start:]),indent=2)+'\n');raise
    raw_ram,raw_state,raw_effects,visited,auths=raw_original(before,initial,lab_config(),key_a)
    actual=bytes(p.backing.data[ARRAY-B:ARRAY-B+len(payload)])
    (out/'sorted-ranges.bin').write_bytes(actual)
    (out/'readable-sorted-ranges.bin').write_bytes(crows.raw)
    assert actual==crows.raw,'target vs independent C output'
    assert bytes(p.backing.data)==raw_ram,'full RAM'
    assert state_json(p.state)==state_json(raw_state),'all GPR/SIMD/SP/PC/NZCV'
    events=p.memory.domain.events[event_start:]
    data_effects=[]
    for e in events:
        if e['kind'] not in ('read','write'):continue
        # Engine word binding is distinct from original instruction execution.
        if e['kind']=='read' and e['address']==e['pc'] and e['width']==4:continue
        data_effects.append(['r' if e['kind']=='read' else 'w',e['pc'],e['address'],e['value']])
    assert data_effects==raw_effects,'data effects including stack and comparator reads'
    accepted=[e for e in arch.events if e['kind']=='sort-comparator-authenticated']
    assert [[e['pc'],e['signed_pointer'],e['modifier'],e['target']] for e in accepted]==auths
    records=lambda raw:[tuple(struct.unpack_from('<QQQ',raw,i)) for i in range(0,len(raw),24)]
    assert Counter(records(payload))==Counter(records(actual))
    # Persist actual original words and every data effect, not just a sorted flag.
    report=dict(result='PASS',new_cases=1,uid=os.getuid(),source=binding,device_tree=dt,
        explicit_inputs=dict(device_tree=str(a.device_tree),staged_pc=hex(initial['pc']),array=hex(ARRAY),
            count=88,world='experiment-guarded-EL1',key_profile='public lab_config; APIA xor-pattern from sort_check.py',
            fetch='existing explicit compiled inventory',hardware_context='not supplied'),
        returned=result,state=state_json(p.state),input_records=records(payload),sorted_records=records(actual),
        words_executed=len(visited),unique_words_executed=len(set(visited)),
        original_visited=[hex(v) for v in visited],comparator_authentications=auths,
        architecture_events=arch.events,data_effects=data_effects,
        complete_frame_and_memory_equal=True,independent_c_output_equal=True,
        comparator='86660: disjoint ranges ordered by start; overlaps compare equal',
        boundary=hex(p.state['pc']))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (out/'source-receipt.json').write_text(json.dumps(dict(binding,words=[
        [hex(B+pc),word.to_bytes(4,'little').hex(),text] for pc,(word,text) in sorted(WORDS.items())]),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,records=88,words=len(WORDS),
        instructions=len(visited),authenticated_comparisons=len(auths),next_pc=hex(p.state['pc']),output=str(out))))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--device-tree',type=Path,default=ROOT/'runs/sptm-startup-dt/source/DeviceTree.j717ap.template.dtb')
    a=p.parse_args();out=ROOT/'runs/sptm-startup-sort'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
