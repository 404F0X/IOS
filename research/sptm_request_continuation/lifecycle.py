"""New same-RAM original acquire -> actual kind access -> original release."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import inspect
import json
from pathlib import Path
import subprocess
from . import acquire,release,check as previous

B=release.B
PA_LOW,PA_HIGH,PA=0x800000000,0x800008000,0x800004123
META_BASE,META,STACK,SP,RETURN=previous.META,previous.META+16,previous.STACK,previous.SP,previous.RETURN


def original(words,memory,frame,profile):
    """Reuse raw Unicorn original-word runner, extending only new strict sites."""
    source=inspect.getsource(previous.original)
    source=source.replace('if pc==DIAGNOSTIC:', 'if pc in(DIAGNOSTIC,acquire.DIAGNOSTIC):')
    source=source.replace("reason='NEED_NONRETURNING_DIAGNOSTIC_SERVICE_94A84'", "reason='NEED_NONRETURNING_DIAGNOSTIC_SERVICE'")
    source=source.replace("        if pc==RELEASE_ADD:",
        "        if pc in(acquire.ADD,acquire.CAS,acquire.LOAD,acquire.LOAD_DIAGNOSTIC):\n"
        "            if pc!=acquire.CAS and memory.acquire_contract!='same-domain synchronous acquire':\n"
        "                halt(dict(kind='acquire_authority',pc=pc,address=get('x0'),width=2));return\n"
        "            if not need(pc,get('x0'),2):return\n"
        "        if pc==RELEASE_ADD:")
    # Both diagnostic entries need mapped fetch backing for the code hook.
    source=source.replace('(*data,RETURN,DIAGNOSTIC)', '(*data,RETURN,DIAGNOSTIC,acquire.DIAGNOSTIC)')
    source=source.replace('>=100','>=200').replace('count=100','count=200')
    scope=dict(previous.__dict__,acquire=acquire)
    exec(compile(source,__file__+':raw_original','exec'),scope)
    return scope['original'](words,memory,frame,profile)


def effects(events):
    result=[]
    for e in events:
        if e['kind']in('read','write'):
            if e['kind']=='read'and e['address']==e['pc']and e['width']==4:continue
            result.append(dict(op=e['kind'],pc=e['pc'],address=e['address'],width=e['width'],value=int.from_bytes(bytes.fromhex(e['value']),'little')))
        elif e['kind']=='atomic':
            result.append(dict(op='read',pc=e['pc'],address=e['address'],width=e['width'],value=e['observed']))
            value=(e['desired']if e['observed']==e['expected']else e['observed'])if e['op']=='CASH'else(e['observed']+e['desired'])&65535
            result.append(dict(op='write',pc=e['pc'],address=e['address'],width=e['width'],value=value))
    return result


def target(path,words,memory,frame,profile):
    initial=dict(memory=previous.pack(memory.bytes),frame=release.encode_frame(frame),profile=profile,
        acquire_contract=memory.acquire_contract,release_contract=memory.release_contract)
    if path.exists():
        value=json.loads(path.read_text());assert value['input']==initial
        result=value['result'];result['memory']=previous.unpack(result['memory'])
        result['frame']['q']=[bytes.fromhex(v)for v in result['frame']['q']];return result
    result=original(words,memory,copy.deepcopy(frame),profile)
    previous.write(path,dict(input=initial,result=dict(result,memory=previous.pack(result['memory']),frame=release.encode_frame(result['frame']))))
    return result


def save(path,route,result,**metadata):
    document=release.checkpoint(route.backing,result,key_profile=route.a.pac_provider.config,return_pc=RETURN)
    document.update(acquire_contract=route.backing.acquire_contract,lifecycle=metadata,
        provenance='SPTM_ACQUIRE_RELEASE_EXPLICIT_FUNCTION_LIFECYCLE')
    previous.write(path,document)


def restore(path,words):
    v=json.loads(Path(path).read_text())
    assert v['provenance']=='SPTM_ACQUIRE_RELEASE_EXPLICIT_FUNCTION_LIFECYCLE'
    f=v['frame'];f['q']=[bytes.fromhex(q)for q in f['q']]
    m=acquire.Memory({int(a,16):x for a,x in v['memory'].items()},v['writable'],
        acquire_contract=v['acquire_contract'],release_contract=v['release_contract'])
    r=acquire.Route(m,f,words,key_profile=v['key_profile']);r.a.pac_provider.active_context=v['active_context']
    r.domain.events=v['events']
    return r,v


def compare(model,raw,memory):
    assert model['frame']==raw['frame'],('Frame',model['frame'],raw['frame'])
    assert model['stop']==raw['stop'],('stop',model['stop'],raw['stop'])
    assert model['retired_instructions']==raw['retired_instructions']
    assert memory.bytes==raw['memory'],'full sparse RAM'
    assert effects(model['events'])==raw['effects'],('ordered effects',effects(model['events']),raw['effects'])


def run(payload,output):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    if(out/'checks.json').exists():
        cached=json.loads((out/'checks.json').read_text());assert cached['status']=='PASS'
        print(json.dumps(dict(status='PASS',cached=True,new_cases=cached['new_cases'],new_retired_instructions=cached['new_retired_instructions'])));return cached
    previous.write(out/'experiment.json',dict(hypothesis='full target8c2c8 computes metadata slot and actually produces the reference/lock consumed by8c4f0 on the same RAM and order domain',
        expected='shared4->6->4, last0->2->0, exclusive0->2->1->0; failures preserve target effects and exact Frame',
        reject='host resets counter, borrowed runtime globals, implied native BootArgs/world or skipped acquisition',
        scope='explicit main-physical-region function ABI; no original native caller continuation',old_cases_reexecuted=0))
    words,rows=acquire.bind(payload)
    previous.write(out/'source.json',dict(payload=str(payload),acquire_entry=acquire.ENTRY,acquire_end=acquire.END,
        release_entry=release.ENTRY,words=rows,original_words=len(rows),abi=dict(physical_region=[PA_LOW,PA_HIGH],physical=PA,
        metadata_base=META_BASE,metadata_slot=META,range_globals=[acquire.LOW,acquire.HIGH,acquire.METADATA_BASE],
        provenance='caller-provided software function inputs, not device globals'),
        reuse='existing original Unicorn harness, SPTM instruction interpreter, QEMU-derived PAC and same-memory SerialOrderDomain'))
    subprocess.run(['gcc','-std=c11','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),'-o',str(out/'lifecycle.so')],check=True)
    lib=C.CDLL(str((out/'lifecycle.so').resolve()))
    class Result(C.Structure):_fields_=[(n,C.c_uint32)for n in('status','acquire_old','acquired','released','kind')]+[('metadata',C.c_uint64)]
    lib.metadata_lifecycle.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint,C.POINTER(Result)]
    cases=[('shared-reference',8,4,0),('last-reference',8,0,0),('exclusive',4,0,0),
        ('exclusive-contended',4,2,0),('missing-region-high',8,4,2),('missing-counter',8,4,8),('missing-kind-after-RMW',8,4,16)]
    checks=[]
    for name,kind,count,missing in cases:
        if(out/(name+'-checks.json')).exists():
            cached=json.loads((out/(name+'-checks.json')).read_text());assert cached['status']=='PASS'
            checks.append(cached);continue
        record=bytearray(range(0x90,0xa0));record[:3]=count.to_bytes(2,'little')+bytes([kind])
        data={B+p+j:v for p,(w,_)in words.items()for j,v in enumerate(w.to_bytes(4,'little'))}
        for address,value,bit in[(acquire.LOW,PA_LOW,1),(acquire.HIGH,PA_HIGH,2),(acquire.METADATA_BASE,META_BASE,4)]:
            if not missing&bit:data.update({address+j:v for j,v in enumerate(value.to_bytes(8,'little'))})
        data.update({META+j:v for j,v in enumerate(record)if not(missing&8 and j<2 or missing&16 and j==2)})
        data.update({STACK+j:0xa5 for j in range(256)})
        memory=acquire.Memory(data,[(META,META+16),(STACK,STACK+256)],acquire_contract='same-domain synchronous acquire',release_contract='same-domain synchronous release')
        f=dict(x=[0xa1b00000+j*0x101 for j in range(31)],q=[bytes([j+1])*16 for j in range(32)],pc=acquire.ENTRY,sp=SP,nzcv=10,fpcr=0,fpsr=0)
        f['x'][0]=PA;f['x'][30]=RETURN;profile=previous.key_profile()
        raw=target(out/(name+'-acquire-target.json'),words,memory,f,profile)
        route=acquire.Route(memory,f,words,key_profile=profile)
        acquired=acquire.call(route,acquire.ENTRY,RETURN)
        save(out/(name+'-acquire-checkpoint.json'),route,acquired,stage='acquire',caller_input=PA,metadata_expected=META)
        compare(acquired,raw,memory)
        after_acquire=int.from_bytes(bytes(memory.bytes.get(META+j,record[j])for j in range(2)),'little')
        total=acquired['retired_instructions'];stages=[acquired['stop']]
        if acquired['stop']['kind']=='returned':
            produced=f['x'][0];assert produced==META
            assert any(e['kind']=='atomic'and e['pc']==acquire.ADD for e in acquired['events'])
            # An explicit second function invocation passes the real return
            # value. Nothing writes/reset the metadata between the calls.
            before_release=dict(memory.bytes);f['pc']=release.ENTRY;f['x'][30]=RETURN
            raw=target(out/(name+'-release-target.json'),words,memory,f,profile)
            released=acquire.call(route,release.ENTRY,RETURN)
            save(out/(name+'-checkpoint.json'),route,dict(released,events=route.domain.events),
                stage='released',acquire_checkpoint=str(out/(name+'-acquire-checkpoint.json')),produced_metadata=produced)
            compare(released,raw,memory)
            assert before_release[META+2]==memory.bytes[META+2]
            assert len([e for e in route.domain.events if e['kind']=='atomic'and e['pc']==acquire.ADD])==1
            total+=released['retired_instructions'];stages.append(released['stop'])
            final=released;checkpoint_path=out/(name+'-checkpoint.json')
        else:final=acquired;checkpoint_path=out/(name+'-acquire-checkpoint.json')
        c_record=C.create_string_buffer(bytes(record),16);reference=Result()
        lib.metadata_lifecycle(c_record,PA_LOW,PA_HIGH,META_BASE,PA,missing,C.byref(reference))
        for j in range(16):
            if META+j in memory.bytes:assert c_record.raw[j]==memory.bytes[META+j],('independent C',name,j)
        assert after_acquire==reference.acquired or reference.status==1
        expected={0:'returned',1:'memory',3:'boundary'}[reference.status]
        assert final['stop']['kind']==expected,(name,'independent C branch')
        if reference.status==0:assert reference.metadata==META and reference.kind==kind
        back,doc=restore(checkpoint_path,words)
        assert back.s==f and back.backing.bytes==memory.bytes and back.a.pac_provider.active_context==route.a.pac_provider.active_context
        checks.append(dict(name=name,status='PASS',new_retired_instructions=total,control_before=count,control_after_acquire=after_acquire,
            control_final=int.from_bytes(bytes(memory.bytes.get(META+j,record[j])for j in range(2)),'little'),kind=kind,
            stops=stages,full_Frame_RAM_ordered_effects_equal=True,independent_C_equal=True,checkpoint_restored=True,
            acquisition_and_release_same_RAM=True,checkpoint=str(checkpoint_path)))
        previous.write(out/(name+'-checks.json'),checks[-1])
    result=dict(status='PASS',new_cases=len(checks),new_retired_instructions=sum(v['new_retired_instructions']for v in checks),
        old_cases_reexecuted=0,checks=checks,original_acquire_words=138,reused_release_words=32,
        domain='same SerialOrderDomain and caller-owned memory object throughout each lifecycle',native_boot_or_world_replaced=False)
    previous.write(out/'checks.json',result);print(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--payload',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    run(**vars(p.parse_args()))
