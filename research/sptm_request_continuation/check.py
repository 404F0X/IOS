"""Only new 8c4f0 inputs: original Unicorn words / existing executor / readable C."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess
import unicorn
from unicorn import arm64_const as A
from research.sptm.owner_pac import OwnerPACArch,OwnerPACError,qarma,authenticate48
from .release import B,ENTRY,END,DIAGNOSTIC,RELEASE_ADD,RELEASE_ZERO,Memory,bind,release_frame,resume_release,encode_frame,checkpoint,restore

META,STACK,SP,RETURN=B+0x110000,B+0x120000,B+0x1200f0,0x7fffb000


def key_profile():
    return dict(algorithm='qarma5',version='base',key_lo=0x0123456789abcdef,key_hi=0xfedcba9876543210,
        key_name='APIB',va_bits=48,tbi=False,el=1,enib=True,el2_enabled=True,hcr_api=True,
        el3_present=False,scr_api=True,fpac=False,fpaccombined=False,bti=False,gcs=False,pauth_lr=False)


def pack(memory):
    result=[];a=None;data=bytearray()
    for p in sorted(memory):
        if data and p!=a+len(data):result.append([a,data.hex()]);data=bytearray()
        if not data:a=p
        data.append(memory[p])
    if data:result.append([a,data.hex()])
    return result


def unpack(blocks):return {a+j:v for a,raw in blocks for j,v in enumerate(bytes.fromhex(raw))}


def write(path,value):Path(path).write_text(json.dumps(value,indent=2)+'\n')


def original(words,memory,initial,profile):
    """Execute the original A64 body. PAC uses the existing explicit QEMU ABI."""
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set();data=dict(memory.bytes)
    for a in (*data,RETURN,DIAGNOSTIC):
        if a&~4095 not in pages:pages.add(a&~4095);u.mem_map(a&~4095,4096)
    for a,raw in pack(data):u.mem_write(a,bytes.fromhex(raw))
    def get(name):return u.reg_read(getattr(A,'UC_ARM64_REG_'+name.upper()))
    def put(name,value):u.reg_write(getattr(A,'UC_ARM64_REG_'+name.upper()),value)
    for j,v in enumerate(initial['x']):put('x'+str(j),v)
    for j,v in enumerate(initial['q']):put('q'+str(j),int.from_bytes(v,'little'))
    put('sp',initial['sp']);put('nzcv',initial['nzcv']<<28)
    for k in('fpcr','fpsr'):put(k,initial[k])
    def frame():
        return dict(x=[get('x'+str(j))for j in range(31)],q=[get('q'+str(j)).to_bytes(16,'little')for j in range(32)],
            pc=get('pc'),sp=get('sp'),nzcv=get('nzcv')>>28,fpcr=get('fpcr'),fpsr=get('fpsr'))
    stop=None;trace=[];effects=[];pre=None
    def halt(detail):
        nonlocal stop
        if stop is None:stop=detail
        u.emu_stop()
    def need(pc,a,n):
        missing=next((a+j for j in range(n)if a+j not in data),None)
        if missing is not None:halt(dict(kind='memory',pc=pc,address=a,width=n,first_missing=missing));return False
        return True
    def instruction(machine,pc,size,user):
        nonlocal pre
        pre=frame()
        if pc==RETURN:halt(dict(kind='returned',pc=pc));return
        if pc==DIAGNOSTIC:halt(dict(kind='boundary',pc=pc,reason='NEED_NONRETURNING_DIAGNOSTIC_SERVICE_94A84'));return
        if pc-B not in words:halt(dict(kind='unbound_code',pc=pc));return
        if len(trace)>=100:halt(dict(kind='instruction_budget',pc=pc));return
        word,text=words[pc-B];trace.append(dict(pc=pc,bytes=word.to_bytes(4,'little').hex()))
        if pc==B+0x8c500 and not need(pc,get('x0')+2,1):return
        if pc==RELEASE_ADD:
            if memory.release_contract!='same-domain synchronous release':halt(dict(kind='release_authority',pc=pc,address=get('x0'),width=2));return
            if not need(pc,get('x0'),2):return
        if pc==RELEASE_ZERO and memory.release_contract!='same-domain synchronous release':
            halt(dict(kind='release_authority',pc=pc,address=get('x0'),width=2));return
        if pc==B+0x8c54c and not need(pc,get('sp')+0x10,16):return
        if text.strip()in('pacibsp','retab'):
            try:c=OwnerPACArch(None,None,{},config=profile)._context(pc)
            except OwnerPACError as e:halt(dict(kind='pac_authority',pc=e.pc,reason=e.why));return
            if text.strip()=='pacibsp':
                v=qarma.sign_canonical48(get('x30'),get('sp'),c['key_lo'],c['key_hi'],algorithm=c['algorithm'],version=c['version'])
                put('x30',v);put('pc',pc+4)
            else:
                v,ok=authenticate48(get('x30'),get('sp'),c['key_lo'],c['key_hi'],algorithm=c['algorithm'],version=c['version'])
                assert ok;put('pc',v)
    def read(machine,access,a,n,value,user):
        pc=get('pc')
        if not need(pc,a,n):return
        effects.append(dict(op='read',pc=pc,address=a,width=n,value=int.from_bytes(bytes(data[a+j]for j in range(n)),'little')))
    def store(machine,access,a,n,value,user):
        if not any(lo<=a and a+n<=hi for lo,hi in memory.writable):
            halt(dict(kind='write_backing',pc=get('pc'),address=a,width=n));return
        value&=(1<<(8*n))-1
        data.update({a+j:v for j,v in enumerate(value.to_bytes(n,'little'))})
        effects.append(dict(op='write',pc=get('pc'),address=a,width=n,value=value))
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ,read);u.hook_add(unicorn.UC_HOOK_MEM_WRITE,store)
    u.emu_start(initial['pc'],0,count=100)
    assert stop is not None
    blocked=stop['kind']in('memory','write_backing','release_authority','pac_authority')
    return dict(frame=pre if blocked else frame(),memory=data,stop=stop,trace=trace,
        effects=effects,retired_instructions=len(trace)-int(blocked))


def semantic_effects(events):
    result=[]
    for e in events:
        if e['kind']in('read','write'):
            if e['kind']=='read'and e['address']==e['pc']and e['width']==4:continue
            result.append(dict(op=e['kind'],pc=e['pc'],address=e['address'],width=e['width'],value=int.from_bytes(bytes.fromhex(e['value']),'little')))
        elif e['kind']=='atomic':
            result.extend([dict(op='read',pc=e['pc'],address=e['address'],width=e['width'],value=e['observed']),
                dict(op='write',pc=e['pc'],address=e['address'],width=e['width'],value=(e['observed']+e['desired'])&0xffff)])
    return result


def run(payload,output):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    if(out/'checks.json').exists():
        result=json.loads((out/'checks.json').read_text());assert result['status']=='PASS'
        if not result.get('saved_missing_reference_continued'):
            return continue_saved_reference(payload,out,result)
        print(json.dumps(dict(result,cached=True),indent=2));return result
    write(out/'experiment.json',dict(hypothesis='complete target8c4f0 releases a shared halfword reference by2 or exclusive lock to0 according to kind, with bypass and diagnostic paths preserving original effects',
        expected='original Unicorn, existing SPTM interpreter and independent readable C agree on actual state mutation; missing source/order/PAC stays strict',
        reject='default native world/keys/BootArgs, prefilled function output, rollback of an invalid-state RMW',old_cases_reexecuted=0,
        scope='independent explicit software function ABI, not native boot continuation'))
    words,rows=bind(payload)
    write(out/'source.json',dict(payload=str(payload),entry=ENTRY,end=END,function_words=rows,
        boundary='stripped image has no LC_FUNCTION_STARTS; closed CFG RETAB8c554/diagnosticBL8c56c, next actual PACIBSP8c570',
        code_reuse=['research/sptm/startup.py:execute','research/sptm/owner_pac.py:OwnerPACArch',
            'research/sptm/ordered_memory.py:SerialOrderDomain/OrderedMemory'],
        added_architecture_operations=[dict(pc=RELEASE_ADD,word='78680008',operation='LDADDLH release add half'),
            dict(pc=RELEASE_ZERO,word='489ffc1f',operation='STLRH release zero half')]))
    subprocess.run(['gcc','-std=c11','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_name('release.c')),
        '-o',str(out/'release.so')],check=True)
    lib=C.CDLL(str((out/'release.so').resolve()))
    class Reference(C.Structure):_fields_=[(n,C.c_uint32)for n in('result','operation','old_value','new_value')]
    lib.frame_release_reference.argtypes=[C.c_void_p,C.c_uint16,C.c_int,C.POINTER(Reference)]
    cases=[('shared-reference',8,6,0xffff,True,True),('last-shared-reference',8,2,0xffff,True,True),
        ('exclusive-release',4,1,0xffff,True,True),('bypass-kind25',25,9,0xffff,True,True),
        ('bypass-kind26',26,0,0xffff,True,True),('bypass-kind54',54,0xffff,0xffff,True,True),
        ('zero-reference-diagnostic',8,0,0xffff,True,True),('odd-reference-diagnostic',8,3,0xffff,True,True),
        ('missing-kind',8,6,0xfffb,True,True),('missing-reference',8,6,0xfffc,True,True),
        ('missing-RMW-release-authority',8,6,0xffff,False,True),('missing-store-release-authority',4,1,0xffff,False,True),
        ('missing-PAC-profile',8,6,0xffff,True,False)]
    checks=[]
    for name,kind,control,defined,authority,pac in cases:
        data={B+p+j:v for p,(w,_)in words.items()for j,v in enumerate(w.to_bytes(4,'little'))}
        record=bytearray((0xa0+j)&255 for j in range(16));record[:2]=control.to_bytes(2,'little');record[2]=kind
        data.update({META+j:v for j,v in enumerate(record)if defined&(1<<j)})
        data.update({STACK+j:0xa5 for j in range(0x100)})
        f=dict(x=[0xa1b00000+j*0x101 for j in range(31)],q=[bytes([j+1])*16 for j in range(32)],
            pc=ENTRY,sp=SP,nzcv=10,fpcr=0,fpsr=0);f['x'][0]=META;f['x'][30]=RETURN
        profile=key_profile()if pac else None
        mem=Memory(dict(data),[(STACK,STACK+0x100),(META,META+16)],release_contract='same-domain synchronous release'if authority else None)
        initial=dict(memory=pack(data),frame=encode_frame(f),profile=profile,contract=mem.release_contract)
        target_path=out/(name+'-target.json')
        if target_path.exists():
            target=json.loads(target_path.read_text());assert target['input']==initial
            raw=target['result'];raw['memory']=unpack(raw['memory']);raw['frame']['q']=[bytes.fromhex(v)for v in raw['frame']['q']]
        else:
            raw=original(words,mem,copy.deepcopy(f),profile)
            write(target_path,dict(input=initial,result=dict(raw,memory=pack(raw['memory']),frame=encode_frame(raw['frame']))))
        # Target is saved before the independent existing-word executor or C.
        model=release_frame(mem,f,words,key_profile=profile,return_pc=RETURN)
        write(out/(name+'-checkpoint.json'),checkpoint(mem,model,key_profile=profile,return_pc=RETURN))
        assert model['frame']==raw['frame'],(name,'full Frame',model['frame'],raw['frame'])
        assert model['stop']==raw['stop'],(name,'stop',model['stop'],raw['stop'])
        assert model['retired_instructions']==raw['retired_instructions'],(name,'count')
        assert mem.bytes==raw['memory'],(name,'full sparse RAM')
        assert semantic_effects(model['events'])==raw['effects'],(name,'ordered data effects',semantic_effects(model['events']),raw['effects'])
        c=C.create_string_buffer(bytes(record),16);ref=Reference()
        if pac:
            lib.frame_release_reference(c,defined,authority,C.byref(ref))
            for j in range(16):
                if META+j in mem.bytes:assert c.raw[j]==mem.bytes[META+j],(name,'C metadata',j)
            expected={0:'returned',1:'boundary',2:'memory',3:'memory',4:'release_authority'}[ref.result]
            assert model['stop']['kind']==expected,(name,'independent C result')
            if ref.operation:
                releases=[e for e in model['events']if e['kind']in('atomic','target-release-publication')]
                assert len(releases)==1 and releases[0]['order']=='release'
        restored=restore(out/(name+'-checkpoint.json'))
        assert restored['memory'].bytes==mem.bytes and restored['frame']==f
        checks.append(dict(name=name,status='PASS',new_retired_instructions=raw['retired_instructions'],
            control_before=control,control_after=int.from_bytes(bytes(mem.bytes.get(META+j,record[j])for j in range(2)),'little'),kind=kind,
            stop=model['stop'],full_Frame_RAM_ordered_data_equal=True,independent_C_metadata_and_branch_equal=pac,
            checkpoint_restored_equal=True))
    result=dict(status='PASS',new_cases=len(checks),new_retired_instructions=sum(c['new_retired_instructions']for c in checks),
        original_target_function_words=len(words),old_cases_reexecuted=0,checks=checks,
        native_boot_or_world_replaced=False,unimplemented_boundary='nonreturning diagnostic94a84; normal function returns through actual RETAB')
    write(out/'checks.json',result)
    return continue_saved_reference(payload,out,result)


def continue_saved_reference(payload,out,result):
    """One NEW resumed input. The existing13 cases and their prefix stay saved."""
    words,_=bind(payload);parent=out/'missing-reference-checkpoint.json';saved=restore(parent)
    memory,f=saved['memory'],saved['frame']
    assert f['pc']==RELEASE_ADD and saved['active_context']==saved['key_profile']
    assert META not in memory.bytes and META+1 not in memory.bytes
    # The caller explicitly supplies the formerly absent reference halfword;
    # no metadata pointer, kind, stack, caller register or result is replaced.
    memory.bytes.update({META:6,META+1:0})
    initial=dict(memory=pack(memory.bytes),frame=encode_frame(f),profile=saved['key_profile'],contract=memory.release_contract)
    path=out/'continued-shared-reference-target.json'
    if path.exists():
        document=json.loads(path.read_text());assert document['input']==initial
        raw=document['result'];raw['memory']=unpack(raw['memory']);raw['frame']['q']=[bytes.fromhex(v)for v in raw['frame']['q']]
    else:
        raw=original(words,memory,copy.deepcopy(f),saved['key_profile'])
        write(path,dict(input=initial,result=dict(raw,memory=pack(raw['memory']),frame=encode_frame(raw['frame']))))
    r=resume_release(memory,f,words,key_profile=saved['key_profile'],return_pc=saved['return_pc'],active_context=saved['active_context'])
    cp=checkpoint(memory,r,key_profile=saved['key_profile'],return_pc=saved['return_pc'])
    cp.update(parent_checkpoint=str(parent),explicit_new_input=dict(address=META,bytes='0600',source='caller-provided missing halfword for finite function continuation'))
    write(out/'continued-shared-reference-checkpoint.json',cp)
    assert r['frame']==raw['frame']and memory.bytes==raw['memory']and r['stop']==raw['stop']
    assert semantic_effects(r['events'])==raw['effects']
    assert r['retired_instructions']==raw['retired_instructions']==8
    lib=C.CDLL(str((out/'release.so').resolve()))
    class Reference(C.Structure):_fields_=[(n,C.c_uint32)for n in('result','operation','old_value','new_value')]
    lib.frame_release_reference.argtypes=[C.c_void_p,C.c_uint16,C.c_int,C.POINTER(Reference)]
    record=bytearray(16);record[:3]=bytes((6,0,8));buffer=C.create_string_buffer(bytes(record),16);ref=Reference()
    lib.frame_release_reference(buffer,0xffff,1,C.byref(ref))
    assert(ref.result,ref.old_value,ref.new_value)==(0,6,4)
    assert bytes(memory.bytes[META+j]for j in range(2))==buffer.raw[:2]
    back=restore(out/'continued-shared-reference-checkpoint.json')
    assert back['frame']==f and back['memory'].bytes==memory.bytes and back['active_context']is None
    result['checks'].append(dict(name='continued-shared-reference',status='PASS',new_retired_instructions=8,
        resumed_PC=RELEASE_ADD,parent_checkpoint=str(parent),stop=r['stop'],control_before=6,control_after=4,
        full_Frame_RAM_ordered_data_equal=True,independent_C_metadata_and_branch_equal=True,checkpoint_restored_equal=True))
    result.update(new_cases=len(result['checks']),new_retired_instructions=result['new_retired_instructions']+8,
        saved_missing_reference_continued=True)
    write(out/'checks.json',result);print(json.dumps(dict(status='PASS',new_cases=result['new_cases'],
        new_retired_instructions=result['new_retired_instructions'],new_resumed_instructions=8,cached_prior_cases=13),indent=2))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--payload',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);run(**vars(p.parse_args()))
