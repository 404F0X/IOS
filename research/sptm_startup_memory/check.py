"""New allocator/caller cases: target words, raw Unicorn, readable C state."""
import argparse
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

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from research.sptm import adapter, caller_after_owner, event5
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm_startup_memory import runtime
from research.sptm_startup_memory.words import WORDS
import unicorn
from unicorn import arm64_const as A

B=runtime.B
ARENA=B+0x100000
METADATA=B+0xe0000
U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Service=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))


class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('service',Service)]


class Result(C.Structure):
    _fields_=[('physical',U),('stop_pc',U)]


def source_binding(api):
    with (api.artifact_root/'firmware/sptm.t8132.release.im4p.payload').open('rb') as f:
        h=struct.unpack('<8I',f.read(32));commands=f.read(h[5]);cursor=0;segments=[]
        for _ in range(h[4]):
            cmd,size=struct.unpack_from('<II',commands,cursor)
            if cmd==25:
                row=struct.unpack_from('<II16sQQQQIIII',commands,cursor)
                segments.append((row[3],row[5],row[6]))
            cursor+=size
        for pc,(word,_) in WORDS.items():
            va,offset,_=next(s for s in segments if s[0]<=B+pc<B+pc+4<=s[0]+s[2])
            f.seek(offset+B+pc-va)
            assert f.read(4)==word.to_bytes(4,'little'),hex(pc)
    return dict(new_words=len(WORDS),source='firmware/sptm.t8132.release.im4p.payload',
                allocator='87334..877a4',caller='89ed8..8a024',bzero='6b9e0 with shared tail')


def readable(library,data,calls,*,mmu=False):
    ram=bytearray(data);errors=[];services_called=[];results=[]
    @Read
    def read(ctx,address,out,width):
        if not B<=address<=B+len(ram)-width:
            errors.append(['read',hex(address),width]);return -1
        C.memmove(out,bytes(ram[address-B:address-B+width]),width);return 0
    @Write
    def write(ctx,address,value,width):
        if not B<=address<=B+len(ram)-width:
            errors.append(['write',hex(address),width]);return -1
        ram[address-B:address-B+width]=C.string_at(value,width);return 0
    @Service
    def service(ctx,pc,x0,x1,out):
        services_called.append([hex(pc),hex(x0),hex(x1)])
        if mmu and pc in (B+0x8789c,B+0x877a8):
            def integer(address,width=8):
                return int.from_bytes(ram[address-B:address-B+width],'little')
            def put(address,value,width=8):
                ram[address-B:address-B+width]=value.to_bytes(width,'little')
            root=integer(B+0x5bb30)
            table=root
            for level in (1,2,3):
                shift=integer(B+0xfc80+level*0x38+0x10)
                mask=integer(B+0xfc80+level*0x38+0x18)
                slot=ARENA+table-0x200000+((x0&mask)>>shift)*8
                pte=integer(slot)
                assert pte&3==3
                if level<3:table=pte&0xfffffffff000
            if pc==B+0x8789c:
                put(slot,0)
                refcount=METADATA+((table-0x200000)>>14)*16+8
                put(refcount,(integer(refcount,2)-1)&0xffff,2)
            else:
                put(slot,(pte&0xff9fffffffffff23)|((x1<<4)&0xc0)|((x1&3)<<53))
            out[0]=0
            return 0
        return 1
    services=Services(None,read,write,service)
    for kind,pages,pool in calls:
        result=Result()
        rc=library.sptm_boot_allocate(C.byref(services),B,kind,pages,pool,C.byref(result))
        results.append(dict(rc=rc,physical=result.physical,stop_pc=result.stop_pc))
        if rc:break
    assert not errors,errors
    return ram,results,services_called


def original(data,state,boundary,key):
    """Unmodified arithmetic/load/store/LDAPR words; PAC uses admitted lab keys."""
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.mem_map(B,(len(data)+4095)&~4095)
    u.mem_write(B,data)
    for i,value in enumerate(state['x']):u.reg_write(getattr(A,'UC_ARM64_REG_X'+str(i)),value)
    for i,value in enumerate(state['q']):u.reg_write(getattr(A,'UC_ARM64_REG_Q'+str(i)),int.from_bytes(value,'little'))
    u.reg_write(A.UC_ARM64_REG_SP,state['sp']);u.reg_write(A.UC_ARM64_REG_NZCV,state['nzcv']<<28)
    effects=[];visited=[]
    def instruction(u,pc,size,ctx):
        if pc==boundary:u.emu_stop();return
        offset=pc-B
        code=original.code_words
        assert offset in code,('raw target left covered body',hex(pc))
        word,text=code[offset];visited.append(pc)
        assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        if text=='pacibsp':
            lr=u.reg_read(A.UC_ARM64_REG_X30);sp=u.reg_read(A.UC_ARM64_REG_SP)
            signed=event5.qarma.sign_canonical48(lr,sp,key['key_lo'],key['key_hi'],
                algorithm=key['algorithm'],version=key['version'])
            u.reg_write(A.UC_ARM64_REG_X30,signed);u.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif text=='retab':
            from research.sptm.owner_pac import authenticate48
            target,ok=authenticate48(u.reg_read(A.UC_ARM64_REG_X30),u.reg_read(A.UC_ARM64_REG_SP),
                key['key_lo'],key['key_hi'],algorithm=key['algorithm'],version=key['version'])
            assert ok
            u.reg_write(A.UC_ARM64_REG_PC,target)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(A.UC_ARM64_REG_PC)
        data=bytes(u.mem_read(address,width)) if kind==unicorn.UC_MEM_READ else (value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r' if kind==unicorn.UC_MEM_READ else 'w',pc,address,data.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(state['pc'],0,count=150000)
    result=dict(x=[u.reg_read(getattr(A,'UC_ARM64_REG_X'+str(i))) for i in range(31)],
        q=[u.reg_read(getattr(A,'UC_ARM64_REG_Q'+str(i))).to_bytes(16,'little') for i in range(32)],
        sp=u.reg_read(A.UC_ARM64_REG_SP),pc=u.reg_read(A.UC_ARM64_REG_PC),nzcv=u.reg_read(A.UC_ARM64_REG_NZCV)>>28)
    assert result['pc']==boundary,hex(result['pc'])
    return bytes(u.mem_read(B,len(data))),result,effects,visited


def prepare(api,*,mmu=False):
    p=prepare_owner_return(api);s=p.state
    s.update(pstate_sp=0,active_sp_bank='SP_EL0',sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,world_bank=p.context['bank'],
        pstate_sp=0,sp_banks={'SP_EL0':s['sp'],'SP_EL1':B+0xc9000})
    caller_after_owner.resume_60324(p.route,p.token,stop_before_event_arguments=True)
    if len(p.backing.data)<0x180000:p.backing.data.extend(bytes([0xa5])*(0x180000-len(p.backing.data)))
    inputs=[]
    def seed(a,v,n=8):
        data=v if isinstance(v,bytes) else v.to_bytes(n,'little')
        p.memory.write(0,a,data);inputs.append(dict(address=hex(a),bytes=data.hex()))
    # Pre-MMU boot RAM is an explicit phase input, separate from later owner
    # fixture state. No target bit11 or allocated-pointer results are supplied.
    seed(B+0xa53f8,0x300 if mmu else 0)
    seed(B+0x5bb40,0x200000);seed(B+0x59220,ARENA)
    seed(B+0x59200,0,4);seed(B+0x59204,0,4)
    seed(B+0x594e0,METADATA);seed(METADATA,bytes([0xa5])*0x1000)
    seed(ARENA,bytes([0xa5])*0x54000)
    if mmu:
        seed(B+0x5bb48,0x280000)
        seed(B+0xa5a58,1,4);seed(B+0xa5a60,0x200000)
        seed(B+0xa5a68,ARENA);seed(B+0xa5a70,0x20,4)
        root=0x258000
        seed(B+0x5bb30,root)
        for physical in (root,0x25c000,0x260000):
            seed(ARENA+physical-0x200000,bytes(0x4000))
        # Explicit complete initial mappings for every page the new caller
        # allocates. Root/L2/L3 live outside those 21 allocation pages.
        for i in range(21):
            va=ARENA+i*0x4000
            for level,(physical,next_pa) in enumerate(((root,0x25c000),(0x25c000,0x260000),(0x260000,0x200000+i*0x4000)),1):
                shift=p.backing.integer(B+0xfc80+level*0x38+0x10)
                mask=p.backing.integer(B+0xfc80+level*0x38+0x18)
                slot=ARENA+physical-0x200000+((va&mask)>>shift)*8
                seed(slot,next_pa|3|(0xfc if level==3 else 0))
            entry=copy.deepcopy(p.finite.entries[0]);entry.update(id='allocator-leaf-'+str(i),va=va,valid=True)
            p.finite.entries.append(entry)
        for physical in (root,0x25c000,0x260000):
            record=METADATA+((physical-0x200000)>>14)*16
            seed(record+2,8,1);seed(record+0xa,0,1)
        seed(METADATA+((0x260000-0x200000)>>14)*16+8,21,2)
        for access in p.finite.accesses:access['complete']=True
    key=lab_config()
    arch=runtime.AllocationArch(p.route.a,p.bank_arch,p.memory,s,key_b=key,key_a=None,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=p.route.a,scope_inventory=dict(complete=True,
            ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete',other_async_operations=[]))
    p.route.a=arch;arch.begin(s['pc'],p.token)
    return p,inputs,arch,key


def run(api,out,names=None):
    binding=source_binding(api)
    so=out/'allocator.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
                    str(Path(__file__).with_name('allocator.c'))],check=True,timeout=45)
    library=C.CDLL(str(so.resolve()))
    library.sptm_boot_allocate.argtypes=[C.POINTER(Services),U,C.c_uint32,C.c_uint32,C.c_uint32,C.POINTER(Result)]
    library.sptm_boot_allocate.restype=C.c_int
    cases=[]
    for name,entry,args,calls,boundary in (
        ('two-page-allocation',0x87334,[35,2,2],[(35,2,2)],B+0x602b0),
        ('mmu-startup-allocation-loop',0x89ed8,[0x200000,0x100000,B+0x58228],
         [(1,1,2),(35,1,2)]*10+[(1,1,2)],B+0x72440)):
        if names and name not in names:continue
        mmu=entry==0x89ed8
        p,inputs,arch,key=prepare(api,mmu=mmu);s=p.state
        s['x'][:3]=args;s['x'][30]=B+0x602b0;s['pc']=B+entry
        data=bytes(p.backing.data);initial=copy.deepcopy(s)
        baseline=len(p.domain.events)
        if entry==0x87334:
            outcome=runtime.resume(p.route,p.token,return_pc=boundary)
            assert outcome==dict(status='RETURNED',pc=boundary)
        else:
            outcome=p.stop(lambda:runtime.resume(p.route,p.token))
            assert outcome['pc']==hex(boundary),outcome
        original.code_words=arch.code_words
        raw,frame,effects,visited=original(data,initial,boundary,key)
        assert {k:s[k] for k in frame}==frame,'raw GPR/SIMD/SP/PC/NZCV mismatch'
        assert bytes(p.backing.data)==raw,'raw complete RAM mismatch'
        # Unicorn splits pair SIMD accesses into 8-byte beats; normalize both
        # complete access streams to equal ordered bytes, without filtering.
        native=[[('w' if e['kind']=='write' else 'r'),e['pc'],e['address'],e['value']]
                for e in p.domain.events[baseline:]
                if e['kind'] in ('read','write','completed-acquire') and e['pc']!=e['address']]
        def beats(rows):
            return [(kind,pc,a+i,byte) for kind,pc,a,h in rows for i,byte in enumerate(bytes.fromhex(h))]
        if beats(native)!=beats(effects):
            left,right=beats(native),beats(effects)
            i=next((i for i,(a,b) in enumerate(zip(left,right)) if a!=b),min(len(left),len(right)))
            (out/'access-difference.json').write_text(json.dumps(dict(index=i,
                native=left[max(0,i-16):i+32],raw=right[max(0,i-16):i+32],
                native_events=native[:30],raw_events=effects[:30],lengths=[len(left),len(right)]),indent=2))
            raise AssertionError('raw memory-access order mismatch: '+str(out/'access-difference.json'))
        model,results,services=readable(library,data,calls,mmu=mmu)
        assert all(r['rc']==0 for r in results),(results,services)
        count=sum(c[1] for c in calls)
        assert p.backing.integer(B+0x59204,4)==count
        for a,n in ((B+0x59204,4),(METADATA,0x1000),(ARENA,count*0x4000)):
            assert bytes(p.backing.data[a-B:a-B+n])==bytes(model[a-B:a-B+n]),hex(a)
        if entry==0x87334:assert s['x'][0]==results[-1]['physical']==0x200000
        else:
            pointers=[p.backing.integer(B+0x592d8+i*8) for i in range(10)]
            assert pointers==[ARENA+(i*2+1)*0x4000 for i in range(10)],pointers
            stores=[e for e in p.domain.events[baseline:] if e['kind']=='write' and e['pc']==B+0x89f54]
            assert len(stores)==10
        if mmu:
            assert len(services)==21
            assert len(arch.completed_requests)>=21
            for physical in (0x258000,0x25c000,0x260000):
                a=ARENA+physical-0x200000
                assert bytes(p.backing.data[a-B:a-B+0x4000])==bytes(model[a-B:a-B+0x4000])
        assert p.backing.integer(B+0xa53f8)==(0x300 if mmu else 0)
        checkpoint=dict(frame=dict(s,q=[v.hex() for v in s['q']]),ram=dict(base=hex(B),path=name+'.ram.bin'),
            explicit_inputs=inputs,stack_banks=p.bank_arch.stack_context,execution_context=p.context,
            fetch_token=p.token,architecture_phase='explicit MMU-active pool state' if mmu else 'explicit pre-MMU pool state',
            finite_context=p.finite.context,finite_entries=p.finite.entries,
            finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,
            pipeline=arch.pipeline_arch.pipeline,
            active_pac_frames=[dict(entry=hex(pc),depth=len(signers),
                signing_events=[signer.events for signer in signers])
                for pc,signers in arch.local_signers.items() if signers],
            effective_key_source='explicit lab_config; keys are supplied again when restoring, not serialized',
            maintenance=dict(window=arch.window,unmap_window=arch.unmap_window,
                local_epoch=arch.local_epoch,last_dsb=arch.last_dsb,completed_requests=arch.completed_requests))
        (out/(name+'.ram.bin')).write_bytes(raw)
        (out/(name+'.json')).write_text(json.dumps(checkpoint,indent=2)+'\n')
        cases.append(dict(name=name,outcome=outcome,allocated_pages=count,
            caller_pointer_stores=10 if entry==0x89ed8 else 0,
            raw_instructions=len(visited),raw_access_beats=len(effects),
            c_results=results,frame=dict(pc=hex(s['pc']),sp=hex(s['sp']),x=s['x']),
            checkpoint=name+'.json'))
    report=dict(result='PASS',new_cases=len(cases),uid=os.getuid(),binding=binding,cases=cases,
        scope='raw all GPR/SIMD/SP/PC/NZCV, complete RAM and ordered access bytes; C persistent allocator state',
        explicit_inputs='phase flags, pool RAM/aliases, complete page tables/TLB and access inventory, full stack and admitted PAC lab context; full boot not executed',
        remaining='DT lookup and bit11 publisher beyond caller prefix')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=len(cases),cases=[dict(name=c['name'],pages=c['allocated_pages'],pc=c['frame']['pc']) for c in cases],output=str(out))))


def main():
    p=argparse.ArgumentParser();p.add_argument('--artifact-root');p.add_argument('--case',action='append');a=p.parse_args()
    api=adapter.load_artifacts(a.artifact_root)
    out=Path(__file__).resolve().parents[2]/'runs/sptm-startup-memory'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try:run(api,out,a.case)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
if __name__=='__main__':main()
