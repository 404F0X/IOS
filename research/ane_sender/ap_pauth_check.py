"""Check only new AP sites/path, reusing saved LAB run and compiled QEMU C.

Unicorn executes ordinary original words.  At actual PAuth words an explicit
LAB hook calls the existing independent QEMU C sign/auth exports, then applies
the instruction's LR/PC effect.  No previous primitive suite is executed.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from initializer_check import InitializerArchitecture
from ap_pauth import APInstructionPAuth,lab_profile,SITES

REGS=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]


def check(payload,source_checkpoint,lab_directory,artifact_root,map_directory,sign_oracle,auth_oracle):
    initial=json.loads(source_checkpoint.read_text())
    produced=json.loads((lab_directory/'checkpoint.json').read_text())
    trace=json.loads((lab_directory/'trace.json').read_text())
    receipt=json.loads((map_directory/'source-receipt.json').read_text())
    words={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    abi=worker.handler_adapter.load_abi(artifact_root)
    raw=payload.read_bytes()
    def memory(saved):
        bus=worker.WorkerMemory(raw)
        for r in saved['ram']:bus.put(int(r['address'],16),bytes.fromhex(r['data']))
        bus.code=words
        return bus
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr
    auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):
        fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile()
    def pac(operation,pointer,modifier,key_name):
        key=config['keys'][key_name]
        return (sign if operation in ('PACIBSP','PACIA') else auth)(pointer,modifier,key['lo'],key['hi'],0,0)
    def oracle(frame,bus,start,end,*,stop_before=None):
        uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
        pages={a&~0xFFF for a in words if min(start,end)<=a<=max(start,end)}
        pages.add((int(frame.sp)-0x100)&~0xFFF);pages.add(int(frame.sp)&~0xFFF)
        for page in pages:uc.mem_map(page,0x1000)
        for a,data in words.items():
            if a&~0xFFF in pages:uc.mem_write(a,data)
        for page in pages:
            for a in range(page,page+0x1000):
                if a in bus.bytes:uc.mem_write(a,bytes([bus.bytes[a]]))
        for r,v in zip(REGS,frame.x):uc.reg_write(r,int(v))
        uc.reg_write(UC_ARM64_REG_SP,frame.sp)
        uc.reg_write(UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
        for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
        writes=[];ops=[]
        def hook(u,pc,size,user):
            if pc==stop_before:u.emu_stop();return
            if pc not in SITES:return
            word,operation,key_name,mod_source=SITES[pc]
            assert words[pc]==word.to_bytes(4,'little')
            pointer=u.reg_read(UC_ARM64_REG_X16 if operation=='PACIA' else UC_ARM64_REG_X8 if operation=='BLRAA' else UC_ARM64_REG_X30)
            modifier=u.reg_read(UC_ARM64_REG_SP if mod_source=='SP' else UC_ARM64_REG_X17)
            value=pac(operation,pointer,modifier,key_name)
            ops.append(dict(pc=hex(pc),operation=operation,pointer=hex(pointer),modifier=hex(modifier),result=hex(value)))
            if operation=='PACIA':u.reg_write(UC_ARM64_REG_X16,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
            elif operation=='PACIBSP':u.reg_write(UC_ARM64_REG_X30,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
            else:
                if operation=='BLRAA':u.reg_write(UC_ARM64_REG_X30,pc+4)
                u.reg_write(UC_ARM64_REG_PC,value)
        uc.hook_add(UC_HOOK_CODE,hook)
        uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,t,a,n,v,user:writes.append((u.reg_read(UC_ARM64_REG_PC),a,n,v.to_bytes(n,'little').hex())))
        uc.emu_start(start,end,count=100)
        return uc,writes,ops
    def equal(frame,uc):
        assert list(frame.x)==[uc.reg_read(r) for r in REGS]
        assert frame.sp==uc.reg_read(UC_ARM64_REG_SP) and frame.pc==uc.reg_read(UC_ARM64_REG_PC)
        assert frame.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15)
        assert all(bytes(frame.q[n])==uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32))
    rows=[]
    # New continuous prefix was executed once by initializer_lab.py. Compare
    # that saved output; never run the native prefix again for delivery.
    before=memory(initial);after=memory(produced)
    uc,writes,ops=oracle(load_frame(abi,initial),before,0xFFFFFE0008EB1308,0xFFFFFE0008EB1340,stop_before=0xFFFFFE0008EB133C)
    equal(load_frame(abi,produced),uc)
    native_writes=[tuple(r[1:]) for r in trace['accesses'] if r[0]=='w']
    assert writes==native_writes and len(writes)==12
    touched=set()
    for pc,a,n,data in writes:
        assert bytes(after.bytes[a+k] for k in range(n))==bytes(uc.mem_read(a,n))==bytes.fromhex(data)
        touched.update(range(a,a+n))
    assert before.bytes.keys()==after.bytes.keys()
    assert all(before.bytes[a]==after.bytes[a] for a in before.bytes if a not in touched)
    assert trace['accesses'][-1]==['fault',0xFFFFFE0008EB133C,0xFFFFFE0007C26E40,8]
    assert ops[0]['result']==trace['pauth'][0]['result']
    rows.append(dict(case='saved-real-initializer-prefix',entry='0xfffffe0008eb1308',stop='0xfffffe0008eb133c',writes=12,
        oracle='Unicorn ordinary words plus QEMU C PACIBSP; saved native output, all GPR/SIMD/SP/PC/NZCV/RAM/write-order equal'))
    # Isolated epilogue consumes only the real new prologue's saved stack.
    # It is not a claim that the missing initializer body or canary ran.
    frame=load_frame(abi,produced);frame.pc=0xFFFFFE0008EB18CC
    uc,writes,ops=oracle(frame,after,frame.pc,0xFFFFFE0008EB3168)
    arch=APInstructionPAuth(InitializerArchitecture(),after,config=config)
    worker.handler_adapter.run(after,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=0xFFFFFE0008EB3168)
    assert frame.error==0 and len(arch.events)==1 and arch.events[0]['operation']=='RETAB'
    equal(frame,uc);assert not writes
    assert frame.sp==int(initial['frame']['sp'],16) and frame.x[30]==int(trace['pauth'][0]['result'],16)
    rows.append(dict(case='isolated-real-epilogue-RETAB',entry='0xfffffe0008eb18cc',returned=hex(frame.pc),
        signed_stack_origin='new real prologue',full_initializer_returned=False,oracle='Unicorn restore words plus QEMU C auth'))
    # Actual in-function callback producer forms both pointer and modifier.
    frame=load_frame(abi,initial);frame.pc=0xFFFFFE0008EB1680
    bus=memory(initial);uc,writes,ops=oracle(frame,bus,frame.pc,0xFFFFFE0008EB1690)
    arch=APInstructionPAuth(InitializerArchitecture(),bus,config=config)
    worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=0xFFFFFE0008EB1690)
    equal(frame,uc);assert frame.error==0 and not writes
    assert frame.x[17]==0xBCAD and arch.events[0]['key_name']=='APIA'
    rows.append(dict(case='actual-PACIA-callback-producer',target='0xfffffe0008eb18f0',modifier='0xbcad',oracle='original ADRP/ADD/MOV and QEMU C sign'))
    # Caller authentication test: explicit LAB vtable slot input, no claimed
    # IOKit object/return. Actual MOV/MOVK produce the discriminator.
    frame=load_frame(abi,initial);frame.pc=0xFFFFFE0008EB3130
    frame.x[9]=0x3002C0
    modifier=0x3C680000003002C0;target=0xFFFFFE0008EB18F0
    frame.x[8]=pac('PACIA',target,modifier,'APIA')
    bus=memory(initial);uc,writes,ops=oracle(frame,bus,frame.pc,target)
    arch=APInstructionPAuth(InitializerArchitecture(),bus,config=config)
    worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=target)
    equal(frame,uc);assert frame.error==0 and frame.x[30]==0xFFFFFE0008EB313C and not writes
    rows.append(dict(case='isolated-caller-BLRAA',entry='0xfffffe0008eb3130',target=hex(target),modifier=hex(modifier),
        input='explicit LAB signed vtable slot ABI, not an IOKit producer',oracle='original MOV/MOVK plus QEMU C auth'))
    # New backend's absent/invalid context and failed authentication gates.
    def rejected(label,profile,pc,word,pointer,modifier,reason):
        bus=memory(initial);arch=APInstructionPAuth(InitializerArchitecture(),bus,config=profile)
        try:arch.operation(pc,word,pointer,modifier)
        except KeyError as exc:assert exc.args[0][0]==reason
        else:raise AssertionError(label)
        assert not bus.accesses and not bus.events
        rows.append(dict(case=label,strict_reason=reason))
    args=(0xFFFFFE0008EB1308,0xD503237F,0xFFFFFE0008EB3168,0x7C2F00)
    rejected('default-no-LAB-context',None,*args,'NEED_EXPLICIT_AP_PAUTH_CONTEXT')
    c=lab_profile();c['hcr_api']=False
    rejected('explicit-EL2-routing-trap',c,*args,'NEED_ENABLED_UNTRAPPED_AP_PAUTH')
    c=lab_profile();c['keys']['APIB']['scope']='unknown-world'
    rejected('unknown-effective-key-scope',c,*args,'NEED_EXPLICIT_AP_KEY_SCOPES')
    signed=int(trace['pauth'][0]['result'],16)
    rejected('RETAB-wrong-SP',config,0xFFFFFE0008EB18E8,0xD65F0FFF,signed,0x7C2F10,'AP_LAB_AUTHENTICATION_FAILURE')
    rejected('unbound-original-word',config,args[0],args[1]^1,args[2],args[3],'NEED_BOUND_AP_TARGET_WORD')
    report=dict(status='PASS',cases=len(rows),rows=rows,main_stop='0xfffffe0008eb133c',
        missing_address='0xfffffe0007c26e40',missing_width=8,software_LAB=True,hardware_binding=False,
        new_map_words=0,new_isa_semantics=0,old_primitive_suites_reexecuted=False,
        old_mode_AFPP_reexecuted=False,native_prefix_reexecuted_by_check=False,
        C_oracles=dict(sign=str(sign_oracle),auth=str(auth_oracle)),
        remaining='relocated AP GOT/stackguard, later IOKit resources and actual AP hardware PAuth context')
    (lab_directory/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=len(rows),main_stop=report['main_stop'],software_LAB=True)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','lab-directory','artifact-root','map-directory','sign-oracle','auth-oracle'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
