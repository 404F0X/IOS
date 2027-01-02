"""New registration caller; reuse accepted boot RAM, not old test runs."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import struct
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import startup,event5
from research.sptm.owner_pac import authenticate48,LOW,HIGH
from research.sptm_startup_memory.shared_export_check import restore
from research.sptm_startup_memory.sort_check import state_json
from research.sptm_request_lifecycle.registration import RegistrationArch,B,ENTRY,END
from research.sptm_request_lifecycle.registration_words import WORDS
import unicorn
from unicorn import arm64_const as A

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,U)
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write)]
class Result(C.Structure):
    _fields_=[('cell',U),('old',U),('stripped',U),('diagnostic',C.c_uint32)]


def bind(artifact_root):
    data=(artifact_root/'firmware/sptm.t8132.release.im4p.payload').read_bytes()
    h=struct.unpack_from('<8I',data);cursor=32;segments=[]
    for _ in range(h[4]):
        cmd,size=struct.unpack_from('<II',data,cursor)
        if cmd==25:
            row=struct.unpack_from('<II16sQQQQIIII',data,cursor)
            segments.append((row[3],row[5],row[6]))
        cursor+=size
    for pc,(word,_) in WORDS.items():
        va=B+pc;v,o,n=next(r for r in segments if r[0]<=va and va+4<=r[0]+r[2])
        assert data[o+va-v:o+va-v+4]==word.to_bytes(4,'little'),hex(pc)


def raw(data,initial,kb,ka,cpu,boundary):
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(name):return getattr(A,'UC_ARM64_REG_'+name.upper())
    def get(name):return u.reg_read(reg(name))
    def put(name,value):u.reg_write(reg(name),value)
    for i,v in enumerate(initial['x']):put('x'+str(i),v)
    for i,v in enumerate(initial['q']):put('q'+str(i),int.from_bytes(v,'little'))
    put('sp',initial['sp']);put('nzcv',initial['nzcv']<<28)
    effects=[];visited=[]
    def code(u,pc,size,_):
        if pc==boundary:u.emu_stop();return
        word,text=WORDS[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if text=='pacibsp':
            put('x30',event5.qarma.sign_canonical48(get('x30'),get('sp'),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version']))
            put('pc',pc+4)
        elif text=='retab':
            target,ok=authenticate48(get('x30'),get('sp'),kb['key_lo'],kb['key_hi'],
                algorithm=kb['algorithm'],version=kb['version']);assert ok;put('pc',target)
        elif text=='paciza x16':
            put('x16',event5.qarma.sign_canonical48(get('x16'),0,ka['key_lo'],ka['key_hi'],
                algorithm=ka['algorithm'],version=ka['version']));put('pc',pc+4)
        elif text=='xpaci x1':
            pointer=get('x1');put('x1',(pointer&LOW)|(HIGH if pointer&(1<<55) else 0));put('pc',pc+4)
        elif text.startswith('mrs '):
            target,name=text[4:].split(', ')
            put(target,1 if name=='s3_6_c15_c8_0' else cpu);put('pc',pc+4)
    def memory(u,kind,address,width,value,_):
        data=bytes(u.mem_read(address,width)) if kind==unicorn.UC_MEM_READ else (value&((1<<(8*width))-1)).to_bytes(width,'little')
        effects.append(['r' if kind==unicorn.UC_MEM_READ else 'w',get('pc'),address,data.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,code)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=1000)
    f=dict(x=[get('x'+str(i))for i in range(31)],
        q=[get('q'+str(i)).to_bytes(16,'little')for i in range(32)],
        sp=get('sp'),pc=get('pc'),nzcv=get('nzcv')>>28)
    assert f['pc']==boundary
    return bytes(u.mem_read(B,len(data))),f,effects,visited


def compare(p,arch,kb,ka,boundary):
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state);first=len(p.domain.events)
    result=startup.execute(p.route,p.token,p.state['pc']-B,return_pc=boundary)
    assert result['pc']==boundary
    data,f,effects,visited=raw(before,initial,kb,ka,p.context['cpu_data_pointer'],boundary)
    assert bytes(p.backing.data)==data,'full RAM'
    assert {k:p.state[k]for k in f}==f,'full Frame'
    observed=[['w' if e['kind']=='write' else 'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]
        if e['kind'] in ('read','write','completed-acquire') and e['pc']!=e['address']]
    assert observed==effects,'ordered memory'
    return before,initial,effects,visited


def run(a,out):
    bind(a.artifact_root)
    p,previous,kb,ka,saved=restore(a)
    arch=RegistrationArch(previous.provider,p.bank_arch,p.memory,p.state,key_b=kb,key_a=ka,
        cpu_context=previous.cpu_context,finite=p.finite,pipeline_arch=previous.pipeline_arch,
        scope_inventory=previous.scope_inventory,
        pointer_profile=dict(complete=True,va_bits=48,tbi=False,address_type='instruction'))
    arch.local_epoch=previous.local_epoch;arch.token=p.token;p.route.a=arch
    p.state['pc']=ENTRY
    cpu=p.context['cpu_data_pointer']
    assert p.backing.integer(cpu+0x410,1)==0
    assert [p.backing.integer(B+v)for v in (0x594f0,0x59508,0x59520)]==[0,0,0]
    assert not p.backing.integer(B+0xa53f8)&(1<<17)
    before,initial,effects,visited=compare(p,arch,kb,ka,END)
    cells=[[hex(B+v),p.backing.integer(B+v),p.backing.integer(B+v+8)]for v in(0x594f0,0x59508,0x59520)]
    assert [row[1:]for row in cells]==[[B+0x8efc8,2],[B+0x8efc8,4],[B+0x8efc8,8]]
    libpath=out/'registration.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(libpath),
        str(Path(__file__).with_name('registration.c'))],check=True)
    lib=C.CDLL(str(libpath));lib.sptm_register.argtypes=[C.POINTER(Services),U,C.c_uint32,U,U,C.POINTER(Result)]
    cmem=bytearray(before);ccalls=[]
    @Read
    def rd(_,address,width,value):
        assert B<=address<=B+len(cmem)-width
        value[0]=int.from_bytes(cmem[address-B:address-B+width],'little')
        ccalls.append(['r',address,width,value[0]]);return 0
    @Write
    def wr(_,address,width,value):
        assert B<=address<=B+len(cmem)-width
        cmem[address-B:address-B+width]=value.to_bytes(width,'little')
        ccalls.append(['w',address,width,value]);return 0
    services=Services(None,rd,wr)
    signed=event5.qarma.sign_canonical48(B+0x8efc8,0,ka['key_lo'],ka['key_hi'],
        algorithm=ka['algorithm'],version=ka['version'])
    for i in range(3):
        result=Result();assert lib.sptm_register(C.byref(services),cpu,i,signed,2<<i,C.byref(result))==0
        assert result.cell==B+0x594f0+i*24 and result.old==result.diagnostic==0
    assert cmem[0x594f0:0x59538]==p.backing.data[0x594f0:0x59538]
    expected=[[kind,address,len(bytes.fromhex(value)),int.from_bytes(bytes.fromhex(value),'little')]
        for kind,pc,address,value in effects if pc in(B+v for v in(0x8ed40,0x8ed54,0x8ed64,0x8ed9c,0x8eda8))]
    assert ccalls==expected,'C persistent ordered reads/writes'
    positive_frame=state_json(p.state)
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    (out/'continued.json').write_text(json.dumps(dict(frame=positive_frame,execution_context=p.context,
        stack_banks=p.bank_arch.stack_context,source_checkpoint=str(a.checkpoint),ram='continued.ram.bin',
        cells=cells,entry_data=dict(cpu=hex(cpu),cpu_byte410=0,zero_registration_cells=True,
        flags=hex(p.backing.integer(B+0xa53f8)),architecture='explicit LAB guarded EL1 / effective APIA/APIB')),
        indent=2)+'\n')
    # Same live table: the second registration must reject without touching it.
    # Re-enter the actual caller's index1 argument/BL sequence. BL produces a
    # canonical new LR; RETAB deliberately retained the old signed X30.
    p.state['pc']=B+0x750fc
    held=bytes(p.backing.data[0x594f0:0x59538])
    _,_,reject_effects,reject_visited=compare(p,arch,kb,ka,B+0x8ee20)
    assert bytes(p.backing.data[0x594f0:0x59538])==held
    result=Result();assert lib.sptm_register(C.byref(services),cpu,1,signed,4,C.byref(result))==0
    assert result.diagnostic==0x8ee20 and result.old==B+0x8efc8
    report=dict(result='PASS',new_cases=2,target_words=len(WORDS),caller_instructions=len(visited),
        same_live_duplicate_rejected=True,reject_pc=hex(B+0x8ee20),cells=cells,
        full_frame_ram_access_equal=True,independent_c_persistent_and_access_equal=True,
        reused_checkpoint=str(a.checkpoint),prior_checks_rerun=False,
        entry_inputs='saved boot RAM, zero cell prestate and CPU byte410=0; explicit LAB effective keys/register context',
        next_boundary='7511c returns to enclosing loader continuation; complete boot CPU/loader producers pending')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (out/'accesses.json').write_text(json.dumps(dict(caller=effects,reject=reject_effects),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=2,cells=cells,output=str(out))))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z/continued.json')
    a=parser.parse_args();out=ROOT/'runs/sptm-registration'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(hypothesis='750dc/8ed24 produces all three dispatcher entries and masks on saved boot RAM',
        expected='actual writes match original words and readable C; duplicate stops8ee20 without cell mutation'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
