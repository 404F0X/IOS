"""New caller continuations from the existing post-DT-publication RAM."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
import struct
import subprocess
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import adapter
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm_startup_memory.boot_layout_check import phase,B
from research.sptm_startup_memory.boot_caller import BootCallerArch
from research.sptm_startup_memory.boot_caller_words import WORDS,SPANS
from research.sptm_startup_memory.loader_regions_check import Read,Write,Query,Property,U

Find=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(C.c_int32),C.POINTER(U))
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('find',Find),('query',Query)]
class Result(C.Structure):
    _fields_=[(name,U)for name in('stop_pc','diagnostic_pc','format','property','detail','call_pc')]+[('arguments',U*4)]


def prepare(a,entry):
    p=prepare_owner_return(adapter.load_artifacts(a.artifact_root))
    p.backing.data[:]=(a.prior/'bootkc-workspace-entry.ram.bin').read_bytes()
    original=json.loads((a.prior/'bootkc-workspace-entry.json').read_text())
    original['q']=[bytes.fromhex(value)for value in original['q']]
    p.state.update(original);p.state.update(pc=B+entry,pstate_sp=1,active_sp_bank='SP_EL1',sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,
        world_bank=p.context['bank'],pstate_sp=1,sp_banks={'SP_EL0':B+0x3d0000,'SP_EL1':p.state['sp']})
    for e in p.finite.entries:e['valid']=False
    for access in p.finite.accesses:access['complete']=True
    p.finite.requests.clear()
    kb=lab_config();ka=dict(kb,key_name='APIA',enia=kb['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    inventory=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete',other_async_operations=[])
    arch=BootCallerArch(p.route.a,p.bank_arch,p.memory,p.state,key_b=kb,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=p.route.a,scope_inventory=inventory)
    p.route.a=arch;arch.local_epoch=p.token['epoch'];arch.token=p.token
    return p,arch,kb,ka


def run(a,out):
    reports=[]
    for name,entry in(('early-caller',0x73698),('layout-call-prefix',0x74efc)):
        p,arch,kb,ka=prepare(a,entry)
        if entry==0x74efc:
            # Live enclosing-caller registers, not a firstAvail argument/result.
            p.state['x'][21]=B+0x58260;p.state['x'][28]=B+0xa53f8
        report,before,initial=phase(p,arch,kb,ka,None,name,out,stop=True)
        (out/(name+'-continued.ram.bin')).write_bytes(p.backing.data)
        reports.append(report)
    (out/'checks.json').write_text(json.dumps(dict(result='PASS',new_cases=2,phases=reports,
        prior=str(a.prior),old376152_prefix_rerun=False),indent=2)+'\n')
    compare_readable(out)
    print(json.dumps(dict(result='PASS',new_cases=2,output=str(out),stops=[r['outcome']for r in reports])))


def readable(lib,data,mode):
    ram=bytearray(data);services_called=[];errors=[]
    def get(address,n):
        assert B<=address<=B+len(ram)-n,(hex(address),n)
        return bytes(ram[address-B:address-B+n])
    def integer(address,n=8):return int.from_bytes(get(address,n),'little')
    def string(address):return get(address,64).split(bytes(1))[0].decode()
    @Read
    def read(ctx,address,out,n):C.memmove(out,get(address,n),n);return 0
    @Write
    def write(ctx,address,source,n):
        get(address,n);ram[address-B:address-B+n]=C.string_at(source,n);return 0
    wrapper=integer(B+0x589a0);dt=integer(wrapper);length=integer(wrapper+8)
    nodes={};properties={}
    def node(cursor,parent):
        address=cursor;count,children=struct.unpack('<II',get(cursor,8));cursor+=8;props={}
        for _ in range(count):
            name=get(cursor,32).split(bytes(1))[0].decode();size=integer(cursor+32,4)
            props[name]=(cursor+36,size);cursor=(cursor+36+size+3)&~3
        pointer,size=props['name'];path=parent+'/'+get(pointer,size).split(bytes(1))[0].decode()
        nodes[path]=address;properties[address]=props
        for _ in range(children):cursor=node(cursor,path)
        return cursor
    assert node(dt,'')==dt+length
    @Find
    def find(ctx,pc,given_wrapper,path,out_status,out_node):
        key=string(path);assert given_wrapper==wrapper
        address=nodes.get('/device-tree'+key,0)
        out_status[0]=1 if address else -1;out_node[0]=address
        services_called.append(dict(kind='find',pc=hex(pc),path=key,status=out_status[0]));return 0
    @Query
    def query(ctx,pc,address,name,given_dt,given_length,out):
        assert given_dt==dt and given_length==length
        key=string(name);found=properties[address].get(key)
        out[0].status=1 if found else -1;out[0].address=found[0]if found else 0;out[0].size=found[1]if found else 0
        services_called.append(dict(kind='query',pc=hex(pc),property=key,status=out[0].status));return 0
    services=Services(None,read,write,find,query);result=Result()
    fn=lib.sptm_boot_caller_resources if mode=='early-caller'else lib.sptm_boot_caller_layout_call
    rc=fn(C.byref(services),B,C.byref(result));assert not errors
    return bytes(ram),rc,result,services_called


def compare_readable(out):
    so=out/'boot_caller.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('boot_caller.c'))],check=True)
    lib=C.CDLL(str(so));arguments=[C.POINTER(Services),U,C.POINTER(Result)]
    lib.sptm_boot_caller_resources.argtypes=arguments;lib.sptm_boot_caller_layout_call.argtypes=arguments
    checks=json.loads((out/'checks.json').read_text());rows=[]
    for name in('early-caller','layout-call-prefix'):
        data=(out/(name+'-entry.ram.bin')).read_bytes();model,rc,result,services=readable(lib,data,name)
        assert rc==1 and result.stop_pc==B+0x947d4 and result.diagnostic_pc==B+0x94a44
        assert result.format==B+0x6b34 and result.detail==0xffffffff
        assert result.property==B+(0x677f if name=='early-caller'else 0x66fe)
        effects=json.loads((out/(name+'-raw-effects.json')).read_text())
        initial=json.loads((out/(name+'-entry.json')).read_text())
        # This entry is inside73638's existing frame: its named locals are
        #above liveSP, while nested callee frames extend below it.
        stack=[(address,len(bytes.fromhex(value)))for kind,pc,address,value in effects
            if kind=='w'and initial['sp']-0x10000<=address<initial['sp']+0xd0]
        lo=min(address-B for address,n in stack);hi=max(address+n-B for address,n in stack)
        target=(out/(name+'-continued.ram.bin')).read_bytes()
        differences=[i for i,(v,w)in enumerate(zip(target,model))if v!=w and not lo<=i<hi]
        (out/(name+'-c-differences.json')).write_text(json.dumps([hex(B+i)for i in differences[:100]])+'\n')
        assert not differences,(name,'C persistent RAM')
        rows.append(dict(phase=name,result='PASS',services=services,
            diagnostic={field:hex(getattr(result,field))for field in('stop_pc','diagnostic_pc','format','property','detail','call_pc')},
            complete_persistent_ram_equal=True,stack_interval=[hex(B+lo),hex(B+hi)]))
    checks.update(c_readable=rows,explicit_new_numeric_loader_inputs=[],
        first_available_source=dict(bootargs='58258+20 =58278',source_copy_call='73690 memmove of complete488B BootArgs',
            early_writer='74f04/74f0c copies topOfKernelData unchanged into a51a8',
            arithmetic='AVAILABLE pages = ((memSize-firstAvail+physBase+3fff) mod2^64)>>14, truncatedW3',
            call='74f80/84/88 load virtBase,physBase,a51a8,memSize; BL88770 at74f8c',
            later_distinct_writer='75d34 aligns X0 to16KB after bit14; outside this early caller'),
        bootkc_source=dict(required_property='BootKC-rs',calls=['73888','73898'],
            span='second.base-first.base+second.length',minimum='span>>14 nonzero',
            va='first.base-BootArgs.physBase+BootArgs.virtBase',
            workspace_first='59250=VA+4000',workspace_limit='59218=VA+span',
            checks='start/end16KB alignment before clearing actual reservation and publishing5b820/594e8/59af0'),
        remaining='BootArgs.topOfKernelData is external loader ABI, not derivable from DT template; missingBootKC-rs stops earlycaller and missingTXM-ro stops tail beforeBL88770')
    target=(out/'layout-call-prefix-continued.ram.bin').read_bytes()
    checks['source_words']=len(WORDS)
    checks['actual_publication']=dict(firstAvail=hex(struct.unpack_from('<Q',target,0xa51a8)[0]),
        BootArgs20=hex(struct.unpack_from('<Q',target,0x58278)[0]),
        descriptor_count=struct.unpack_from('<I',target,0xa5410)[0],
        AVAILABLE=dict(name_pointer=hex(struct.unpack_from('<Q',target,0xa5418)[0]),kind=target[0xa5420],
            physical=hex(struct.unpack_from('<Q',target,0xa5428)[0]),
            pages=struct.unpack_from('<I',target,0xa5438)[0],flags=target[0xa543c]))
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    (out/'source-receipt.json').write_text(json.dumps(dict(spans=SPANS,words=[
        [hex(B+pc),word.to_bytes(4,'little').hex(),text]for pc,(word,text)in sorted(WORDS.items())]),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',readable_phases=len(rows),recorded_raw=str(out))))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--prior',type=Path,default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z')
    p.add_argument('--compare-recorded',type=Path)
    a=p.parse_args()
    if a.compare_recorded:compare_readable(a.compare_recorded);sys.exit(0)
    out=ROOT/'runs/sptm-boot-caller'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(hypothesis='actual caller consumes BootArgs firstAvail and DT BootKC reservation without host result seeds',
        expected='earliest missing real loader property retains original diagnostic; firstAvail copied from BootArgs and AVAILABLE descriptor is produced'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
