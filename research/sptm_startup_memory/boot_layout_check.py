"""One explicit loader-ABI case: real producers, full88770, raw/C comparison."""
import argparse
import copy
import ctypes as C
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import adapter,event5
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.sptm.owner_pac import authenticate48
from research.sptm_startup_memory.boot_layout import BootLayoutArch,resume,B
from research.sptm_startup_memory.boot_layout_words import WORDS,SPANS
from research.sptm_startup_memory.device_tree import project_template
from research.sptm_startup_memory.sort_check import state_json
from research.sptm_startup_memory.check import Services,Read,Write,Service,Result,U
import unicorn
from unicorn import arm64_const as A


def raw_original(data,initial,kb,ka,words,boundary):
    """The original ISA executes unchanged, except explicitly keyed PAC."""
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);u.mem_map(B,(len(data)+4095)&~4095);u.mem_write(B,data)
    def reg(k):return getattr(A,'UC_ARM64_REG_'+k.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    effects=[];visited=[];auth=[]
    def instruction(u,pc,size,ctx):
        if pc==boundary:u.emu_stop();return
        assert pc-B in words,('raw left admitted closure',hex(pc))
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if text=='pacibsp':
            signed=event5.qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            u.reg_write(reg('x30'),signed);u.reg_write(reg('pc'),pc+4)
        elif text in ('retab','autibsp'):
            target,ok=authenticate48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            assert ok;u.reg_write(reg('x30'),target) if text=='autibsp' else None
            u.reg_write(reg('pc'),target if text=='retab' else pc+4)
        elif text in ('pacia x16, x17','pacia1716'):
            target,modifier=('x17','x16') if text=='pacia1716' else ('x16','x17')
            signed=event5.qarma.sign_canonical48(u.reg_read(reg(target)),u.reg_read(reg(modifier)),
                ka['key_lo'],ka['key_hi'],algorithm=ka['algorithm'],version=ka['version'])
            u.reg_write(reg(target),signed);u.reg_write(reg('pc'),pc+4)
        elif text.startswith('blraa '):
            rn=text.split()[1].rstrip(',');modifier=u.reg_read(reg('x17'))
            target,ok=authenticate48(u.reg_read(reg(rn)),modifier,ka['key_lo'],ka['key_hi'],
                algorithm=ka['algorithm'],version=ka['version'])
            assert ok and target in (B+0x88750,B+0x86660)
            auth.append([pc,target]);u.reg_write(reg('x30'),pc+4);u.reg_write(reg('pc'),target)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(reg('pc'))
        part=bytes(u.mem_read(address,width)) if kind==unicorn.UC_MEM_READ else (value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r' if kind==unicorn.UC_MEM_READ else 'w',pc,address,part.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=2000000)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary,hex(frame['pc'])
    return bytes(u.mem_read(B,len(data))),frame,effects,visited,auth


def phase(p,arch,kb,ka,boundary,name,out,*,stop=False):
    before=bytes(p.backing.data);initial=copy.deepcopy(p.state);first=len(p.domain.events)
    (out/(name+'-entry.ram.bin')).write_bytes(before)
    (out/(name+'-entry.json')).write_text(json.dumps(state_json(initial),indent=2)+'\n')
    try:outcome=resume(p.route,p.token,boundary=None if stop else boundary)
    except Exception as exc:
        (out/(name+'-partial.json')).write_text(json.dumps(dict(frame=state_json(p.state),tail=p.domain.events[-50:]),indent=2)+'\n')
        if not stop or not hasattr(exc,'pc') or not hasattr(exc,'why'):raise
        boundary=exc.pc if exc.pc>=B else B+exc.pc
        outcome=dict(pc=hex(boundary),reason=exc.why)
    raw,frame,effects,visited,auth=raw_original(before,initial,kb,ka,arch.code_words,boundary)
    assert {k:p.state[k]for k in frame}==frame,name+' full Frame'
    assert bytes(p.backing.data)==raw,name+' full RAM'
    native=[[('w'if e['kind']=='write'else'r'),e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    def beats(rows):
        for kind,pc,address,value in rows:
            for i,v in enumerate(bytes.fromhex(value)):yield(kind,pc,address+i,v)
    import itertools
    mismatch=next(((i,l,r)for i,(l,r)in enumerate(itertools.zip_longest(beats(native),beats(effects)))if l!=r),None)
    assert mismatch is None,(name,'ordered access bytes',mismatch)
    (out/(name+'-raw-effects.json')).write_text(json.dumps(effects)+'\n')
    return dict(name=name,outcome=outcome,instructions=len(visited),accesses=len(effects),
        raw_full_frame_ram_ordered_bytes_equal=True,auth_calls=len(auth),
        unique_pcs=[hex(v)for v in sorted(set(visited))]),before,initial


def c_prefix(out,data,args=None):
    so=out/'boot_layout.so';subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('boot_layout.c')),
        str(Path(__file__).with_name('allocator.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(Services),U,U,U,U,U,C.POINTER(Result)]
    lib.sptm_boot_layout_mapping.argtypes=[C.POINTER(Services),U,C.POINTER(Result)]
    ram=bytearray(data);errors=[]
    @Read
    def read(ctx,address,out,n):
        if not B<=address<=B+len(ram)-n:errors.append(['read',hex(address),n]);return -1
        C.memmove(out,bytes(ram[address-B:address-B+n]),n);return 0
    @Write
    def write(ctx,address,source,n):
        if not B<=address<=B+len(ram)-n:errors.append(['write',hex(address),n]);return -1
        ram[address-B:address-B+n]=C.string_at(source,n);return 0
    @Service
    def service(ctx,pc,x0,x1,out):errors.append(['service',hex(pc),hex(x0)]);return 1
    services=Services(None,read,write,service);result=Result()
    rc=(lib.sptm_boot_layout_prefix(C.byref(services),B,*args,C.byref(result))if args is not None
        else lib.sptm_boot_layout_mapping(C.byref(services),B,C.byref(result)))
    assert not errors,errors
    assert rc==0 and result.stop_pc==B+(0x88f14 if args is not None else 0x890a4),(rc,hex(result.stop_pc))
    return bytes(ram),dict(result=rc,boundary=hex(result.stop_pc),physical_result=hex(result.physical))


def run(a,out):
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    sources=images(a.artifact_root)
    for pc,(word,_)in WORDS.items():assert image_read(sources,B+pc,4)==word.to_bytes(4,'little'),hex(pc)
    p=prepare_owner_return(adapter.load_artifacts(a.artifact_root))
    # Fresh source-backed image and one declared pre-MMU RAM region. Fixture
    # construction supplies only the admitted execution/key/serial interfaces.
    ram=bytearray([0xa5])*0x480000
    raw,parsed=sources[0]
    for seg in parsed['segments']:
        va=int(seg['vmaddr'],16);off=va-B;n=seg['filesize']
        if off<0 or off>=len(ram):continue
        ram[off:off+seg['vmsize']]=bytes(seg['vmsize'])
        ram[off:off+n]=raw[seg['fileoff']:seg['fileoff']+n]
    p.backing.data[:]=ram
    s=p.state;s.update(pstate_sp=1,active_sp_bank='SP_EL1',sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context=dict(complete=True,current_el=1,guarded=True,
        world_bank=p.context['bank'],pstate_sp=1,sp_banks={'SP_EL0':B+0x3d0000,'SP_EL1':B+0x3e0000})
    s['sp']=B+0x3e0000
    for e in p.finite.entries:e['valid']=False
    for access in p.finite.accesses:access['complete']=True
    p.finite.requests.clear()
    kb=lab_config();ka=dict(kb,key_name='APIA',enia=kb['enib']);del ka['enib']
    ka['key_lo']^=0x1111111111111111;ka['key_hi']^=0x2222222222222222
    inventory=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete',other_async_operations=[])
    arch=BootLayoutArch(p.route.a,p.bank_arch,p.memory,s,key_b=kb,key_a=ka,
        cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None),
        finite=p.finite,pipeline_arch=p.route.a,scope_inventory=inventory)
    p.route.a=arch;s['pc']=B+0x73638
    # This new pre-MMU inventory has no outstanding requests. Its local fetch
    # epoch uses the already admitted immutable image, not the old fixture's
    # completed TLBI request identifiers.
    arch.local_epoch=p.token['epoch'];arch.token=p.token
    arch.admit_compiled_fetch(s['pc'],p.token,s)
    inputs=[]
    def seed(address,value,n=8,reason=''):
        value=value if isinstance(value,bytes)else value.to_bytes(n,'little')
        p.memory.write(0,address,value);inputs.append(dict(address=hex(address),bytes=value.hex(),reason=reason))
    blob,changes,nodes=project_template(a.device_tree.read_bytes())
    assert nodes['/device-tree/memory']['reg']==bytes(8)
    missing=[name for name in ('BootKC-rs','SPTM-ro','BootKC-ro','TXM-ro')
        if name not in nodes['/device-tree/chosen/memory-map']]
    assert len(missing)==4
    # Physical RAM and reservation numbers are explicit experiment ABI values,
    # because this template contains zero memory/reg and lacks these loader rows.
    phys=0x800000000;size=0x400000;first=phys+0x180000
    bootkc=phys+0x100000;bootkc_size=0x40000
    args=bytearray(0x488);struct.pack_into('<QQQQ',args,8,B,phys,size,first)
    struct.pack_into('<QI',args,0x60,B+0x410000,len(blob))
    seed(B+0x410000,blob,reason='actual DT payload; only length bit31 loader projection')
    seed(B+0x460000,bytes(args),reason='explicit complete BootArgs call input; physical ABI declared')
    s['x'][0]=B+0x460000;s['x'][30]=B+0x74f3c
    phases=[]
    report,_,_=phase(p,arch,kb,ka,B+0x73698,'bootargs-and-dt',out);phases.append(report)
    s['pc']=B+0x738b8;s['x'][21]=B+0x58260;s['x'][22]=bootkc;s['x'][1]=bootkc_size
    report,_,_=phase(p,arch,kb,ka,B+0x738dc,'bootkc-workspace',out);phases.append(report)
    # Explicit descriptor ABI is consumed by the complete original publisher.
    # No descriptor assignedVA, allocator start, cursor or metadata is seeded.
    descriptors=[dict(name='PHYS_SLIDE',pointer=B+0x6a6a,kind=11,physical=phys,pages=64,flags=0),
        dict(name='BootKC-rs',pointer=B+0x677f,kind=2,physical=bootkc,pages=16,flags=0)]
    for i,d in enumerate(descriptors):
        s['pc']=B+0x883d4;s['x'][:5]=[d['pointer'],d['kind'],d['physical'],d['pages'],d['flags']]
        s['x'][30]=B+0x74f3c
        report,_,_=phase(p,arch,kb,ka,B+0x74f3c,'loader-descriptor-'+str(i),out);phases.append(report)
    s['pc']=B+0x74efc
    report,_,_=phase(p,arch,kb,ka,B+0x74f3c,'first-avail-and-available',out);phases.append(report)
    s['pc']=B+0x74f74;s['x'][28]=B+0xa53f8
    report,_,_=phase(p,arch,kb,ka,B+0x74f80,'descriptor-input-release',out);phases.append(report)
    s['pc']=B+0x74f80;s['x'][21]=B+0x58260;s['x'][22]=B+0xa5000
    # Snapshot at actual88770 ABI, so C receives precisely the target arguments.
    report,_,_=phase(p,arch,kb,ka,B+0x88770,'real-layout-call',out);phases.append(report)
    main_args=list(s['x'][:4])
    report,before,initial=phase(p,arch,kb,ka,B+0x88f14,'layout-metadata-root-producer',out);phases.append(report)
    readable,c_report=c_prefix(out,before,main_args)
    actual=bytes(p.backing.data);hi=initial['sp']-B
    # Returned allocator/bzero frames remain in RAM below the live caller SP.
    # Exclude precisely the stack store interval witnessed in this phase.
    prefix_effects=json.loads((out/'layout-metadata-root-producer-raw-effects.json').read_text())
    lo=min(address-B for kind,pc,address,value in prefix_effects
        if kind=='w'and initial['sp']-0x10000<=address<initial['sp'])
    (out/'prefix.ram.bin').write_bytes(actual)
    (out/'c-prefix.ram.bin').write_bytes(readable)
    differences=[i for i,(v,w)in enumerate(zip(actual,readable))if v!=w and not lo<=i<hi]
    (out/'c-prefix-difference.json').write_text(json.dumps([dict(address=hex(B+i),target=actual[i],c=readable[i])for i in differences[:100]],indent=2)+'\n')
    assert actual[:lo]==readable[:lo]and actual[hi:]==readable[hi:],'C complete persistent RAM'
    # Continue the same live prefix without adding any free-page inventory.
    report,_,_=phase(p,arch,kb,ka,None,'layout-mapping-continuation',out,stop=True);phases.append(report)
    mapping,c_mapping=c_prefix(out,actual)
    mapping_effects=json.loads((out/'layout-mapping-continuation-raw-effects.json').read_text())
    map_lo=min(address-B for kind,pc,address,value in mapping_effects
        if kind=='w'and initial['sp']-0x10000<=address<initial['sp'])
    final=bytes(p.backing.data)
    assert final[:map_lo]==mapping[:map_lo]and final[hi:]==mapping[hi:],'C complete mapping persistent RAM'
    fields={hex(off):hex(p.backing.integer(B+off,n))for off,n in(
        (0xa53f8,8),(0xa5408,8),(0xa5e20,8),(0xa5a58,4),(0x59200,4),(0x59204,4),
        (0x59208,4),(0x5920c,4),(0x59210,4),(0x59214,4),(0x59218,8),(0x59250,8),
        (0x594d0,8),(0x594d8,8),(0x594e0,8),(0x5bb30,8),(0x5bb38,8))}
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    checkpoint=dict(frame=dict(s,q=[v.hex()for v in s['q']]),ram=dict(base=hex(B),path='continued.ram.bin'),
        stack_banks=p.bank_arch.stack_context,execution_context=p.context,fetch_token=p.token,
        finite_context=p.finite.context,finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,
        finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline,
        maintenance=dict(local_epoch=arch.local_epoch,window=arch.window,last_dsb=arch.last_dsb,
            completed_requests=arch.completed_requests,layout_dmb=arch.layout_dmb),
        explicit_inputs=inputs,descriptors=descriptors,entry_abi=list(map(hex,main_args)),fields=fields,
        source='fresh source-backed firmware with declared loader ABI; earlier late fixture not extended')
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    checks=dict(result='PASS',new_cases=1,uid=os.getuid(),source_words=len(WORDS),phases=phases,
        c_prefix=c_report,c_mapping=c_mapping,c_complete_persistent_ram_equal=True,
        c_stack_exclusion=[hex(B+min(lo,map_lo)),hex(B+hi)],
        explicit_inputs=inputs,descriptors=descriptors,entry_abi=list(map(hex,main_args)),fields=fields,
        dt=dict(size=len(blob),unique_paths=len(nodes),length_flags_projected=len(changes),
            memory_reg=nodes['/device-tree/memory']['reg'].hex(),missing_loader_properties=missing,
            actual_required_lookup='SPTM-ro',lookup_call=hex(B+0x890b0),
            diagnostic_call=hex(B+0x72904)),
        hypothesis='actual88770 derives missing pool/cursor/root/metadata from declared loader ABI',
        expected='real producers initialize fields; continuation stops at first unsupported architecture or missing true input')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    (out/'source-receipt.json').write_text(json.dumps(dict(spans=SPANS,words=[
        [hex(B+pc),word.to_bytes(4,'little').hex(),text]for pc,(word,text)in sorted(WORDS.items())]),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,output=str(out),fields=fields,stop=report['outcome'])))


def compare_recorded(out):
    """Only the new C mapping semantics; reuse this case's passed raw trace."""
    checks=json.loads((out/'checks.json').read_text())
    entry=(out/'layout-metadata-root-producer-entry.ram.bin').read_bytes()
    args=[int(v,16)for v in checks['entry_abi']]
    initial=json.loads((out/'layout-metadata-root-producer-entry.json').read_text())
    prefix,first=c_prefix(out,entry,args)
    actual=(out/'prefix.ram.bin').read_bytes();hi=initial['sp']-B
    effects=json.loads((out/'layout-metadata-root-producer-raw-effects.json').read_text())
    lo=min(address-B for kind,pc,address,value in effects
        if kind=='w'and initial['sp']-0x10000<=address<initial['sp'])
    assert actual[:lo]==prefix[:lo]and actual[hi:]==prefix[hi:]
    mapping,second=c_prefix(out,actual)
    final=(out/'continued.ram.bin').read_bytes()
    effects=json.loads((out/'layout-mapping-continuation-raw-effects.json').read_text())
    lo=min(address-B for kind,pc,address,value in effects
        if kind=='w'and initial['sp']-0x10000<=address<initial['sp'])
    differences=[i for i,(v,w)in enumerate(zip(final,mapping))if v!=w and not lo<=i<hi]
    (out/'c-mapping-difference.json').write_text(json.dumps([dict(address=hex(B+i),target=final[i],c=mapping[i])for i in differences[:100]],indent=2)+'\n')
    assert not differences,'C complete mapping persistent RAM'
    checks.update(c_prefix=first,c_mapping=second,c_complete_persistent_ram_equal=True,
        c_stack_exclusion=[hex(B+lo),hex(B+hi)])
    checks['dt'].update(missing_loader_properties=['BootKC-rs','SPTM-ro','BootKC-ro','TXM-ro'],
        actual_required_lookup='SPTM-ro',lookup_call=hex(B+0x890b0),diagnostic_call=hex(B+0x72904))
    if 'nodes'in checks['dt']:checks['dt']['unique_paths']=checks['dt'].pop('nodes')
    checks['new_isa_sites']={name:hex(B+pc)for name,pc in(
        ('pacia1716',0x73850),('stlurb',0x88dc0),('cinc',0x88f74),
        ('dmb-ish',0x88208),('csinv',0x88768))}
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',existing_raw_case=str(out),c_prefix=first,c_mapping=second)))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--device-tree',type=Path,default=ROOT/'runs/sptm-startup-dt/source/DeviceTree.j717ap.template.dtb')
    p.add_argument('--compare-recorded',type=Path)
    a=p.parse_args()
    if a.compare_recorded:compare_recorded(a.compare_recorded);sys.exit(0)
    out=ROOT/'runs/sptm-boot-layout'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(hypothesis='88770 produces pool/cursor/root fields from explicit loader inputs',
        expected='sameRAM initialization then first missing true context; raw frame/RAM/byte effects and C prefix match',
        exclusion='no added late pool inventory and no final output pointer seed'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
