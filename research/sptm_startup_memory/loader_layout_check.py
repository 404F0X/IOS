"""One new source-derived DT input, producer, and range-validation suffix."""
import argparse,copy,ctypes as C,json,os,subprocess,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import startup
from research.sptm_startup_memory.loader_layout import (layout,runtime_dt,align,LoaderLayoutArch,B,PIN)
from research.sptm_startup_memory.ctrr_range import ProjectedLoaderView,FIELDS,ENTRY
from research.sptm_startup_memory.ctrr_range_oracle import original
from research.sptm_startup_memory.ctrr_range_check import Read,Write,Reg,Services,Result
from research.sptm_startup_memory.counter_setup_check import restore as restore_saved
from research.sptm_startup_memory.counter_setup_check import Services as ConsumerServices,Read as ConsumerRead,Write as ConsumerWrite,PAC
from research.sptm_startup_memory.cpu_caller_check import Frame,c_frame,c_output
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.mapped_view_check import state_json
U=C.c_uint64

def json_write(path,data):path.write_text(json.dumps(data,indent=2)+'\n')
def overlays(before,after):
    result=[];i=0
    while i<len(before):
        if before[i]==after[i]:i+=1;continue
        start=i
        while i<len(before)and before[i]!=after[i]:i+=1
        result.append(dict(offset=start,bytes=bytes(after[start:i]).hex()))
    return result

def install_arch(p,old):
    arch=LoaderLayoutArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=old.counter_context)
    for n in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
        'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state','counter_state','local_signers'):
        setattr(arch,n,getattr(old,n))
    p.route.a=arch;arch.token=p.token;return arch

def restore(a,*,expected_pc=B+0x75634):
    """Load the sparse PA checkpoint without rerunning any target prefix."""
    p,old,saved=restore_saved(a,expected_pc=expected_pc)
    if saved['ram'].get('format')!='immutable-PA-backing-plus-ordered-byte-overlays':
        raise ValueError('loader-layout sparse checkpoint required')
    last=0
    for row in saved['ram']['overlays']:
        off=row['offset'];q=bytes.fromhex(row['bytes'])
        if not last<=off<=len(p.backing.data)-len(q):raise ValueError('PA overlay bounds/order')
        p.backing.data[off:off+len(q)]=q;last=off+len(q)
    meta=saved['loader_layout'];dt=(a.checkpoint.parent/meta['runtime_dt']).read_bytes()
    backing=ProjectedLoaderView(p.backing,int(meta['dt_address'],16),dt,str(a.checkpoint.parent/meta['runtime_dt']))
    p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    arch=install_arch(p,old);arch.ctrr_context=copy.deepcopy(meta['ctrr_context'])
    arch.ctrr_registers=copy.deepcopy(meta['ctrr_registers']);arch.loader_maintenance=copy.deepcopy(meta['maintenance'])
    return p,arch,saved

def execute(p,arch,boundary):
    arch.component_boundaries={boundary}
    try:startup.execute(p.route,p.token,p.state['pc']-B,limit=200000)
    except Exception as exc:
        if getattr(exc,'pc',None)is None:raise
        if p.state['pc']==boundary and exc.why.startswith('NEED_STARTUP_LOCAL_BODY_'):
            return 'LOADER_LAYOUT_COMPONENT_BOUNDARY'
        print(json.dumps(dict(boundary=hex(boundary),actual_pc=hex(p.state['pc']),reason=exc.why)),flush=True)
        return exc.why
    finally:synchronize_component_pstate(arch)
    raise AssertionError('expected actual boundary')

def check_raw(p,arch,initial,physical,stack,dt,boundary,*,architecture=None):
    r=original(physical,stack,initial,p.backing.abi,arch.key_b,B+0x410000,dt,arch.code_words,boundary,architecture=architecture)
    assert r['frame']=={k:p.state[k]for k in r['frame']}
    assert r['physical']==bytes(p.backing.data)and r['stack']==bytes(p.backing.storages[0]['data'])
    return dict(instructions=len(r['visited']),queries=r['query_names'],writes=len(r['writes']),full_frame_physical_stack_equal=True)

def c_checks(out,l,physical,dt,dt_address,expected,initial,consumer,consumer_initial,consumer_final,cpu):
    source=Path(__file__).with_name('loader_layout.c');so=out/'loader_layout.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(source),
        str(source.with_name('ctrr_range.c'))],check=True,env=dict(os.environ,TMPDIR=str(out)))
    lib=C.CDLL(str(so));lib.loader_macho_lengths.argtypes=[C.c_char_p,C.c_uint,C.POINTER(U),C.POINTER(U)]
    for kind,n in enumerate(('BootKC','SPTM','TXM')):
        values=(U*6)();image_size=U();assert lib.loader_macho_lengths(l['images'][n]['path'].encode(),kind,values,C.byref(image_size))==0
        assert image_size.value==l['images'][n]['image_size']
        byname={r['name']:r['length']for r in l['rows']}
        for i,suffix in enumerate(('ro','rs','rx','bx','rw','le')):
            if n+'-'+suffix in byname:assert values[i]==byname[n+'-'+suffix]
    off=(U*2)();sizes=(U*2)();lib.loader_bundle_lengths.argtypes=[C.c_char_p,C.POINTER(U),C.POINTER(U)]
    assert lib.loader_bundle_lengths(l['bundle']['path'].encode(),off,sizes)==0
    for i,n in enumerate(('CL4-rx','CL4-rw')):
        row=next(r for r in l['rows']if r['name']==n);assert sizes[i]==row['length']and off[i]==row['descriptor']['extents'][0]['file_offset']
    lengths=(U*len(l['rows']))(*(r['length']for r in l['rows']));bases=(U*len(l['rows']))();used=U()
    lib.loader_assign.argtypes=[U,U,C.c_uint,C.POINTER(U),C.POINTER(U),C.POINTER(U)]
    assert lib.loader_assign(l['allocation_abi']['guest_base'],l['allocation_abi']['capacity'],len(lengths),lengths,bases,C.byref(used))==0
    assert list(bases)==[r['base']for r in l['rows']]and used.value==l['used']
    data=bytearray(physical);errors=[];writes=[];registers=[]
    def read_value(address,n):
        if B<=address<=B+0x140000-n:return int.from_bytes(data[address-B:address-B+n],'little')
        if dt_address<=address<=dt_address+len(dt)-n:return int.from_bytes(dt[address-dt_address:address-dt_address+n],'little')
        raise ValueError(hex(address))
    @Read
    def rd(ctx,address,n,dst):
        try:dst[0]=read_value(address,n);return 0
        except Exception as e:errors.append(str(e));return -1
    @Write
    def wr(ctx,address,value):
        if address not in FIELDS:errors.append('unexpected C publication');return -1
        data[address-B:address-B+8]=value.to_bytes(8,'little');writes.append(address);return 0
    @Reg
    def reg(ctx,pc,value):registers.append((pc,value&~0xfff));return 0
    services=Services(None,rd,wr,reg);r=Result();lib.sptm_ctrr_gather.argtypes=[C.POINTER(Services),U,C.POINTER(Result)]
    assert lib.sptm_ctrr_gather(C.byref(services),B,C.byref(r))==2 and r.stop==B+0x7671c
    assert not errors and r.producer_entered==1 and r.fields_written==12 and writes==list(FIELDS)
    assert list(r.arguments)==expected and registers==initial
    @ConsumerRead
    def cr(ctx,pc,address,n,dst):
        try:dst[0]=read_value(address,n);return 0
        except Exception as e:errors.append(str(e));return -1
    @ConsumerWrite
    def cw(ctx,pc,address,value):errors.append('consumer unexpectedly wrote');return -1
    @PAC
    def cp(ctx,pointer,modifier,dst):errors.append('consumer unexpectedly signed');return -1
    cs=ConsumerServices(None,cr,cw,cp);f=c_frame(consumer_initial)
    lib.loader_consume_ranges.argtypes=[U,C.POINTER(Frame),C.POINTER(ConsumerServices),U]
    assert lib.loader_consume_ranges(B,C.byref(f),C.byref(cs),cpu)==2 and not errors
    assert c_output(f)=={k:consumer_final[k]for k in c_output(f)}
    return dict(result='PASS',macho_header_parsers=3,bundle_version=3,layout_rows=len(lengths),target_fields=12,
        target_register_writes=12,consumer_full_frame_equal=True,consumer_stop=hex(f.pc))

def run(a):
    out=a.output;out.mkdir(parents=True,exist_ok=True)
    template=(ROOT/'runs/sptm-startup-dt/source/DeviceTree.j717ap.template.dtb').read_bytes()
    capacity=align(len(template))
    l=layout(a.artifact_root,out/'StaticTrustCache.im4p',capacity,guest_base=a.guest_base,capacity=a.capacity,physical_base=a.physical_base)
    dt,nodes,projected=runtime_dt(template,l['memory_map'])
    assert align(len(dt))==capacity
    json_write(out/'layout.json',l);(out/'runtime.dtb').write_bytes(dt)
    assert l['next_required_input']=='RTBuddySeg'and not l['complete']
    p,old,saved=restore_saved(a,expected_pc=B+0x947d4);arch=install_arch(p,old)
    physical_before=bytes(p.backing.data);arch_before=copy.deepcopy(arch.genter_state);finite_count=len(p.finite.requests)
    backing=ProjectedLoaderView(p.backing,B+0x410000,dt,str(out/'runtime.dtb'));p.backing=backing
    p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    # Loader component ABI supplies the actual BootArgs DT input pair, consumed
    # by72924. Wrapper/node/flags and all protected bounds remain target outputs.
    backing.write(0,B+0x582b8,(B+0x410000).to_bytes(8,'little')+len(dt).to_bytes(4,'little'))
    assert backing.integer(B+0xa53f8)&6==2
    phases=[]
    def enter(pc,sp):
        p.state.update(pc=pc,sp=sp);p.bank_arch.stack_context['sp_banks']['SP_EL0']=sp
        arch.genter_state['worlds']['SPTM']['sp_el0']=sp
    enter(B+0x73694,B+0x3d9000)
    initial=copy.deepcopy(p.state);physical=bytes(backing.data);stack=bytes(backing.storages[0]['data'])
    assert execute(p,arch,B+0x73698)=='LOADER_LAYOUT_COMPONENT_BOUNDARY'
    phases.append(dict(name='actual72924-runtime-DT-publication',**check_raw(p,arch,initial,physical,stack,dt,B+0x73698)))
    assert backing.integer(B+0x586f8)==B+0x410000+nodes['/device-tree/chosen/memory-map']
    wrapper=backing.integer(B+0x589a0);assert backing.integer(wrapper)==B+0x410000 and backing.integer(wrapper+8)==len(dt)
    assert backing.integer(B+0xa53f8)&6==6
    enter(ENTRY,B+0x3d8000)
    initial=copy.deepcopy(p.state);physical=bytes(backing.data);stack=bytes(backing.storages[0]['data'])
    # Missing architectural semantics must reject the first genuine MSR.
    why=execute(p,arch,B+0x74efc)
    assert p.state['pc']==B+0x766c0 and why=='NEED_EXPLICIT_CTRR_HARDWARE_OR_M1N1_COMPONENT_CONTEXT'
    target_arguments=[backing.integer(x)for x in FIELDS]
    arch.ctrr_context=dict(complete=True,provenance='LAB',semantics='pinned-m1n1-shadow-mask-low12',hardware_protection=False)
    assert execute(p,arch,B+0x74efc)=='LOADER_LAYOUT_COMPONENT_BOUNDARY'
    raw_regs={};raw_writes=[];raw_maintenance=[]
    def original_arch(u,pc,word,text,reg):
        if B+0x766c0<=pc<=B+0x76718 and text.startswith('msr '):
            name=text[4:].split(',')[0];value=u.reg_read(reg('x'+str(word&31)))&~0xfff
            raw_regs[name]=value;raw_writes.append((pc,value))
        elif pc in(B+0x7671c,B+0x76720,B+0x76724,B+0x76728):raw_maintenance.append((pc,text))
        else:return False
        u.reg_write(reg('pc'),pc+4);return True
    phases.append(dict(name='actual74db0-gather-complete76524-return',**check_raw(p,arch,initial,physical,stack,dt,B+0x74efc,architecture=original_arch)))
    assert raw_regs==arch.ctrr_registers and len(raw_writes)==12 and len(raw_maintenance)==4
    assert len(p.finite.requests)==finite_count+1 and arch.loader_maintenance['isb']==2 and not arch.window
    mm=l['memory_map'];expected=[]
    for first,last in(('CL4-rx','SPTM-rx'),('TXM-ro','BootKC-rs'),('SPTM-rx','SPTM-rx'),
        ('CL4-rx','CL4-rx'),('TXM-rx','TXM-bx'),('BootKC-rx','BootKC-bx')):
        expected.extend((mm[first][0],sum(mm[last])-1))
    assert target_arguments==expected
    # Reuse the prior75300 prologue Frame rather than replay its accepted
    # setup/TLBI. At753b8 the suffix overwrites every scratch input before use;
    # live SP/FP/signedLR/X19/X20 are unchanged by that accepted prefix.
    cf=json.loads((a.checkpoint.parent/'entry.json').read_text());cf['q']=[bytes.fromhex(q)for q in cf['q']]
    p.state.clear();p.state.update(cf);enter(B+0x753b8,cf['sp'])
    consumer_initial=copy.deepcopy(p.state);consumer_physical=bytes(backing.data);consumer_stack=bytes(backing.storages[0]['data'])
    cpu=arch.genter_state['tpidr_gl2'];boundary=B+0x75634
    assert backing.integer(cpu+0xdc8,2)==0
    # Strict architecture read at75634 is retained, with no ready/lock sample.
    arch.component_boundaries=set()
    try:startup.execute(p.route,p.token,p.state['pc']-B,limit=200000)
    except Exception as exc:
        assert getattr(exc,'pc',None)==boundary and exc.why=='NEED_NEXT_COUNTER_SETUP_ARCHITECTURE_SAMPLE_s3_0_c11_c8_2'
        stop=dict(pc=hex(boundary),reason=exc.why,register='ACC_CTRR_C_EL1')
    else:raise AssertionError('missing CTRR control must stop')
    finally:synchronize_component_pstate(arch)
    def consumer_arch(u,pc,word,text,reg):
        if pc not in(B+0x754d8,B+0x754e0):return False
        value=1 if pc==B+0x754d8 else cpu;u.reg_write(reg('x'+str(word&31)),value);u.reg_write(reg('pc'),pc+4);return True
    phases.append(dict(name='actual753b8-six-range-validation',**check_raw(p,arch,consumer_initial,consumer_physical,consumer_stack,dt,boundary,architecture=consumer_arch)))
    c=c_checks(out,l,physical,dt,B+0x410000,expected,raw_writes,consumer_physical,consumer_initial,p.state,cpu)
    assert arch.genter_state['mmu_el20']==arch_before['mmu_el20']and arch.genter_state['worlds']['XNU']==arch_before['worlds']['XNU']
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline,finite_requests=p.finite.requests,genter_state=arch.genter_state,
        cpu_register_context=arch.cpu_context,counter_context=arch.counter_context,counter_state=arch.counter_state)
    checkpoint['maintenance'].update(local_epoch=arch.local_epoch,window=arch.window)
    checkpoint['ram']['path']=str((a.checkpoint.parent/saved['ram']['path']).resolve())
    checkpoint['ram']['overlays']=overlays(physical_before,backing.data)
    checkpoint['ram']['format']='immutable-PA-backing-plus-ordered-byte-overlays'
    checkpoint['separate_storage'][0]['path']='continued.stack.bin'
    checkpoint['loader_layout']=dict(source_checkpoint=str(a.checkpoint),layout='layout.json',runtime_dt='runtime.dtb',
        dt_address=hex(B+0x410000),ctrr_context=arch.ctrr_context,ctrr_registers=arch.ctrr_registers,maintenance=arch.loader_maintenance,stop=stop,
        next_loader_input='runtime RTBuddySeg source and length, then SEPFW/preoslog/remaining blobs',
        consumer_abi='saved actual75318 prologue Frame/live inputs, suffix entry753b8; accepted prefix not replayed',
        real_boot_boundary='890b0; original TTBR transition unexecuted')
    (out/'continued.stack.bin').write_bytes(backing.storages[0]['data']);json_write(out/'continued.json',checkpoint)
    checks=dict(result='PASS',pin=PIN,layout_complete=False,next_loader_input='RTBuddySeg',layout_rows=len(l['rows']),
        layout_used=l['used'],guest_base=hex(a.guest_base),runtime_dt_bytes=len(dt),template_length_bits_projected=len(projected),
        physical_payloads_copied=0,physical_overlay_bytes=sum(len(bytes.fromhex(r['bytes']))for r in checkpoint['ram']['overlays']),
        phases=phases,ctrr_fields=[hex(x)for x in expected],ctrr_original_shadow_bank_equal=True,
        default_missing_architecture_stop=hex(B+0x766c0),producer_return=hex(B+0x74efc),consumer_stop=stop,c_readable=c,
        ttbr_transition_executed=False,old_passed_checks_rerun=False)
    json_write(out/'checks.json',checks);print(json.dumps(dict(output=str(out),**checks)))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-counter-setup/20261210T135024.974920Z/continued.json')
    parser.add_argument('--output',type=Path,default=Path('/mnt/c/Users/Color_Fox/apple-research-generated/20261210/sptm-loader-layout'))
    parser.add_argument('--guest-base',type=lambda x:int(x,0),default=0x810000000)
    parser.add_argument('--physical-base',type=lambda x:int(x,0),default=0x800000000)
    parser.add_argument('--capacity',type=lambda x:int(x,0),default=0x20000000)
    a=parser.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    json_write(a.output/'experiment.json',dict(hypothesis='actual Mach-O and ExclaveBundle descriptors produce required runtime DT properties and real76524 bounds',
        expected='raw/C layout and actual caller outputs agree; six ranges validate; missing control register stays strict',
        input_abi='LAB base/capacity; source firmware bytes; actual acquired StaticTrustCache; explicit raw DT storage and saved prologue/live-register suffix',
        source_boundary='RTBuddySeg runtime blob is absent; stop descriptor stream there, after every required CTRR/CTXR input',
        storage='zero-copy descriptors; immutable prior PA backing + small overlays, one stack/DT checkpoint, no payload or trace copies'))
    try:run(a)
    except BaseException:(a.output/'failure.txt').write_text(traceback.format_exc());raise
