"""Deliver the actual same-reset SVC, then execute its own exception vector."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_thread as prior
import mmu_runtime_traps as traps
import bootstrap_svc as vector_code

boot,pool,snapshot=prior.boot,prior.pool,prior.snapshot
EXTRA=vector_code.EXTRA+((0x9b764,0x9b768),(0x947ec,0x94920),(0x92c70,0x92d64))
BOUNDARY=0x92d60


class Architecture(prior.Architecture):
    def __init__(self,words):
        super().__init__(words)
        self.sites.update({int(a,16):(int.from_bytes(bytes.fromhex(w),'little'),m,o)
            for a,w,m,o in words if m in('svc','eret')})

    def operation(self,pc,word,a,b):
        if self.sites[pc][1]in('svc','eret'):
            raise KeyError(('explicit same-Bus exception transition required',hex(pc),hex(word)))
        return super().operation(pc,word,a,b)


def build(args):
    previous=boot.SYSOPS;boot.SYSOPS=previous+('svc','eret')
    try:
        return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)
    finally:boot.SYSOPS=previous


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,oldarch,frame,_=prior.restore_checkpoint(payload,artifact_root,directory,stage)
    source=pool.read(directory/'source.json')
    arch=Architecture(source['words']);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch
    abi=pool.load_abi(artifact_root)
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map-0'/'map.so')


def initial_architecture(bus,arch):
    state=arch.state()
    state.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    return state


def check_original(args):
    from mmu_runtime_thread_check import original
    source=pool.read(args.output/'source.json');rows=[]
    if not(args.output/'map-0'/'map.so').is_file():build(args)
    for name in source['runtime_thread_svc_stages']:
        if name in('actual-SVC-transition','actual-ERET-transition'):continue
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=pool.read(cache)
        else:
            target=pool.read(args.output/(name+'.json.gz'))
            _,bus,arch,_,_=restore_checkpoint(args.payload,args.artifact_root,args.output,name)
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);pool.write(cache,oracle)
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle))
    report=pool.read(args.output/'checks.json')
    report.update(status='PASS_SAVED_SVC_VECTOR_ORIGINAL_STAGES',rows=rows,
        stages=source['runtime_thread_svc_stages'],
        original_instructions=sum(r['instructions']for r in rows),parent_guest_replay=0)
    pool.write(args.output/'checks.json',report)
    saved=pool.read(args.output/'checkpoint.json.gz');saved['check']=report
    pool.write(args.output/'checkpoint.json.gz',saved)
    print(json.dumps(dict(status=report['status'],instructions=report['original_instructions'])))


def resume_irq_stack(args):
    assert args.raw_irq_stack,'resume requires the actual raw IRQ-stack storage declaration'
    checked=pool.read(args.output/'C'/'checks.json');assert checked['status'].startswith('PASS')
    assert(args.output/'actual-SVC-vector-oracle.json').exists()
    _,bus,arch,frame,engine=restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert(frame.pc,frame.error,frame.detail)==(0x92804,1,0xeb728)
    source=pool.read(args.output/'source.json');raw=args.payload.read_bytes()
    section=next(s for s in pool.image_sections(raw)if s['name']=='_rtk_irq_stack')
    start,size=int(section['address'],16),int(section['size'],16);end=start+size
    assert(start,size,end)==(0xeaa70,0x1000,0xeba70)
    assert arch.values['sp_el1']==end and start<=int(frame.sp)<end
    witness=next(e for e in arch.events if e['pc']=='0x94964')
    assert int(witness['outgoing_SP'],16)==end
    image=pool.macho(raw);assert image['uuid']==boot.UUID
    segment=next(s for s in image['segments']if s['name']==section['segment'])
    number=lambda value:int(value,0)if isinstance(value,str)else value
    assert number(segment['initprot'])&2
    assert number(segment['vmaddr'])<=start<end<=number(segment['vmaddr'])+number(segment['vmsize'])
    before=arch.state();pa=bus.translate(start,'w')
    assert bus.translate(end-1,'w')==pa+size-1
    table=arch.values['ttbr0_el1'];chain=[]
    for level,shift in enumerate((36,25,14)):
        slot=table+8*((start>>shift)&(15 if level==0 else 2047))
        descriptor=int.from_bytes(bus.physical(slot,8),'little');assert descriptor&3==3
        chain.append(dict(slot=hex(slot),descriptor=hex(descriptor)))
        table=descriptor&0x0000ffffffffc000
    attr=(arch.values['mair_el1']>>(8*((descriptor>>2)&7)))&255
    assert attr>>4 and attr&15 and not descriptor&0x80
    assert not any(pa+j in bus.bytes for j in range(size)),'retain any earlier same-Bus writer'
    record=dict(role='EXPLICIT_RAW_NORMAL_IRQ_STACK_STORAGE',native_observation=False,
        UUID=image['uuid'],section=section,segment=segment,VA=hex(start),PA=hex(pa),size=size,
        SP_EL1_source='actual94960 stack write, captured in94964 outgoing-SP event',
        witness=witness,Normal_MAIR=hex(attr),original_page_table_walk=chain,
        poison='cc',zero_bytes_supplied=0,prior_RAM_bytes=0,input_frame=pool.frame_json(frame))
    path=args.output/'raw-irq-stack-admission.json.gz';assert not path.exists()
    bus.bytes.update({pa+j:0xcc for j in range(size)});assert arch.state()==before
    source['runtime_thread_irq_stack_backing']=record
    source['new_RAM_inputs']=1;source['new_RAM_bytes']=size
    name='actual-SVC-vector-irq-stack'
    assert name not in source['runtime_thread_svc_stages']
    pool.write(path,snapshot(bus,arch,frame,admission=record))
    pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(BOUNDARY)
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    source['runtime_thread_svc_stages'].append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',new_architectural_SVC=0,parent_guest_replay=0,
        new_RAM_inputs=1,new_RAM_bytes=size,new_register_values=0,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


def resume_fp_state(args):
    checked=pool.read(args.output/'checks.json');assert checked['status'].startswith('PASS')
    binding,directory=build(args);code,words,_,_=binding
    _,bus,arch,frame,engine=restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert all(code[pc]==word for pc,word in bus.code.items())
    replacement=Architecture(words);replacement.restore(arch.state())
    arch=replacement;arch.bus=bus;bus.arch=arch;bus.code=code
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    assert(frame.pc,frame.error,frame.detail)==(0x92c20,3,0xd53b4423)
    assert not args.raw_irq_stack and all(type(v)is int and 0<=v<1<<32 for v in(args.fpsr,args.fpcr))
    assert all(name not in arch.values and name not in arch.inputs for name in('fpsr','fpcr'))
    source=pool.read(args.output/'source.json')
    source.update(words=words,runtime_thread_svc_added_windows=[[hex(a),hex(b)]for a,b in EXTRA])
    record=dict(native_observation=False,source='explicit software architectural state at the saved FPSR read',
        input_frame=pool.frame_json(frame),fpsr=hex(args.fpsr),fpcr=hex(args.fpcr),
        read_sites=[['0x92c20','0xd53b4423'],['0x92c24','0xd53b4405']],
        inferred_from_constructor_or_SIMD=False,new_RAM_inputs=0)
    path=args.output/'explicit-fp-register-state.json.gz';assert not path.exists()
    pool.write(path,snapshot(bus,arch,frame,admission=record))
    arch.inputs.update(fpsr=args.fpsr,fpcr=args.fpcr)
    source['runtime_thread_fp_state_input']=record;pool.write(args.output/'source.json',source)
    stages=[('actual-SVC-vector-fp-state',0x92c70),('actual-SVC-schedule',BOUNDARY)]
    for name,boundary in stages:
        assert name not in source['runtime_thread_svc_stages']
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
        before=initial_architecture(bus,arch);port=bus.device_io.state()
        bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(boundary)
        pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
            initial_frame=initial,initial_ram=ram,initial_architecture=before,
            initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
        source['runtime_thread_svc_stages'].append(name);pool.write(args.output/'source.json',source)
        if frame.error or frame.pc!=boundary:break
    report=dict(status='TARGET_STORED',new_architectural_SVC=0,parent_guest_replay=0,
        new_RAM_inputs=0,new_register_values=2,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


def resume_eret(args):
    checked=pool.read(args.output/'checks.json');assert checked['status'].startswith('PASS')
    _,bus,arch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert(frame.pc,frame.error,frame.detail)==(0x92d60,0,0)
    name='actual-ERET-transition';source=pool.read(args.output/'source.json')
    assert name not in source['runtime_thread_svc_stages']
    pool.write(args.output/'before-ERET.json.gz',snapshot(bus,arch,frame))
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];bus.pc=int(frame.pc)
    word=int.from_bytes(bus.fetch(int(frame.pc)),'little');assert word==0xd69f03e0
    event=traps.eret(arch,frame,word);frame.error=frame.detail=0
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,accesses=list(bus.accesses),event=event,target_saved_before_check=True))
    source['runtime_thread_svc_stages'].append(name);pool.write(args.output/'source.json',source)
    report=dict(checked,status='TARGET_STORED',new_architectural_ERET=1,
        stages=source['runtime_thread_svc_stages'],
        new_RAM_inputs=0,new_register_values=0,parent_guest_replay=0,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps({k:v for k,v in report.items()if k!='rows'},indent=2))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if args.oracle_only:return check_original(args)
    if args.resume and args.eret:return resume_eret(args)
    if args.resume and args.fpsr is not None:return resume_fp_state(args)
    if args.resume:return resume_irq_stack(args)
    assert not args.raw_irq_stack,'first preserve the actual missing IRQ-stack store'
    assert not(args.output/'actual-SVC-transition.json.gz').exists(),'saved SVC must not replay'
    checked=pool.read(args.parent/'checks.json');assert checked['status'].startswith('PASS')
    pool.write(args.output/'experiment.json',dict(
        hypothesis='the actual current-stack thread SVC uses its own produced VBAR, stack banks and TPIDRRO, then its original vector saves context until the first unavailable input',
        parent=str(args.parent.resolve()),exception_profile=traps.PROFILE,
        profile_native=False,new_RAM_inputs=0,new_register_values=0,parent_guest_replay=0,
        unknown_FP_banks='remain missing; no zero/default or former WorkerState import'))
    binding,directory=build(args);code,words,_,_=binding
    _,bus,oldarch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x9b764,0,0)
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read(args.parent/'source.json')
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        runtime_thread_svc_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        exception_profile=dict(name=traps.PROFILE,native_observation=False,
            source='explicit bounded EL1t synchronous exception routing ABI'),
        runtime_thread_svc_stages=['actual-SVC-transition','actual-SVC-vector'],
        new_RAM_inputs=0,new_register_values=0,parent_guest_replay=0)
    pool.write(args.output/'source.json',source)
    pool.write(args.output/'before-SVC.json.gz',snapshot(bus,arch,frame))
    before_frame=pool.frame_json(frame);before_ram=pool.pack_overlay({},bus.bytes)
    before_arch=initial_architecture(bus,arch);before_port=bus.device_io.state()
    bus.accesses=[];bus.pc=int(frame.pc)
    word=int.from_bytes(bus.fetch(int(frame.pc)),'little');assert word==0xd4000001
    event=traps.enter_svc(arch,frame,word,traps.PROFILE)
    frame.error=frame.detail=0
    pool.write(args.output/'actual-SVC-transition.json.gz',snapshot(bus,arch,frame,
        initial_frame=before_frame,initial_ram=before_ram,initial_architecture=before_arch,
        initial_device_io=before_port,accesses=list(bus.accesses),event=event,
        architectural_instruction='actual target9B764 SVC0 through existing same-Bus bridge',
        target_saved_before_check=True))
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];outcome=engine.run(BOUNDARY)
    pool.write(args.output/'actual-SVC-vector.json.gz',snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),
        target_saved_before_check=True))
    report=dict(status='TARGET_STORED',new_architectural_SVC=1,parent_guest_replay=0,
        new_RAM_inputs=0,new_register_values=0,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in[
        ('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-thread/adopt'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-thread-svc')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true')
    p.add_argument('--oracle-only',action='store_true',help='check only new saved vector stages; never replay SVC or passed stages')
    p.add_argument('--raw-irq-stack',action='store_true',help='only exact target _rtk_irq_stack Normal storage; preserves the first missing-store target')
    p.add_argument('--eret',action='store_true',help='deliver only the actual saved92D60 ERET using current Bus banks and Frame')
    p.add_argument('--fpsr',type=lambda s:int(s,0),help='explicit software FPSR at the actual92C20 missing MRS; native value remains unknown')
    p.add_argument('--fpcr',type=lambda s:int(s,0),help='explicit paired software FPCR architectural state; no default')
    args=p.parse_args()
    assert(args.fpsr is None)==(args.fpcr is None),'explicit FP state requires both registers'
    assert args.fpsr is None or(args.resume and not args.raw_irq_stack and not args.oracle_only)
    assert not args.eret or(args.resume and not args.raw_irq_stack and args.fpsr is None and not args.oracle_only)
    run(args)
