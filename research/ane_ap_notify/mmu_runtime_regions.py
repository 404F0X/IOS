"""Resume the retained runtime's real page-region registration and CPU state."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_cache_tail as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x9b958,0x9b990),(0x9baa8,0x9bb28),(0x9d468,0x9d520),
       (0xa5068,0xa5084),(0xa50a0,0xa50ac),(0xa51d0,0xa51d8),
       (0xa56f8,0xa5704),(0xa5028,0xa5038))
DAIF_MASK=0x3c0


def original_cpu_profile(words,current_el,reset_daif,spsel):
    """Execute the five unchanged system words in a separate CPU component.

    This checks the new architectural profile, without importing its CPU or
    RAM into the retained runtime. Region execution consumes its own bank.
    """
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
    from unicorn import arm64_const as A
    code={int(a,16):bytes.fromhex(w)for a,w,_,_ in words}
    sites=(0x228,0x94a08,0x94754,0x94760,0x9d57c)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.mem_map(0x10000,0x1000)
    uc.reg_write(A.UC_ARM64_REG_PSTATE,reset_daif|current_el|spsel)
    observations=[]
    for i,pc in enumerate(sites):
        address=0x10000+i*4;uc.mem_write(address,code[pc]);uc.emu_start(address,address+4,count=1)
        observations.append(dict(original_pc=hex(pc),word=code[pc].hex(),
            pstate=hex(uc.reg_read(A.UC_ARM64_REG_PSTATE)),x8=hex(uc.reg_read(A.UC_ARM64_REG_X8))))
    assert int(observations[2]['x8'],16)==current_el
    assert int(observations[3]['x8'],16)==spsel
    expected=(reset_daif|0xc0)&~0x100
    assert int(observations[4]['x8'],16)==expected
    return dict(status='PASS_ORIGINAL_CURRENTEL_SPSEL_DAIF_WORDS',new_component_instructions=5,
        observations=observations,DAIF=hex(expected),CurrentEL=hex(current_el),SPSel=spsel,
        other_Bus_state_imported=False)


class Architecture(prior.Architecture):
    def declare_reset_daif(self,value):
        if value&~DAIF_MASK:raise ValueError('reset DAIF must contain only D/A/I/F bits')
        if 'daif'in self.values or 'reset_daif'in self.inputs:raise ValueError('DAIF profile already declared')
        current=value
        for event in self.events:
            if event['mnemonic']!='msr':continue
            name,operand=(p.strip()for p in event['operands'].split(',',1))
            if name in ('daifset','daifclr'):
                bits=int(operand[1:],0)<<6
                current=current|bits if name=='daifset'else current&~bits
            elif name=='daif':current=int(event['value'],16)&DAIF_MASK
        self.inputs['reset_daif']=value;self.values['daif']=current
        return current

    def operation(self,pc,word,a,b):
        expected,mnemonic,operands=self.sites[pc]
        if mnemonic=='msr'and operands.split(',')[0].strip()in ('daif','daifset','daifclr'):
            assert expected==word
            if 'daif'not in self.values:raise KeyError(('explicit reset DAIF input missing',hex(pc)))
            name,operand=(p.strip()for p in operands.split(',',1))
            before=self.values['daif']
            result=super().operation(pc,word,a,b)
            if name=='daif':self.values['daif']=a&DAIF_MASK
            else:
                bits=int(operand[1:],0)<<6
                self.values['daif']=before|bits if name=='daifset'else before&~bits
            return result
        return super().operation(pc,word,a,b)


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,oldarch,frame,_=prior.restore_checkpoint(payload,artifact_root,directory,stage)
    source=pool.read(directory/'source.json');arch=Architecture(source['words']);arch.restore(oldarch.state())
    arch.bus=bus;bus.arch=arch;abi=pool.load_abi(artifact_root)
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map-0/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if not args.resume:
        assert not(args.output/'actual-CurrentEL-SPSel-DAIF-boundary.json.gz').exists(),'target exists; use saved target checks'
    if args.current_el!=4:raise ValueError('this retained branch requires an explicit non-native EL1 profile')
    if args.reset_daif&~DAIF_MASK:raise ValueError('reset DAIF contains unsupported bits')
    parentcheck=pool.read(args.parent/'checks.json');assert parentcheck['status'].startswith('PASS')
    # Compile before restore opens this module's map.so: dlopen caches an
    # already opened path, including when the file is subsequently rebuilt.
    binding,directory=build(args);code,words,raw,image=binding
    if args.resume:
        parent,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output)
        assert(frame.pc,frame.error,frame.detail)==(0xa5028,2,0xa5028)
        assert oldarch.inputs['currentel']==args.current_el and oldarch.inputs['reset_daif']==args.reset_daif
    else:
        pool.write(args.output/'experiment.json',dict(
            hypothesis='explicit CurrentEL and reset DAIF plus the original same-Bus SPSel/MSR history let actual page-region registration consume its own VM inventory',
            expected='real original lock/region writes or first new missing input; no foreign CPU bank, region nodes, page tables or success services',
            profile=dict(CurrentEL=hex(args.current_el),reset_DAIF=hex(args.reset_daif),native=False),parent_guest_replay=0))
        parent,bus,oldarch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        assert(frame.pc,frame.error,frame.detail)==(0x94754,3,0xd5384248)
        assert oldarch.values['spsel']==0 and'currentel'not in oldarch.inputs and'daif'not in oldarch.values
    assert all(code[a]==w for a,w in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.inputs['currentel']=args.current_el
    arch.bus=bus;bus.arch=arch;bus.code=code
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    source=pool.read((args.output if args.resume else args.parent)/'source.json');source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        native_unknown_checkpoint=str((args.parent/'checkpoint.json.gz').resolve()),
        added_code_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        EL_profile=dict(value=hex(args.current_el),native=False,source='explicit CLI --current-el'),
        DAIF_profile=source.get('DAIF_profile',dict(reset_value=hex(args.reset_daif),native=False,source='explicit CLI --reset-daif plus actual same-Bus MSR history')),
        SPSel_source='original50c MSR0 ->9495c MSR1 ->94964 MSR0; current value0',new_RAM_inputs=0)
    pool.write(args.output/'source.json',source)
    def stage(name,boundary=None):
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
        before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
        bus.accesses=[];frame.error=frame.detail=0;result=engine.run(boundary)
        target=prior.prior.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
            result=result,accesses=list(bus.accesses))
        pool.write(args.output/(name+'.json.gz'),target)
        pool.write(args.output/'checkpoint.json.gz',prior.prior.snapshot(bus,arch,frame,last_stage=name))
        return target
    if args.resume:stage('actual-runtime-bound-page-region-return',0x9d7e4)
    else:
        stage('actual-CurrentEL-SPSel-DAIF-boundary')
        assert(frame.pc,frame.error,frame.detail)==(0x9d57c,3,0xd53b4228)
        source['DAIF_profile']['at_declaration']=hex(arch.declare_reset_daif(args.reset_daif))
        pool.write(args.output/'source.json',source)
        stage('actual-runtime-page-regions',0x9d7e4)
    if not frame.error:stage('actual-runtime-after-regions')
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,new_RAM_inputs=0,EL_profile=source['EL_profile'],DAIF_profile=source['DAIF_profile'])
    pool.write(args.output/'checkpoint.json.gz',prior.prior.snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-cache-tail'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-regions')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--current-el',type=lambda v:int(v,0),required=True)
    p.add_argument('--reset-daif',type=lambda v:int(v,0),required=True)
    p.add_argument('--resume',action='store_true',help='continue saved a5028 code boundary, replay0')
    run(p.parse_args())
