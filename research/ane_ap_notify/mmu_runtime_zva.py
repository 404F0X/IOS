"""Resume original DC ZVA with an explicit, non-native architectural profile."""
from __future__ import annotations
import argparse,copy,inspect,json,types
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
from unicorn import arm64_const as A
import mmu_runtime_bss as prior

cpu=prior.prior;runtime=cpu.prior;boot,pool=prior.boot,prior.pool


def geometry(profile):
    if 'dczid_el0'not in profile or 'zva_el1_allowed'not in profile:raise KeyError('DC ZVA architectural profile missing')
    if not profile['zva_el1_allowed'] or profile['dczid_el0']&16:raise KeyError('DC ZVA forbidden by explicit EL1/DZP profile')
    if profile['dczid_el0']&~31:raise KeyError('unsupported DCZID bits')
    return 4<<(profile['dczid_el0']&15)


def unicorn_profile(profile):
    machine=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    observed=machine.cpr_read(3,3,0,0,7);el=machine.reg_read(A.UC_ARM64_REG_PSTATE)>>2&3
    result=dict(Unicorn=__import__('unicorn').__version__,model=machine.ctl_get_cpu_model(),DCZID_EL0=hex(observed),EL=el)
    if observed!=profile['dczid_el0'] or el!=1 or not profile['zva_el1_allowed']:
        raise ValueError(('UNSUPPORTED_UNICORN_PROFILE',result,profile))
    geometry(profile)
    return result


class Architecture(runtime.Architecture):
    def __init__(self,words):
        super().__init__(words);self.dc_sites={}
        for a,w,m,op in words:
            if m=='dc':
                assert op.startswith('zva, ')
                self.dc_sites[int(a,16)]=(int.from_bytes(bytes.fromhex(w),'little'),m,op)
        self.sites.update(self.dc_sites);self.oracle=False
    def operation(self,pc,word,a,b):
        if pc not in self.dc_sites:return super().operation(pc,word,a,b)
        assert self.dc_sites[pc][0]==word
        block=geometry(self.inputs);address=a&~(block-1)
        if not self.oracle:self.bus.zva(address,block)
        self.events.append(dict(pc=hex(pc),word=hex(word),mnemonic='dc',operands='zva, x3',
            requested=hex(a),aligned=hex(address),block_bytes=block,profile='explicit non-native EL1 DCZID profile'))
        return 0


class Memory(runtime.Memory):
    def fetch(self,address):
        if address in self.arch.dc_sites:self.zva_seen=set()
        return super().fetch(address)
    def zva(self,address,size):
        # Translation/backing checks cover every byte before this bounded
        # architectural operation emits any write. No raw zero input is added.
        destinations=[self.translate(address+j,'w')for j in range(size)]
        if any(a not in self.bytes for a in destinations):raise KeyError(('missing DC ZVA physical backing',hex(address)))
        for j,physical in enumerate(destinations):
            self.bytes[physical]=0;self.accesses.append(('w',self.pc,address+j,1,'00'))
    def write(self,address,data):
        if self.pc in self.arch.dc_sites:
            assert not any(data)
            # QEMU's DC helper can probe an already written byte repeatedly.
            # Preserve its real execution while recording each architectural
            # zero byte once per instruction for comparison with Native.
            for j,value in enumerate(data):
                va=address+j
                if va not in self.zva_seen:
                    super().write(va,bytes((value,)));self.zva_seen.add(va)
            return
        return super().write(address,data)


def build(args):
    namespace=types.SimpleNamespace(**vars(boot));namespace.SYSOPS=boot.SYSOPS+('dc',)
    builder=types.FunctionType(runtime.build.__code__,dict(vars(runtime),boot=namespace,RUNTIME=runtime.RUNTIME+cpu.EXTRA))
    return builder(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    source=pool.read(directory/'source.json');saved=pool.read(directory/('checkpoint.json.gz'if stage is None else stage+'.json.gz'))
    arch=Architecture(source['words']);arch.restore(saved['architecture'])
    bus=Memory(payload.read_bytes(),int(source['code_base'],16),int(source['data_delta'],16),arch);arch.bus=bus
    bus.code={int(a,16):bytes.fromhex(w)for a,w,_,_ in source['words']};bus.bytes=boot.unpack(saved['ram_overlay'])
    bus.initialized_data=tuple(map(tuple,source['file_data_ranges']));bus.mmio_input=saved['mmio_input'];bus.mmio_writes=saved['mmio_writes']
    bus.fetches,bus.walk_count=saved['fetches'],saved['walk_count']
    abi=pool.load_abi(artifact_root);frame=pool.restore_frame(abi,saved['frame'],saved['error'],int(saved['detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map-0/map.so')


def original(bus,arch,target,output):
    """Actual Unicorn DC words; no software zero callback in this oracle."""
    observations=[]
    def observe_uc(machine):
        observed=dict(DCZID_EL0=machine.cpr_read(3,3,0,0,7),EL=machine.reg_read(A.UC_ARM64_REG_PSTATE)>>2&3,model=machine.ctl_get_cpu_model())
        assert observed['DCZID_EL0']==arch.inputs['dczid_el0'] and observed['EL']==1 and arch.inputs['zva_el1_allowed']
        observations.append(observed)
    raw=types.FunctionType(pool.original_check.__code__,dict(pool.original_check.__globals__,observe_uc=observe_uc))
    proxy=types.SimpleNamespace(**vars(pool));proxy.original_check=raw
    text=inspect.getsource(boot.original)
    text=text.replace('        if pc in arch.sites:', '''        if pc in arch.dc_sites:
            word,_,operands=arch.dc_sites[pc]
            address=machine.reg_read(getattr(A,'UC_ARM64_REG_X'+operands.rsplit(',',1)[1].strip()[1:]))
            arch.operation(pc,word,address,0)
        if pc in arch.sites and pc not in arch.dc_sites:''')
    # The same memset entry occurs in the completed second clear and in the
    # later missing-backing call. Stop on the actual final caller's LR too.
    marker="    source = source.replace('    return dict(instructions=len(executed),'"
    assert marker in text
    text=text.replace(marker,"    source=source.replace('if pc == final_pc:', 'if pc == final_pc and machine.reg_read(A.UC_ARM64_REG_X30)==int(expected_frame[\\\"x\\\"][30],16):')\n    source=source.replace('final_pc + 4, count=', '0, count=')\n    source=source.replace('    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)', '    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)\\n    observe_uc(uc)')\n"+marker)
    scope=dict(vars(boot),pool=proxy);exec(compile(text,__file__+':actual-Unicorn-DC-oracle','exec'),scope)
    arch.oracle=True
    try:
        result=scope['original'](bus,arch,target['initial_frame'],boot.unpack(target['initial_ram']),target['frame'],boot.unpack(target['ram_overlay']),
            target['accesses'],target['initial_architecture'],output,target['error'])
    finally:arch.oracle=False
    return result,observations


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'actual-ZVA-BSS-target.json.gz').exists(),'target input already stored; use cached checker'
    profile=dict(dczid_el0=args.dczid_el0,zva_el1_allowed=args.zva_el1=='allow')
    pool.write(args.output/'experiment.json',dict(hypothesis='explicit DCZID/EL1 software architecture lets original DC ZVA finish BSS on the same physical machine, then stops at next new dependency',
        profile=profile,native_device_profile=False,parent_guest_replay=0,expected='actual Unicorn DC operation agrees with per-byte native table walk and C whole BSS model'))
    observed=unicorn_profile(profile)
    parent,bus,oldarch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x93588,3,0xd50b7423)
    binding,directory=build(args);code,words,raw,image=binding
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.inputs.update(profile)
    bus.__class__=Memory;bus.arch=arch;arch.bus=bus;bus.code=code
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    source=pool.read(args.parent/'source.json');source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        native_unknown_checkpoint=str((args.parent/'checkpoint.json.gz').resolve()),architecture_profile=profile,profile_native=False,Unicorn_profile=observed)
    pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    bus.accesses=[];frame.error=frame.detail=0
    outcome=engine.run(0x95000)
    target=prior.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/'actual-ZVA-BSS-target.json.gz',target)
    report=dict(status='TARGET_STORED',profile=profile,profile_native=False,Unicorn_profile=observed,pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,classification_guest_replay=0,backing_inputs_added=0)
    pool.write(args.output/'checkpoint.json.gz',prior.snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-bss'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-zva')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--dczid-el0',type=lambda s:int(s,0),required=True,help='explicit non-native DCZID_EL0, BS=bits3:0 and DZP=bit4')
    p.add_argument('--zva-el1',choices=('allow','deny'),required=True,help='explicit non-native EL1 cache-zero permission profile')
    run(p.parse_args())
