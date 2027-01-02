"""Resume actual runtime mappings with an explicit closed TLBI software domain."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_map as prior
from mmu_tlbi import Domain,software_profile,MissingInput,UnsupportedRegime
from mmu_at import ClassicEL1NS,SYS_AT,translate_s1e1r,UnsupportedRegime as ATUnsupported
from mmu_block import walk_s1e1,TranslationFault
from mmu_runtime_arena import Memory as ParentMemory

boot,pool=prior.boot,prior.pool
EXTRA=((0x967d0,0x96804),(0xa528c,0xa52a8))
PROFILE='closed-el1ns-uncached-pe0'


class Architecture(prior.prior.Architecture):
    def __init__(self,words):
        super().__init__(words);self.domain=None
        self.sites.update({int(a,16):(int.from_bytes(bytes.fromhex(w),'little'),m,o)
            for a,w,m,o in words if m=='at'})

    def state(self):
        saved=super().state();saved['translation_domain']=None if self.domain is None else self.domain.state()
        return saved

    def restore(self,saved):
        super().restore(saved)
        state=saved.get('translation_domain');self.domain=None if state is None else Domain.restore(state)

    def operation(self,pc,word,a,b):
        try:return self._operation(pc,word,a,b)
        except (UnsupportedRegime,ATUnsupported)as exc:
            # The established ctypes callback ABI catches KeyError only.
            # Preserve an explicit strict stop instead of escaping a callback.
            raise KeyError(('unsupported architecture regime',exc.args))from exc

    def _operation(self,pc,word,a,b):
        expected,mnemonic,operands=self.sites[pc]
        if mnemonic=='at':
            if (pc,word)!=(0x967e8,SYS_AT):raise UnsupportedRegime('only exact target AT S1E1R,X8 supported')
            par=translate_s1e1r(self.bus,self,a)
            self.values['par_el1']=par
            self.events.append(dict(pc=hex(pc),word=hex(word),mnemonic=mnemonic,operands=operands,
                value='0x0',va=hex(a),par_el1=hex(par),source='own physical descriptors; explicit classic software profile'))
            return 0
        if mnemonic=='tlbi':
            assert expected==word
            if self.domain is None:raise MissingInput('explicit closed TLBI domain missing')
            if self.values.get('currentel',self.inputs.get('currentel'))!=4:
                raise UnsupportedRegime('TLBI continuation requires its explicit EL1 software profile')
            if operands.split(',')[0].strip()=='vaale1is'and word&~31==0xd50883e0:
                request=self.domain.vaale1is(a,pc)
            elif operands.strip()=='vmalle1is'and word==0xd508831f:
                request=self.domain.vmalle1is(pc)
            else:raise UnsupportedRegime(('unsupported TLBI operation',hex(pc),operands))
            self.events.append(dict(pc=hex(pc),word=hex(word),mnemonic=mnemonic,operands=operands,
                value='0x0',translation_request=request))
            return 0
        if self.domain is not None and mnemonic=='dsb':
            assert expected==word
            self.domain.dsb(operands.strip())
        elif self.domain is not None and mnemonic=='isb':
            self.domain.isb()
        return super().operation(pc,word,a,b)


class Memory(ParentMemory):
    def translate(self,address,kind):
        # Every access still consults this Bus's physical descriptors. There
        # are no hidden cached translations in the declared runtime backend.
        if self.arch.domain is None:raise MissingInput('translation backend domain missing')
        if self.arch.domain.entries or self.arch.domain.accesses:
            raise UnsupportedRegime('unexpected cache/in-flight state in synchronous uncached backend')
        try:translated=walk_s1e1(self,self.arch,address,kind)
        except TranslationFault as exc:
            raise KeyError(('architectural translation fault',exc.reason,exc.level,exc.status,hex(address)))from exc
        except ATUnsupported as exc:
            raise KeyError(('unsupported translation regime',exc.args))from exc
        self.walk_count+=1
        return translated['pa']


def build(args):
    previous=boot.SYSOPS;boot.SYSOPS=previous+('at',)
    try:return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)
    finally:boot.SYSOPS=previous


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,oldarch,frame,_=prior.restore_checkpoint(payload,artifact_root,directory,stage)
    source=pool.read(directory/'source.json');arch=Architecture(source['words']);arch.restore(saved['architecture'])
    arch.bus=bus;bus.arch=arch;bus.__class__=Memory;abi=pool.load_abi(artifact_root)
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map-0/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if args.tlbi_profile!=PROFILE:raise ValueError('explicit closed software profile required')
    if not args.resume:
        assert not(args.output/'actual-TLBI-issued.json.gz').exists(),'target exists; use saved checker'
        parentcheck=pool.read(args.parent/'checks.json');assert parentcheck['status'].startswith('PASS')
        pool.write(args.output/'experiment.json',dict(
            hypothesis='a declared closed uncached single-PE software domain supports actual VAALE1IS issue and DSB completion while the same physical walker gains valid L2 block semantics',
            expected='real subsequent mapper state, first new missing input remains strict',
            profile=PROFILE,native=False,parent_guest_replay=0,new_RAM_inputs=0,
            separation='finite cached-translation fixtures are independent components, never imported into this runtime'))
    binding,directory=build(args);code,words,raw,image=binding
    parent,bus,oldarch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    if args.resume:
        assert frame.error==2 or(frame.error==3 and(frame.pc,frame.detail)in((0x967e8,SYS_AT),(0x96320,0xd508831f))),'resume only saved code/implemented architecture boundary'
    else:assert(frame.pc,frame.error,frame.detail)==(0x96640,3,0xd50883f6)
    assert all(code[a]==w for a,w in bus.code.items())
    arch=Architecture(words);arch.restore(parent['architecture']);arch.bus=bus;bus.arch=arch;bus.__class__=Memory;bus.code=code
    source=pool.read((args.output if args.resume else args.parent)/'source.json')
    if not args.resume:
        arch.domain=Domain(software_profile('explicit CLI --tlbi-profile '+PROFILE,['pe0'],'pe0','uncached'))
        arch.inputs['mmu_at_profile']=ClassicEL1NS(source='explicit software '+PROFILE,
            ns_unknown_bit=0,success_impl_bit10=0,fault_impl_high16=0).input()
    else:assert arch.domain.profile['cache_mode']=='uncached'
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),TLBI_profile=arch.domain.profile,
        classic_translation_profile=arch.inputs['mmu_at_profile'],new_RAM_inputs=0,
        new_architecture_profile_native=False,TLBI_added_windows=[[hex(a),hex(b)]for a,b in EXTRA])
    stages=source.get('TLBI_stages',[]);source['TLBI_stages']=stages;pool.write(args.output/'source.json',source)
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    def stage(name,boundary=None):
        assert name not in stages,'completed target must not replay'
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
        before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
        bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(boundary)
        snapshot=prior.prior.prior.prior.snapshot
        target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
            result=outcome,accesses=list(bus.accesses))
        pool.write(args.output/(name+'.json.gz'),target);stages.append(name);pool.write(args.output/'source.json',source)
        pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,last_stage=name))
    if not args.resume:
        stage('actual-TLBI-issued',0x96644)
        assert not frame.error and frame.pc==0x96644 and arch.domain.requests[-1]['status']=='pending'
    name='actual-runtime-after-TLBI'if not args.resume else'actual-runtime-TLBI-code-'+hex(int(frame.pc))[2:]
    stage(name)
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,new_RAM_inputs=0,profile=arch.domain.profile,translation_domain=arch.domain.state())
    snapshot=prior.prior.prior.prior.snapshot
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps({k:v for k,v in report.items()if k!='translation_domain'}|dict(
        TLBI_requests=len(arch.domain.requests),TLBI_completed=sum(r['status']=='complete'for r in arch.domain.requests)),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-map'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-tlbi')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--tlbi-profile',choices=[PROFILE],required=True,help='explicit non-native closed single-PE EL1NS/classic/uncached profile; software PAR choices NS=0,impl10=0,fault-high=0')
    p.add_argument('--resume',action='store_true')
    run(p.parse_args())
