"""Explicit CTR input and the retained runtime's scalar/MMU continuation."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_cache as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x94bac,0x950c0),(0x96804,0x96844),(0x9d268,0x9d288),
       (0x9d520,0x9dc20),(0x95d68,0x95e20),(0x94754,0x94774))


class Architecture(prior.Architecture):
    def __init__(self,words):
        self.unsupported_maintenance={int(a,16):(int.from_bytes(bytes.fromhex(w),'little'),m,op)
            for a,w,m,op in words if m in ('ic','tlbi')or(m=='dc'and not op.startswith('zva,'))}
        super().__init__([r for r in words if int(r[0],16)not in self.unsupported_maintenance])
        self.sites.update(self.unsupported_maintenance)
    def operation(self,pc,word,a,b):
        if pc in self.unsupported_maintenance:
            assert self.unsupported_maintenance[pc][0]==word
            raise KeyError(('cache/TLB maintenance semantics not supplied',hex(pc),self.unsupported_maintenance[pc][2]))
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
    assert not(args.output/'actual-CTR-cache-capacity.json.gz').exists(),'target exists; use cached checks/restore'
    if not 0<=args.ctr_el0<1<<64:raise ValueError('explicit uint64 CTR required')
    parentcheck=pool.read(args.parent/'checks.json');assert parentcheck['status'].startswith('PASS')
    pool.write(args.output/'experiment.json',dict(
        hypothesis='explicit CTR lets original scalar cache tail publish line minima and 32-bit multiplied capacity, then original MMU/runtime consumes the same root and CPU bank',
        expected='target-produced fields and next real missing CPU/architecture/backing input; no unpatched loader override or maintenance NOP',
        non_native_input=dict(ctr_el0=hex(args.ctr_el0)),parent_guest_replay=0))
    parent,bus,oldarch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x94ba8,3,0xd53b0028)
    binding,directory=build(args);code,words,raw,image=binding
    assert all(code[a]==w for a,w in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.inputs['ctr_el0']=args.ctr_el0;arch.bus=bus;bus.arch=arch;bus.code=code
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    source=pool.read(args.parent/'source.json');source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        native_unknown_checkpoint=str((args.parent/'checkpoint.json.gz').resolve()),added_code_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        CTR_profile=dict(value=hex(args.ctr_el0),native=False,source='explicit CLI --ctr-el0'),
        capacity_producer='94c04/94c08 MUL W13/W12, 32-bit sets*ways*line;94c18 STR X12,d9d68',
        loader_override='existing unpatched same-image da91b; no runtime override supplied',
        unsupported_maintenance='strict architectural boundary, never NOP',new_RAM_inputs=0)
    pool.write(args.output/'source.json',source)
    def stage(name,boundary=None):
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
        before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
        bus.accesses=[];frame.error=frame.detail=0;result=engine.run(boundary)
        target=prior.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
            result=result,accesses=list(bus.accesses))
        pool.write(args.output/(name+'.json.gz'),target)
        pool.write(args.output/'checkpoint.json.gz',prior.snapshot(bus,arch,frame,last_stage=name))
    stage('actual-CTR-cache-capacity',0x94c24)
    assert not frame.error and frame.pc==0x94c24
    stage('actual-runtime-MMU-context-adoption',0x9d770)
    if not frame.error:stage('actual-runtime-next-dependency')
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,new_RAM_inputs=0,CTR_profile=source['CTR_profile'])
    pool.write(args.output/'checkpoint.json.gz',prior.snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-cache'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-cache-tail')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--ctr-el0',type=lambda v:int(v,0),required=True,help='explicit non-native CTR; no device default')
    run(p.parse_args())
