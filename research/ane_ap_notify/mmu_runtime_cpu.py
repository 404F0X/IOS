"""Consume an already classified software CPU branch in its real caller."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess,types
from pathlib import Path
import mmu_runtime_boot as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x95300,0x95344),(0x9600,0x9644))


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),RUNTIME=prior.RUNTIME+EXTRA))(args)


def selected(args):
    parent=pool.read(args.parent/'checkpoint.json.gz');source=pool.read(args.parent/'source.json')
    path=args.branch or args.parent/('processor-'+hex(args.midr)[2:]+'-cluster-'+str(args.mpidr>>16&255))/'actual-processor-identification.json.gz'
    saved=pool.read(path)
    assert saved['error']==0 and int(saved['frame']['pc'],16)==0x95204
    inputs=saved['architecture']['inputs']
    if (inputs.get('midr_el1'),inputs.get('mpidr_el1'))!=(args.midr,args.mpidr):
        raise ValueError('explicit non-native --midr/--mpidr must equal the completed branch architecture inputs')
    assert args.midr==0x610f0300 and args.mpidr==0x10000,'this caller continuation consumes only the explicitly selected completed branch'
    return path,saved,parent,source


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    """Recover this child physical machine and pending Frame without replay."""
    source=pool.read(directory/'source.json')
    saved=pool.read(directory/('checkpoint.json.gz'if stage is None else stage+'.json.gz'))
    arch=prior.Architecture(source['words']);arch.restore(saved['architecture'])
    assert (arch.inputs['midr_el1'],arch.inputs['mpidr_el1'])==(int(source['MIDR'],16),int(source['MPIDR'],16))
    bus=prior.Memory(payload.read_bytes(),int(source['code_base'],16),int(source['data_delta'],16),arch)
    bus.code={int(a,16):bytes.fromhex(w)for a,w,_,_ in source['words']}
    bus.bytes=boot.unpack(saved['ram_overlay']);bus.initialized_data=tuple(map(tuple,source['file_data_ranges']))
    bus.mmio_input=saved['mmio_input'];bus.mmio_writes=saved['mmio_writes']
    bus.fetches,bus.walk_count=saved['fetches'],saved['walk_count']
    abi=pool.load_abi(artifact_root);frame=pool.restore_frame(abi,saved['frame'],saved['error'],int(saved['detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map-0/map.so')


class Runtime(boot.Bootstrap):
    def __init__(self,args):
        self.args,self.out=args,args.output;self.out.mkdir(parents=True,exist_ok=True)
        path,self.saved,parent,oldsource=selected(args)
        binding,self.map_directory=build(args);self.code,self.words,self.raw,self.image=binding
        assert self.image['uuid']==boot.UUID==oldsource['UUID']
        assert all(self.code[int(a,16)]==bytes.fromhex(w)for a,w,_,_ in oldsource['words'])
        self.arch=prior.Architecture(self.words);self.arch.restore(self.saved['architecture'])
        self.bus=prior.Memory(self.raw,int(oldsource.get('code_base','0'),16),int(oldsource.get('data_delta','0'),16),self.arch)
        self.bus.code=self.code;self.bus.bytes=boot.unpack(self.saved['ram_overlay'])
        self.bus.initialized_data=tuple(map(tuple,parent['file_data_ranges']))
        self.bus.mmio_input=self.saved['mmio_input'];self.bus.mmio_writes=self.saved['mmio_writes']
        self.bus.fetches,self.bus.walk_count=self.saved['fetches'],self.saved['walk_count']
        self.abi=pool.load_abi(args.artifact_root)
        self.frame=pool.restore_frame(self.abi,self.saved['frame'],self.saved['error'],int(self.saved['detail'],16))
        self.engine=self.abi.Native(self.bus,self.arch,self.frame,self.map_directory/'map.so')
        self.rows,self.inputs=[],[dict(role='RESTORED_COMPLETED_NON_NATIVE_PROCESSOR_FUNCTION_ABI',MIDR=hex(args.midr),MPIDR=hex(args.mpidr),
            native_device_value=False,classification_guest_replay=0,parent_native_MIDR_frame_unchanged=True)]
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],code_base=hex(self.bus.code_base),data_delta=hex(self.bus.data_delta),
            file_data_ranges=self.bus.initialized_data,MIDR=hex(args.midr),MPIDR=hex(args.mpidr),native_device_values=False,
            same_machine_parent=str(args.parent),completed_branch=str(path),entry='actual95204 return of own completed classification branch; no classifier execution',
            added_code_windows=[[hex(a),hex(b)]for a,b in EXTRA]))


def checkpoint(n,result):
    pool.write(n.out/'checkpoint.json.gz',dict(frame=pool.frame_json(n.frame),error=int(n.frame.error),detail=hex(n.frame.detail),
        ram_overlay=pool.pack_overlay({},n.bus.bytes),architecture=n.arch.state(),mmio_input=n.bus.mmio_input,
        mmio_writes=n.bus.mmio_writes,fetches=n.bus.fetches,walk_count=n.bus.walk_count,
        file_data_ranges=n.bus.initialized_data,check=result))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'checks.json').exists(),'completed new input exists; restore saved output'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='the actual951c0 caller consumes the already produced selector and advances runtime using the same reset-produced physical page tables',
        expected='complete CPU caller return and downstream state, or first new unknown CPU/backing/MMIO input; classification replay0',
        inputs=dict(MIDR=hex(args.midr),MPIDR=hex(args.mpidr),native_device_values=False),
        stop_rule='first new unknown input remains absent; no branch output copied to original95354 native frame'))
    n=Runtime(args)
    for name,end in [('actual-cpu-caller-consumes-classification',0x94a10),
                     ('actual-runtime-consumes-cpu-return-and-BSS-layout',0x94a58),
                     ('actual-runtime-first-new-input',0x94ac0)]:
        frame=n.stage(name,end)
        if frame.error:break
    report=dict(status='NEW_STRICT_BOUNDARY',new_original_instructions=sum(r['instructions']for r in n.rows),
        stages=n.rows,inputs=n.inputs,pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,classification_guest_replay=0,native_device_inputs=False,other_Bus_RAM_imported=False,
        physical_layout=dict(code_base=hex(n.bus.code_base),data_delta=hex(n.bus.data_delta)))
    checkpoint(n,report);pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('base-map','../../ane-target-task/dma-map'),
        ('parent','../../ane-mmu-runtime-boot'),('output','../../ane-mmu-runtime-cpu')]:p.add_argument('--'+key,type=Path,default=Path(default))
    p.add_argument('--midr',type=lambda x:int(x,0),required=True,help='explicit non-native CPU function ABI; must match saved branch')
    p.add_argument('--mpidr',type=lambda x:int(x,0),required=True,help='explicit non-native CPU function ABI; must match saved branch')
    p.add_argument('--branch',type=Path)
    run(p.parse_args())
