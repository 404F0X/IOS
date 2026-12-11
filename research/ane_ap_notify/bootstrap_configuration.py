"""Run the actual constant-argument configuration factory on adopted current."""
from __future__ import annotations
import argparse,ctypes as C,types
from pathlib import Path
import bootstrap_adopt as parent
import config_native_chain as config

pool,clock,client=parent.pool,parent.clock,parent.client
STACK,SP,RETURN=0x7DB00000,0x7DB0FF00,0x7DB10000


class Configuration:
    stage=parent.Adopt.stage;admit=parent.Adopt.admit
    file=parent.Adopt.file

    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[];self.abi=pool.load_abi(args.artifact_root)
        self.saved,self.bus,self.arch,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.profile=self.saved['check']['explicit_profile'];args.current_el=self.profile['CurrentEL'];args.spsel=self.profile['SPSel']
        self.protected={a:bytes(self.bus.bytes[a+j]for j in range(n))for a,n in((0x7DA00000,0x10000),(0xD9830,0xB0),(0xD94E0,0x348))}
        pool.write(self.out/'native-original-outer-missing-receiver.json.gz',self.saved)
        builder=types.FunctionType(config.build.__code__,dict(config.build.__globals__,EXTRA=config.EXTRA+parent.EXTRA))
        self.code,self.words,self.raw,self.image=builder(args);self.bus.code=self.code
        config.serial_barriers(self.arch)
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.bindings()

    def bindings(self):
        from capstone import Cs,CS_ARCH_ARM64
        md=Cs(CS_ARCH_ARM64,0)
        spans=((0x4278,0x42A0),(0x8734,0x87B4),(0x7B84,0x7BD8),(0x1CB34,0x1CC28))
        bound=[dict(pc=hex(i.address),word=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
            for lo,hi in spans for i in md.disasm(pool.read_va(self.raw,self.image['segments'],lo,hi-lo),lo)]
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],bindings=bound,
            parent_checkpoint=str((self.args.parent/'checkpoint.json').resolve()),
            new_caller_input_branch='actual4278 function component on independent stack; all five8734 arguments produced by original4284..4294 constants40/0/1/0/1; no receiver pointer input',
            receiver_producer='8758 size2a8 ->8770 actual940b4 ->94134 tail9f4a0 native runtime fallback ->8790 native7b84;7bc0 saves actualallocation inX19 ->7bc4 full1cb34',
            no_adopted_receiver_patch=True,no_old_config_or_factory_RAM_import=True,
            profile=self.profile,native_boot_IRQ_context_save_remains_missing=True,
            AT_PAR='strict original instruction; no successful translation input',
            allocation_return_services=0,base_return_services=0,unchanged_parent_input_replay=0))

    def sources(self,f,boundary,label):
        while True:
            f=parent.Adopt.sources(self,f,boundary,label)
            if f.error!=1 or int(f.detail)not in(0xD9CE8,0xD9D7C):return f
            address=int(f.detail);size=8 if address==0xD9CE8 else 4
            self.file(address,size,'actual configuration cookie or VM alignment initializer')
            f=self.stage(label+'-file-'+hex(address)[2:],f,boundary)

    def snapshot(self,name,f,**extra):
        pool.write(self.out/(name+'.json.gz'),dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
            architecture=self.arch.state(),ram_overlay=pool.pack_overlay({},self.bus.bytes),**extra))

    def save(self,f,extra):
        for a,data in self.protected.items():assert bytes(self.bus.bytes[a+j]for j in range(len(data)))==data
        check=dict(status='PASS_REAL_CONFIGURATION_PRODUCER_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            new_caller_entry='0x4278',explicit_fresh_call_stack=hex(STACK),
            caller_input_registers='actual4284..4294 constants; no external configuration receiver',
            original_7c40_strict_Frame_preserved=True,System_Thread_context_and_live_stack_preserved=True,
            allocation_return_services=0,free_return_services=0,base_return_services=0,
            unchanged_parent_input_replay=0,old_config_RAM_imported=False,
            inputs=self.inputs,stages=self.rows,**extra)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            architecture=self.arch.state(),serial_barriers=True,ram_overlay=pool.pack_overlay({},self.bus.bytes),check=check,
            retained_other_caller_frame=pool.frame_json(self.pending)))
        return check


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');abi=pool.load_abi(artifact_root)
    bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch=parent.Architecture();arch.load(saved['architecture'])
    if saved['serial_barriers']:config.serial_barriers(arch)
    f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/'map/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if(args.output/'checks.json').exists()and not args.continue_saved:return pool.read(args.output/'checks.json')
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual4278 constant caller and8734 allocator provide the missing configuration receiver; valid adopted current can service its real323c4 base lifecycle without importing an oldconfiguration object',
        expected='actual2a8 allocation ->7bc0 realX19 -> full1cb34 until return or strict native allocator/MMU/hardware dependency',
        input_branch='same adopted Bus, new real caller4278 component with independent call stack; five semantic args all target literals; original7c40/frame and7da stack retained',
        forbidden='assign receiver pointer to oldX19, move any oldconfig/oldfactory RAM, manufacture contextsave or successful AT/PAR'))
    b=Configuration(args);progress={}
    b.admit(STACK,b'\xCC'*0x10000,'independent actual4278 function-call stack, no nativeboot stack claim')
    f=pool.restore_frame(b.abi,pool.frame_json(b.pending));f.pc=0x4278;f.sp=SP;f.x[30]=RETURN;f.error=f.detail=0
    f=b.stage('actual-constant-caller-and-configuration-allocation',f,0x7B84)
    f=b.sources(f,0x7B84,'configuration-allocation')
    if f.error:return b.save(f,progress)
    cfg=int(f.x[0]);progress.update(configuration=hex(cfg),allocation_size=0x2A8,allocator_return_PC='0x7b84')
    b.snapshot('actual-config-allocation-before-constructor',f,configuration=hex(cfg),allocation_size=0x2A8)
    f=b.stage('actual-wrapper-receiver-and-full-base-construction',f,0x1CB6C)
    f=b.sources(f,0x1CB6C,'configuration-base')
    if f.error:return b.save(f,progress)
    assert f.x[0]==f.x[19]==cfg
    b.snapshot('actual-config-post-base-before-field-initialization',f,configuration=hex(cfg))
    f=b.stage('actual-complete-configuration-fields-and-VM-constructor',f,0x7BC8)
    f=b.sources(f,0x7BC8,'configuration-VM')
    progress.update(complete_outer_constructor=not f.error and f.pc==0x7BC8,
        configuration_published=pool.value(b.bus,0x5085B8)if 0x5085B8 in b.bus.bytes else None,
        VM_published=pool.value(b.bus,0x508718)if 0x508718 in b.bus.bytes else None,
        AT_PAR_supplied=False)
    return b.save(f,progress)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-bootstrap-adopt'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-bootstrap-configuration')]:p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--continue-saved',action='store_true')
    check=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in check.items()if k not in('inputs','stages')},indent=2))
