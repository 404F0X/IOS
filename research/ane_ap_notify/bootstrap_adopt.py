"""Complete the original System Thread factory with explicit function EL input."""
from __future__ import annotations
import argparse,ctypes as C,shutil,subprocess,types
from pathlib import Path
import bootstrap_context as parent

pool,clock,client=parent.pool,parent.clock,parent.client
OPERATIONS={(0x9B3C8,0xD51BD07B):'tpidrro_el0'}
EXTRA=parent.EXTRA+((0x7C34,0x7C44),(0x9B3A0,0x9B620),(0xA4A98,0xA5028),(0xA52A8,0xA52B4))


class Architecture(parent.scheduler.Architecture):
    def operation(self,pc,word,a,b):
        key=(pc,word)
        if key in OPERATIONS:
            if key not in self.system_inputs:raise KeyError(('undeclared original register writer',pc,word))
            self.native_registers[OPERATIONS[key]]=int(a);return 0
        return super().operation(pc,word,a,b)


class Adopt:
    stage=parent.Context.stage;admit=clock.Continuation.admit

    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[];self.abi=pool.load_abi(args.artifact_root)
        saved,self.bus,old,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.arch=Architecture();self.arch.load(old.state())
        self.thread=int(saved['check']['actual_allocated_thread'],16);self.context=int(saved['check']['actual_context'],16)
        self.protected=bytes(self.bus.bytes[parent.registry.STACK+j]for j in range(0x10000))
        pool.write(self.out/'native-CurrentEL-boundary.json.gz',saved)
        builder=types.FunctionType(clock.parent.build.__code__,dict(clock.parent.build.__globals__,
            EXTRA=clock.parent.EXTRA+clock.EXTRA+parent.registry.WINDOWS+EXTRA))
        self.code,self.words,self.raw,self.image=builder(args);self.bus.code=self.code
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.arch.system_inputs[(0x9B3A0,0xD5384248)]=args.current_el
        self.inputs.append(dict(pc='0x9b3a0',word='0xd5384248',value=args.current_el,
            role='explicit non-native EL1 function profile; required CLI input, native strict Frame preserved'))
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],
            parent_checkpoint=str((args.parent/'checkpoint.json').resolve()),
            profile=dict(name='LAB_EXPLICIT_EL1_FUNCTION',CurrentEL=args.current_el,SPSel=args.spsel,
                stack='inherited separate original-constructor function stack7da00000+10000; no CPU bank imported',
                counter=clock.CLOCK),
            sequence='continue actual9b3a0 -> first context profile -> ready initialization -> real registry allocation/ID -> callback registration -> first current/adoption -> scheduler request -> factory7c34',
            upstream_native_gap='native CurrentEL/complete94920 startup/IRQ/first running-context save remain unobserved',
            allocation_return_services=0,base_return_services=0,unchanged_parent_input_replay=0))
        pool.write(self.out/'input.json',dict(inputs=self.inputs,architecture=self.arch.state()))

    def file(self,address,size,role):
        self.admit(address,pool.read_va(self.raw,self.image['segments'],address,size),role+'; target file bytes')

    def sources(self,f,boundary,label='adopt'):
        while f.error:
            if f.error==2 and int(f.pc)in self.code:
                f=self.stage(label+'-bound-'+hex(f.pc)[2:],f,boundary);continue
            if f.error==3:
                key=(int(f.pc),int(f.detail));value=None
                if key in OPERATIONS:value='fiq-native-register-write'
                elif key==(0x94754,0xD5384248):value=self.args.current_el
                elif key==(0x94760,0xD5384208):value=self.args.spsel
                elif key in {(0xA4540,0xD53B423B),(0xA4564,0xD53B4228),(0x9B6D8,0xD53B4237),
                    (0xA4E40,0xD53B4228),(0xA4E24,0xD53B4228)}:value='daif'
                elif key in {(0xA4544,0xD50341DF),(0xA4574,0xD50341DF),
                    (0xA4E44,0xD50341DF),(0xA4E84,0xD50341DF)}:value='fiq-mask'
                elif key in {(0xA456C,0xD50341FF),(0xA4E30,0xD50341FF)}:value='fiq-unmask'
                if value is None:break
                self.arch.system_inputs[key]=value
                self.inputs.append(dict(pc=hex(f.pc),word=hex(f.detail),value=value,
                    role='actual GPR register-write operand or inherited DAIF mask rule'if isinstance(value,str)else'explicit non-native function CurrentEL/SPSel profile; missing Frame saved before input'))
                pool.write(self.out/'input.json',dict(inputs=self.inputs,architecture=self.arch.state()))
                f=self.stage(label+'-system-'+hex(f.pc)[2:],f,boundary);continue
            if f.error!=1:break
            snapshot=pool.read(self.out/(self.last_stage+'.json.gz'));address=int(f.detail)
            fault=next((a for a in reversed(snapshot['accesses'])if a[0]=='fault'and a[1]==f.pc and a[2]==address),None)
            if fault is None:fault=('fault',*snapshot['result'][1][-1])
            size=fault[3];section=next((s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address and address+size<=int(s['address'],16)+int(s['size'],16)),None)
            if(f.pc,address)==(0x9B610,0x50A5B8):
                self.admit(address,b'\xCC'*0x400,'write-only64 ready-head backing; original9b5f4 loop produces head links')
            elif section and(section['name']=='__const'or address in(0xD9D40,0xD9D60,0xD9D64)or 0xDA060<=address<0xDA0F0):
                self.file(address,size,'actual cold library initializer')
            elif address==0xD9D08:self.file(address,8,'actual cold timer-object vptr')
            elif address==0xD9D28:self.admit(address,clock.CLOCK['frequency_hz'].to_bytes(4,'little'),'explicit LAB finite clock frequency, not a device sample')
            elif section and int(section['flags'],16)&255==1:
                self.admit(address,bytes(size),'explicit software cold S_ZEROFILL after strict Frame; actual target remains object/link publisher')
            else:break
            f=self.stage(label+'-source-'+hex(f.pc)[2:]+'-'+hex(address)[2:],f,boundary)
        return f

    def save(self,f):
        assert self.protected==bytes(self.bus.bytes[parent.registry.STACK+j]for j in range(0x10000))
        get=lambda a,n=8:pool.value(self.bus,a,n)if all(a+j in self.bus.bytes for j in range(n))else None
        returned=self.out/'actual-System-Thread-factory-return.json.gz'
        completed=returned.exists()or(not f.error and f.pc==0x7C34)
        return_frame=pool.read(returned)['frame']if returned.exists()else pool.frame_json(f)
        check=dict(status='PASS_COMPLETE_SYSTEM_THREAD_FACTORY'if completed else'PASS_STRICT_SYSTEM_THREAD_ADOPTION_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            thread=hex(self.thread),context=hex(self.context),current_thread=get(0xD9E28),
            factory_returned=completed,factory_return=None if not completed else return_frame['x'][0],
            registry_table=get(0x50AE10),registry_capacity=get(0x50AE18,4),thread_ID=get(self.thread+0x10),
            ready_mask=get(0x50A5A8),ready_count=get(0x50A5B0,4),
            TPIDRRO_EL0=self.arch.native_registers.get('tpidrro_el0'),
            scheduler_request=get(0x50AC28,1),counter_reads=self.arch.counter_reads,
            inputs=self.inputs,stages=self.rows,explicit_profile=dict(CurrentEL=self.args.current_el,SPSel=self.args.spsel),
            native_CurrentEL_Frame_preserved=True,original_factory_context_supplied=False,
            allocation_return_services=0,free_return_services=0,base_return_services=0,unchanged_parent_input_replay=0)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            architecture=self.arch.state(),ram_overlay=pool.pack_overlay({},self.bus.bytes),check=check))
        return check


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');abi=pool.load_abi(artifact_root)
    bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch=Architecture();arch.load(saved['architecture']);f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/'map/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if(args.output/'checkpoint.json').exists():
        previous=pool.read(args.output/'checkpoint.json')
        if previous['frame']['pc']=='0x94760'and previous['check']['explicit_profile']['SPSel']is None:
            pool.write(args.output/'native-SPSel-boundary.json.gz',previous)
    if(args.output/'checks.json').exists()and not args.continue_saved:return pool.read(args.output/'checks.json')
    pool.write(args.output/'experiment.json',dict(
        hypothesis='required explicit CurrentEL4 input lets real first System Thread factory publish its own context/ID/current/ready inventory; sentinel1 bootstrap branch adopts current without executing its dummy entry',
        inputs=dict(CurrentEL=args.current_el,SPSel=args.spsel,counter=clock.CLOCK),
        expected='full factory return7c34 or next genuine native architecture/library dependency, never insert context into finite old7c300000',
        boundaries='save strict CurrentEL, all missing native reads/register operations and full target before checker; native boot/IRQ/current CPU context save remain separate'))
    b=Adopt(args);f=b.stage('actual-context-profile-through-first-System-Thread-adoption',b.pending,0x7C34)
    f=b.sources(f,0x7C34)
    if not f.error and f.pc==0x7C34:
        pool.write(b.out/'actual-System-Thread-factory-return.json.gz',dict(frame=pool.frame_json(f),
            error=int(f.error),detail=hex(f.detail),architecture=b.arch.state(),ram_overlay=pool.pack_overlay({},b.bus.bytes)))
        f=b.stage('actual-outer-caller-after-System-Thread-factory',f,0x7C44)
    return b.save(f)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-bootstrap-context'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-bootstrap-adopt')]:p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--current-el',type=int,choices=[4],required=True)
    p.add_argument('--spsel',type=int,choices=[0,1])
    p.add_argument('--continue-saved',action='store_true')
    result=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in result.items()if k not in('inputs','stages')},indent=2))
