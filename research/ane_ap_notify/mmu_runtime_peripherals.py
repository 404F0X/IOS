"""Continue this reset with finite, explicitly non-native Device observations."""
from __future__ import annotations
import argparse,copy,json,types
from pathlib import Path
import mmu_runtime_configuration as prior
import mmu_runtime_io as io

boot,pool=prior.boot,prior.pool
snapshot=prior.snapshot
EXTRA=((0x94358,0x94718),(0x99950,0x99b98),(0x9739c,0x975ac),(0x97b04,0x97b84),
       (0xa58c8,0xa58d4),(0x976b8,0x976f8),(0x97784,0x9783c),(0x97954,0x97b04),(0xa55d8,0xa55e8),
       (0xa28ec,0xa2af4))
BOUNDARY=0x7c14


class Architecture(prior.Architecture):
    def operation(self,pc,word,a,b):
        expected,mnemonic,operands=self.sites[pc]
        if mnemonic=='mrs' and operands.split(',')[1].strip()=='cntp_ctl_el0':
            assert expected==word
            # Values records the issued control write. ISTATUS and the
            # complete read value require an independent timer interface.
            raise KeyError(('independent CNTP_CTL_EL0 read interface missing',hex(pc)))
        return super().operation(pc,word,a,b)


class FiniteASC:
    """Finite declared observations and write sinks, with no readback inference."""
    KIND='EXPLICIT_NON_NATIVE_ASC_OBSERVATIONS_V1'
    PLAN=(('r',0x99e68,0x40),('w',0x99e70,0x40),
          ('r',0x99e7c,0x40),('w',0x99e88,0x40),
          ('r',0x99e94,0x40),('w',0x99e9c,0x40),
          ('r',0x99ea8,0x400),('w',0x99eb8,0x400),
          ('r',0x99ec4,0x80c),('w',0x99ecc,0x80c))

    def __init__(self,saved):
        self.saved=copy.deepcopy(saved)
        assert saved['kind']==self.KIND and saved['native_observation'] is False
        assert len(saved['reads'])==5 and all(0<=v<1<<32 for v in saved['reads'])
        assert 0<=saved['position']<=len(self.PLAN)+len(saved.get('extra_writes',[]))
        assert len(saved['transactions'])==saved['position']

    @classmethod
    def create(cls,values):
        return cls(dict(kind=cls.KIND,native_observation=False,reads=list(values),
                        position=0,transactions=[]))

    def expected(self,request,operation):
        i=self.saved['position']
        if i<len(self.PLAN):
            kind,pc,offset=self.PLAN[i]
            expected=(kind,pc,0x2e0000000+offset,0x501600000+offset,4,0)
        else:
            j=i-len(self.PLAN);extra=self.saved.get('extra_writes',[])
            if j==len(extra):raise KeyError('finite ASC transaction input exhausted')
            event=extra[j]
            expected=tuple(event[key]for key in ('operation','pc','VA','PA','width','MAIR'))
        actual=(operation,request['pc'],request['VA'],request['PA'],request['width'],request['MAIR'])
        if actual!=expected:raise KeyError(('different finite ASC transaction',actual,expected))
        return i

    def commit(self,request,data):
        self.saved['transactions'].append(dict(request=copy.deepcopy(request),data=data.hex()))
        self.saved['position']+=1

    def read(self,request):
        i=self.expected(request,'r')
        data=self.saved['reads'][i//2].to_bytes(4,'little')
        self.commit(request,data)
        return data

    def write(self,request,data):
        self.expected(request,'w')
        if len(data)!=4:raise KeyError('finite ASC write width')
        self.commit(request,bytes(data))

    def state(self):return copy.deepcopy(self.saved)

    def admit_irq_programming(self,base,physical):
        assert self.saved['position']==len(self.PLAN) and not self.saved.get('extra_writes')
        writes=[(0x97b0c,0xc88)]
        for offset in range(0,0x40,4):writes.extend(((0x97b2c,0xa00+offset),(0x97b44,0xa80+offset)))
        writes.extend(((0x97b54,0x1000),(0x97b5c,0x1004),(0x97b74,0x1018),(0x97b7c,0x1018)))
        self.saved['extra_writes']=[dict(operation='w',pc=pc,VA=base+offset,PA=physical+offset,width=4,MAIR=0)for pc,offset in writes]
        return copy.deepcopy(self.saved['extra_writes'])


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,oldarch,frame,_=prior.restore_checkpoint(payload,artifact_root,directory,stage,port_factory=FiniteASC)
    source=pool.read(directory/'source.json');arch=Architecture(source['words']);arch.restore(oldarch.state())
    arch.bus=bus;bus.arch=arch
    native=pool.load_abi(artifact_root).Native(bus,arch,frame,directory/'map-0/map.so')
    return saved,bus,arch,frame,native


def run(args):
    p=pool;args.output.mkdir(parents=True,exist_ok=True)
    if not args.resume:
        assert args.read32 is not None,'five explicit software read32 inputs required'
        assert args.frequency is None,'first reach the actual missing CNTFRQ instruction'
        assert not(args.output/'checkpoint.json.gz').exists(),'consume the saved branch'
        p.write(args.output/'experiment.json',dict(
            hypothesis='five independent Device observations let the same-reset control leaf return and its actual configuration caller reach the next hardware dependency',
            expected='own objects and caller state continue; unknown frequency/counter or other inputs remain strict',
            observations=dict(read32=[hex(v)for v in args.read32],native_observation=False,
                              source='explicit CLI --read32 in read occurrence order'),
            Device_write_interface='finite ordered sink; never ordinary RAM or readback',
            parent=str(args.parent.resolve()),parent_guest_replay=0,new_RAM_inputs=0,
            CPU_profile='inherits the explicit non-native parent CPU/MMU/cache/AIDR branch'))
    checked=p.read((args.output if args.resume else args.parent)/'checks.json')
    assert checked['status'].startswith('PASS'),checked['status']
    # Build before restore loads map.so: dlopen retains an already loaded
    # handle even when a compiler subsequently replaces that same pathname.
    previous_source=p.read(args.output/'source.json')if args.resume else None
    if(args.resume and(args.accept_irq_programming or args.frequency is not None)
       and previous_source['peripheral_added_windows']==[[hex(a),hex(b)]for a,b in EXTRA]):
        words=previous_source['words'];code={int(pc,16):bytes.fromhex(word)for pc,word,_,_ in words}
        directory=args.output/'map-0'
    else:
        binding,directory=build(args);code,words,_,_=binding
    saved,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    if not args.resume:
        assert(frame.pc,frame.error,frame.detail)==(0x99e68,1,0x2e0000040)
        io.install(bus,FiniteASC.create(args.read32))
    else:
        assert args.read32 is None,'restore the saved transaction position, do not supply reads again'
        assert frame.error==2 or(frame.pc,frame.error,frame.detail)==(0x94638,3,0xd53be008)or(
            args.accept_irq_programming and frame.pc==0x97b0c and frame.error==1)
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=p.read((args.output if args.resume else args.parent)/'source.json')
    if args.accept_irq_programming:
        assert args.resume and frame.pc==0x97b0c and frame.error==1 and frame.x[1]==1
        base=int(frame.x[8]);bus.pc=frame.pc
        request=bus.device_io.request(base+0xc88,4,'w')
        assert request is not None and request['MAIR']==0 and request['PA']==0x501600c88
        plan=bus.device_io.port.admit_irq_programming(base,request['PA']-0xc88)
        admission=dict(hypothesis='explicit acceptance of the finite write-only97b04 programming sequence lets the actual controller caller continue without synthesizing hardware readback',
            native_observation=False,source='explicit CLI --accept-irq-programming at actual97b0c missing write',
            input_frame=p.frame_json(frame),writes=plan,Device_read_inputs_added=0,ordinary_RAM_inputs_added=0)
        p.write(args.output/'irq-write-admission.json',admission)
        source['peripheral_irq_write_acceptance']=admission
    if args.frequency is not None:
        assert args.resume and(frame.pc,frame.error,frame.detail)==(0x94638,3,0xd53be008)
        assert 0<=args.frequency<1<<32 and 'cntfrq_el0'not in arch.inputs
        arch.inputs['cntfrq_el0']=args.frequency
        source['peripheral_frequency_input']=dict(value=args.frequency,native_observation=False,
            source='explicit CLI --frequency at the saved actual94638 MRS',pc='0x94638')
    elif args.resume and frame.error==3:
        print(json.dumps(dict(status='STRICT_EXPLICIT_FREQUENCY_REQUIRED',pc=hex(frame.pc),guest_instructions=0)))
        return
    stages=source.setdefault('peripheral_stages',[])
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),
                  peripheral_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],
                  peripheral_profile_native=False,native_unknown_checkpoint=str(args.parent/'checkpoint.json.gz'))
    p.write(args.output/'source.json',source)
    mode='frequency'if args.frequency is not None else'irq-writes'if args.accept_irq_programming else'code'
    name='actual-finite-device-caller'if not stages else'actual-finite-device-caller-'+str(len(stages))+'-'+mode+'-'+hex(frame.pc)[2:]
    assert name not in stages,'a saved target must not rerun'
    initial=p.frame_json(frame);ram=p.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    port_before=bus.device_io.state()
    engine=p.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(BOUNDARY)
    target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
                    initial_device_io=port_before,result=outcome,accesses=list(bus.accesses))
    p.write(args.output/(name+'.json.gz'),target)
    stages.append(name);p.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',stages=stages,profile_native=False,
                pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
                Device_transactions=bus.device_io.port.state()['position'],parent_guest_replay=0,new_RAM_inputs=0,
                rows=checked.get('rows',[]))
    p.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));p.write(args.output/'checks.json',report)
    print(json.dumps({key:value for key,value in report.items()if key not in ('rows','stages')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                       ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-configuration'),
                       ('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-peripherals')]:
        p.add_argument('--'+name,type=Path,default=Path(value))
    p.add_argument('--read32',nargs=5,type=lambda s:int(s,0),help='five independent software observations; no default')
    p.add_argument('--frequency',type=lambda s:int(s,0),help='explicit non-native CNTFRQ, only after its actual strict read')
    p.add_argument('--accept-irq-programming',action='store_true',help='explicit finite write-sink acceptance, only at the actual97b0c missing write')
    p.add_argument('--resume',action='store_true')
    run(p.parse_args())
