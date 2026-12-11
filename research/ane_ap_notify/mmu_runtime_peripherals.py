"""Continue this reset with finite, explicitly non-native Device observations."""
from __future__ import annotations
import argparse,copy,json,struct,types
from pathlib import Path
import mmu_runtime_configuration as prior
import mmu_runtime_io as io

boot,pool=prior.boot,prior.pool
snapshot=prior.snapshot
EXTRA=((0x94358,0x94718),(0x99950,0x99b98),(0x9739c,0x975ac),(0x97b04,0x97b84),
       (0xa58c8,0xa58d4),(0x976b8,0x976f8),(0x97784,0x9783c),(0x97954,0x97b04),(0xa55d8,0xa55e8),
       (0xa28ec,0xa2af4),(0x99b98,0x99d70),(0x97b84,0x97d98),(0x98124,0x98480),(0xa5538,0xa5554),
       (0x9a97c,0x9a9bc),(0x9aa04,0x9aa10),(0xa57b0,0xa57c4),(0xa5368,0xa5380),
       (0xa3bcc,0xa3cc8),(0xa5144,0xa5150),(0x9f4e8,0x9f688),(0x96c14,0x96e78),
       (0x96e98,0x96fa8),(0x97084,0x970c8),(0x97218,0x9739c),(0xa5398,0xa53b0),
       (0xa546c,0xa5480),(0xa5414,0xa5420))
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
        assert 0<=saved['position']<=len(self.PLAN)+len(self.tail())
        assert len(saved['transactions'])==saved['position']

    def tail(self):
        return sum((self.saved.get(key,[])for key in ('extra_writes','irq_enable_transactions','mailbox_initial_write','irq_observation_transactions','continuation_transactions')),[])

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
            j=i-len(self.PLAN);extra=self.tail()
            if j>=len(extra):raise KeyError('finite ASC transaction input exhausted')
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
        if i<len(self.PLAN):value=self.saved['reads'][i//2]
        else:
            event=self.tail()[i-len(self.PLAN)]
            value=event['read32']
        data=value.to_bytes(4,'little')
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

    def admit_irq_enable(self,value,base,physical):
        assert type(value)is int and 0<=value<1<<32
        assert self.saved['position']==len(self.PLAN)+37
        assert len(self.saved.get('extra_writes',[]))==37 and not self.saved.get('irq_enable_transactions')
        common=dict(VA=base+0x1018,PA=physical+0x1018,width=4,MAIR=0)
        self.saved['irq_enable_transactions']=[dict(common,operation='r',pc=0x97acc,read32=value),
                                               dict(common,operation='w',pc=0x97ae8)]
        return copy.deepcopy(self.saved['irq_enable_transactions'])

    def admit_mailbox_initial_write(self,request):
        assert self.saved['position']==49 and not self.saved.get('mailbox_initial_write')
        assert(request['pc'],request['VA'],request['PA'],request['width'],request['MAIR'],request['operation'])==(
            0xa56e4,0x2e0004100,0x501604100,4,0,'w')
        self.saved['mailbox_initial_write']=[copy.deepcopy(request)]
        return copy.deepcopy(self.saved['mailbox_initial_write'])

    def admit_irq_observation(self,value,request):
        assert type(value)is int and 0<=value<1<<32
        assert self.saved['position']==len(self.PLAN)+len(self.tail())
        assert(request['pc'],request['operation'],request['width'],request['MAIR'])==(0x97acc,'r',4,0)
        offset=request['VA']-0x2e0000000
        assert 0<=offset<0x4000 and request['PA']==0x501600000+offset
        read=dict(request,read32=value);write=dict(request,pc=0x97ae8,operation='w')
        self.saved.setdefault('continuation_transactions',[]).extend((read,write))
        return copy.deepcopy([read,write])

    def admit_mailbox_continuation_write(self,request):
        assert self.saved['position']==len(self.PLAN)+len(self.tail())
        assert(request['pc'],request['operation'],request['width'],request['MAIR'])==(0xa56e4,'w',4,0)
        offset=request['VA']-0x2e0000000
        assert 0x4000<=offset<0x10000 and offset%0x4000==0x100
        assert request['PA']==0x501600000+offset
        self.saved.setdefault('continuation_transactions',[]).append(copy.deepcopy(request))
        return [copy.deepcopy(request)]


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,oldarch,frame,_=prior.restore_checkpoint(payload,artifact_root,directory,stage,port_factory=FiniteASC)
    source=pool.read(directory/'source.json');arch=Architecture(source['words']);arch.restore(oldarch.state())
    arch.bus=bus;bus.arch=arch
    native=pool.load_abi(artifact_root).Native(bus,arch,frame,directory/'map-0/map.so')
    return saved,bus,arch,frame,native


def admit_cold_file_data(args,source,bus,arch,frame):
    tuning=args.cold_tunables
    assert args.resume and not(args.cold_power_word and tuning)
    assert(frame.pc,frame.error,frame.detail)==((0x97284,1,0xecddc)if tuning else(0x96c64,1,0xecdb0))
    assert not(args.accept_irq_programming or args.accept_mailbox_write)
    assert args.frequency is None and args.irq_read32 is None and args.irq_enable_read32 is None
    requested=int(frame.detail);raw=args.payload.read_bytes();image=pool.macho(raw)
    assert image['uuid']==boot.UUID
    section=next(s for s in pool.image_sections(raw)if s['name']==('_rtk_tunables'if tuning else'_rtk_power'))
    start=int(section['address'],16);length=int(section['size'],16)
    assert start<=requested<requested+4<=start+length
    address,width=(start,length)if tuning else(requested,4)
    position=32;relocations=None;flags=None;commands=[]
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,position);commands.append(command)
        assert command not in(0xb,0x22,0x80000022,0x80000034)
        if command==0x19:
            for j in range(struct.unpack_from('<I',raw,position+64)[0]):
                offset=position+72+j*80
                if struct.unpack_from('<Q',raw,offset+32)[0]==int(section['address'],16):
                    relocations=struct.unpack_from('<II',raw,offset+56)
                    flags=struct.unpack_from('<I',raw,offset+64)[0]
        position+=size
    assert relocations==(0,0)and flags&255==0
    assert 0<=section['fileoff']<=section['fileoff']+length<=len(raw)
    instruction=next(boot.Cs(boot.CS_ARCH_ARM64,0).disasm(bus.code[frame.pc],frame.pc))
    if tuning:
        assert instruction.mnemonic=='ldr'and instruction.op_str.startswith('w')
        operands=instruction.op_str.split('[',1)[1].rstrip(']').split(',')
        assert len(operands)==2 and operands[0].strip().startswith('x')and int(operands[1].strip().lstrip('#'),0)==4
        assert frame.x[int(operands[0].strip()[1:])]+4==requested
    else:assert(instruction.mnemonic,instruction.op_str)==('ldr','w8, #0xecdb0')
    before=arch.state();bus.pc=frame.pc;pa=bus.translate(address,'r')
    assert bus.device_io.request(address,4,'r')is None
    assert bus.device_io.request(address+width-1,1,'r')is None
    assert address//0x4000==(address+width-1)//0x4000,'whole input must share one actual16KiB Normal leaf'
    assert bus.translate(address+width-1,'r')==pa+width-1 and pa==bus.data_delta+address
    assert not any(pa+j in bus.bytes for j in range(width)),'a same-Bus runtime writer owns this range'
    data=pool.read_va(raw,image['segments'],address,width)
    record=dict(hypothesis='the actual untouched cold file-backed declaration permits the saved read without inventing runtime or bootloader patch state',
        native_observation=False,source='explicit CLI '+('--cold-tunables; whole target _rtk_tunables S_REGULAR unpatched file declaration'if tuning else'--cold-power-word; target _rtk_power initial word'),
        pc=hex(frame.pc),requested_VA=hex(requested),VA=hex(address),PA=hex(pa),size=width,data=data.hex(),
        fileoff=hex(section['fileoff']+address-int(section['address'],16)),section=section,
        relocations=list(relocations),section_flags=hex(flags),MachO_commands=[hex(v)for v in commands],
        prior_same_Bus_RAM_bytes=0,runtime_counter_writers=[]if tuning else['0x93440','0x94330'],
        bootloader_patch_state='explicit unpatched file profile; native patched state remains unknown',
        input_frame=pool.frame_json(frame),ordinary_RAM_inputs_added=0)
    path=args.output/('cold-tunables-admission.json.gz'if tuning else'cold-power-word-admission.json.gz');assert not path.exists()
    bus.initialized_data=bus.initialized_data+((pa,pa+width),)
    assert arch.state()==before and bus.physical(pa,width)==data
    source['peripheral_cold_tunables'if tuning else'peripheral_cold_power_word']=record;source['file_data_ranges']=bus.initialized_data
    pool.write(path,snapshot(bus,arch,frame,admission=record))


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
    if(args.resume and(args.accept_irq_programming or args.accept_mailbox_write or args.cold_power_word or args.cold_tunables or args.frequency is not None or args.irq_enable_read32 is not None or args.irq_read32 is not None)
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
            args.accept_irq_programming and frame.pc==0x97b0c and frame.error==1)or(
            args.irq_enable_read32 is not None and(frame.pc,frame.error,frame.detail)==(0x97acc,1,0x2e0001018))or(
            args.accept_mailbox_write and frame.pc==0xa56e4 and frame.error==1)or(
            args.irq_read32 is not None and frame.pc==0x97acc and frame.error==1)or(
            args.cold_power_word and(frame.pc,frame.error,frame.detail)==(0x96c64,1,0xecdb0))or(
            args.cold_tunables and(frame.pc,frame.error,frame.detail)==(0x97284,1,0xecddc))
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=p.read((args.output if args.resume else args.parent)/'source.json')
    if args.cold_power_word or args.cold_tunables:admit_cold_file_data(args,source,bus,arch,frame)
    if args.irq_read32 is not None:
        assert args.resume and frame.pc==0x97acc and frame.error==1
        assert args.frequency is None and args.irq_enable_read32 is None and not(args.accept_irq_programming or args.accept_mailbox_write)
        assert frame.x[0]==0xd9f70 and frame.x[10]==0x2e0000000
        bus.pc=frame.pc;request=bus.device_io.request(frame.x[10]+frame.x[11],4,'r')
        assert request['VA']==frame.detail
        before_position=bus.device_io.port.state()['position']
        plan=bus.device_io.port.admit_irq_observation(args.irq_read32,request)
        admission=dict(hypothesis='one independently declared IRQ Device read and its actual mask-write sink let the saved caller continue without replaying earlier registration',
            native_observation=False,source='explicit CLI --irq-read32 at the saved actual97acc request',
            input_frame=p.frame_json(frame),transactions=plan,initial_position=before_position,
            readback_inferred_from_previous_reads_or_writes=False,ordinary_RAM_inputs_added=0)
        path=args.output/('irq-read-'+str(before_position)+'-'+hex(request['PA'])[2:]+'.json')
        assert not path.exists(),'retain the previous observation admission'
        p.write(path,admission);source.setdefault('peripheral_irq_observations',[]).append(admission)
    if args.accept_mailbox_write:
        assert args.resume and frame.pc==0xa56e4 and frame.error==1
        assert args.frequency is None and args.irq_enable_read32 is None and not args.accept_irq_programming
        bus.pc=frame.pc;request=bus.device_io.request(frame.x[9]+frame.x[10],4,'w')
        assert request['VA']==frame.detail
        before_position=bus.device_io.port.state()['position']
        first=before_position==49
        if first:
            assert frame.x[19]==0xda380
            plan=bus.device_io.port.admit_mailbox_initial_write(request)
        else:plan=bus.device_io.port.admit_mailbox_continuation_write(request)
        admission=dict(hypothesis='accepting the actual mailbox mask write lets its same-reset initializer continue through real IRQ registrations',
            native_observation=False,source='explicit CLI --accept-mailbox-write at actuala56e4',
            input_frame=p.frame_json(frame),writes=plan,value32=frame.x[8]&0xffffffff,
            Device_read_inputs_added=0,ordinary_RAM_inputs_added=0)
        path=args.output/('mailbox-write-admission.json'if first else'mailbox-write-'+str(before_position)+'-'+hex(request['PA'])[2:]+'.json')
        assert not path.exists(),'retain the previous admission'
        p.write(path,admission)
        if first:source['peripheral_mailbox_write_acceptance']=admission
        else:source.setdefault('peripheral_mailbox_writes',[]).append(admission)
    if args.irq_enable_read32 is not None:
        assert args.resume and(frame.pc,frame.error,frame.detail)==(0x97acc,1,0x2e0001018)
        assert args.frequency is None and not args.accept_irq_programming
        assert frame.x[4]==0 and frame.x[9]==2 and frame.x[11]==0x1018
        base=int(frame.x[10]);bus.pc=frame.pc
        request=bus.device_io.request(base+0x1018,4,'r')
        assert request is not None and request['MAIR']==0 and request['PA']==0x501601018
        plan=bus.device_io.port.admit_irq_enable(args.irq_enable_read32,base,request['PA']-0x1018)
        admission=dict(hypothesis='an independently declared Device read lets the actual IRQ enable complete and its timer caller continue toward first-thread creation',
            native_observation=False,source='explicit CLI --irq-enable-read32 at actual97acc',
            input_frame=p.frame_json(frame),transactions=plan,
            readback_inferred_from_previous_writes=False,ordinary_RAM_inputs_added=0)
        assert not(args.output/'irq-enable-admission.json').exists(),'retain the previous admission'
        p.write(args.output/'irq-enable-admission.json',admission)
        source['peripheral_irq_enable_observation']=admission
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
    mode='tunables'if args.cold_tunables else'power-word'if args.cold_power_word else'irq-observation'if args.irq_read32 is not None else'mailbox-write'if args.accept_mailbox_write else'irq-enable'if args.irq_enable_read32 is not None else'frequency'if args.frequency is not None else'irq-writes'if args.accept_irq_programming else'code'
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
    p.add_argument('--irq-enable-read32',type=lambda s:int(s,0),help='independent non-native Device read at actual97acc; no default or inference from prior writes')
    p.add_argument('--irq-read32',type=lambda s:int(s,0),help='one independent software IRQ read at the exact saved97acc request; never reused for a later read')
    p.add_argument('--accept-mailbox-write',action='store_true',help='explicit single write sink for the actuala56e4 mailbox mask store; supplies no reads')
    p.add_argument('--cold-power-word',action='store_true',help='admit only the actual untouched file-backed ECDB0 word at96c64, preserving the prior strict Frame')
    p.add_argument('--cold-tunables',action='store_true',help='explicit untouched, unpatched target _rtk_tunables file section at the actual97284 missing read; excludes native patched state')
    p.add_argument('--resume',action='store_true')
    run(p.parse_args())
