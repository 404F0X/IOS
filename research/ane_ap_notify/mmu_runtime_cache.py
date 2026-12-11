"""Continue actual cache-geometry initialization with named CPU inputs."""
from __future__ import annotations
import argparse,inspect,types
from pathlib import Path
import mmu_runtime_data as prior
from mmu_runtime_bss import snapshot

boot,pool=prior.boot,prior.pool
EXTRA=((0x94ac4,0x94bac),(0x958d0,0x95974),(0xa5754,0xa575c))


class Architecture(prior.prior.prior.Architecture):
    """CCSIDR is banked by the CSSELR written by original instructions."""
    def operation(self,pc,word,a,b):
        expected,mnemonic,operands=self.sites[pc]
        if mnemonic=='mrs' and operands.endswith(', ccsidr_el1'):
            assert expected==word
            selector=self.values.get('csselr_el1')
            banks=self.inputs.get('ccsidr_banks',{})
            if selector is None or str(selector)not in banks:
                raise KeyError(('explicit CCSIDR bank missing',selector,hex(pc)))
            value=banks[str(selector)]
            self.events.append(dict(pc=hex(pc),word=hex(word),mnemonic=mnemonic,
                operands=operands,selector=selector,value=hex(value),
                source='explicit non-native CPU cache profile'))
            return value
        return super().operation(pc,word,a,b)


def build(args):
    original=inspect.getsource
    def source(function):
        text=original(function)
        if function is pool.builder.build:
            marker="            if instruction.mnemonic == 'prfm':"
            assert marker in text
            text=text.replace(marker,"""            if instruction.mnemonic == 'dup' and '.2s, w' in op:
                d=int(op.split('.')[0][1:]);r=int(op.rsplit('w',1)[1])
                body=f'uint32_t lane=(uint32_t)s->x[{r}];memcpy(s->q[{d}],&lane,4);memcpy(s->q[{d}]+4,&lane,4);memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic == 'movi' and '.2s, #' in op and op.count(',')==1:
                d=int(op.split('.')[0][1:]);v=int(op.split('#')[1],0)
                body=f'uint32_t lane={v}U;memcpy(s->q[{d}],&lane,4);memcpy(s->q[{d}]+4,&lane,4);memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic in ('ushl','add') and op.count('.2s')==3:
                d,l,r=[int(p.strip()[1:].split('.')[0])for p in op.split(',')]
                expression='int shift=(int8_t)right;out=(shift>=32||shift<=-32)?0:shift<0?left>>(-shift):left<<shift;' if instruction.mnemonic=='ushl' else 'out=left+right;'
                body=f'for(unsigned j=0;j<2;j++){{uint32_t left,right,out;memcpy(&left,s->q[{l}]+j*4,4);memcpy(&right,s->q[{r}]+j*4,4);'+expression+f'memcpy(s->q[{d}]+j*4,&out,4);}}memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic == 'and' and op.startswith('v') and op.count('.8b')==3:
                registers=[int(p.strip()[1:].split('.')[0])for p in op.split(',')]
                d,l,r=registers
                body=f'for(unsigned j=0;j<8;j++)s->q[{d}][j]=s->q[{l}][j]&s->q[{r}][j];memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic == 'shl' and op.count('.2s')==2:
                destination,left,immediate=op.split(',')
                d=int(destination.strip()[1:].split('.')[0]);l=int(left.strip()[1:].split('.')[0]);shift=int(immediate.strip()[1:],0)
                assert 0<=shift<32
                body=f'for(unsigned j=0;j<2;j++){{uint32_t lane,out;memcpy(&lane,s->q[{l}]+j*4,4);out=lane<<{shift};memcpy(s->q[{d}]+j*4,&out,4);}}memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic == 'cmlt' and op.count('.2s')==2 and op.split(',')[-1].strip()=='#0':
                destination,left,_=op.split(',');d=int(destination.strip()[1:].split('.')[0]);l=int(left.strip()[1:].split('.')[0])
                body=f'for(unsigned j=0;j<2;j++){{uint32_t lane,out;memcpy(&lane,s->q[{l}]+j*4,4);out=(lane>>31)?UINT32_MAX:0;memcpy(s->q[{d}]+j*4,&out,4);}}memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic == 'bsl' and op.count('.8b')==3:
                d,l,r=[int(p.strip()[1:].split('.')[0])for p in op.split(',')]
                body=f'for(unsigned j=0;j<8;j++){{uint8_t mask=s->q[{d}][j],left=s->q[{l}][j],right=s->q[{r}][j];s->q[{d}][j]=(mask&left)|((uint8_t)~mask&right);}}memset(s->q[{d}]+8,0,8);break;'
            elif instruction.mnemonic == 'prfm':""")
        return text
    inspect.getsource=source
    try:
        return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)
    finally:inspect.getsource=original


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,oldarch,frame,_=prior.restore_checkpoint(payload,artifact_root,directory,stage)
    source=pool.read(directory/'source.json')
    arch=Architecture(source['words']);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch
    abi=pool.load_abi(artifact_root)
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map-0/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'actual-cache-CCSIDR-missing.json.gz').exists(),'target exists; use saved checker'
    if not 0<=args.clidr_el1<1<<32:raise ValueError('CLIDR must fit the target low32 decoder')
    banks={}
    for spec in args.ccsidr:
        selector,value=(int(p,0)for p in spec.split('=',1))
        if not 0<=selector<6 or not 0<=value<1<<64 or str(selector)in banks:
            raise ValueError('unique selector0..5 and uint64 CCSIDR required')
        banks[str(selector)]=value
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual CLIDR/SIMD and banked CCSIDR instructions produce the cache geometry table on the reset machine',
        expected='first stop requires CCSIDR selected by real CSSELR; explicitly supplied banks complete geometry and stop on unknown CTR',
        non_native_inputs=dict(clidr_el1=hex(args.clidr_el1),ccsidr_banks={k:hex(v)for k,v in banks.items()}),
        parent_guest_replay=0,no_cache_values_inferred_from_M4_identity=True))
    parent,bus,oldarch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x94ac0,3,0xd539003a)
    binding,directory=build(args);code,words,raw,image=binding
    assert all(code[a]==w for a,w in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.inputs['clidr_el1']=args.clidr_el1
    arch.bus=bus;bus.arch=arch;bus.code=code
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    source=pool.read(args.parent/'source.json');source.update(words=words,
        same_machine_parent=str(args.parent.resolve()),
        native_unknown_checkpoint=str((args.parent/'checkpoint.json.gz').resolve()),
        added_code_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        cache_structure=dict(base='0xd9d68',size='0x5c',data_descriptors='base+1c, stride16, count3',instruction_descriptor='base+4c'),
        cache_profile=dict(native=False,clidr_el1=hex(args.clidr_el1),ccsidr_banks={k:hex(v)for k,v in banks.items()}),
        decoder_constants=pool.read_va(raw,image['segments'],0xb4120,24).hex())
    pool.write(args.output/'source.json',source)
    pool.write(args.output/'native-CLIDR-boundary.json.gz',parent)
    def stage(name):
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
        before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
        bus.accesses=[];frame.error=frame.detail=0
        result=engine.run(None)
        target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
            result=result,accesses=list(bus.accesses))
        pool.write(args.output/(name+'.json.gz'),target)
        pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,last_stage=name))
        return target
    stage('actual-cache-CCSIDR-missing')
    assert(frame.pc,frame.error)==(0x95904,3)
    arch.inputs['ccsidr_banks']=banks
    stage('actual-cache-geometry-CTR-boundary')
    print(dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-data'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-cache')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--clidr-el1',type=lambda v:int(v,0),required=True)
    p.add_argument('--ccsidr',action='append',required=True,help='explicit selector=value, e.g.0=0xfe01a; never inferred')
    run(p.parse_args())
