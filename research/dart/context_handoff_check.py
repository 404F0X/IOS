"""New DART GENTER/config-value handoff cases; never import another Bus RAM."""
import argparse
import json
from pathlib import Path
import struct

from context_handoff import B,S,segment_read,decode
from target_driver import view,macho,save
from target_driver_check import STACK
from target_registers_check import RegisterMethods
from community import OriginalSource

GENTER=B+0xa8c8cdc
CTX=0x78000000
KCHILD=0x78002000
HEAP=0x79000000
ROOT_META=0x78003000
REG=0x7a000000
CPU=0x7b000000
FEATURE=0x7b002000
THREAD=0x7b004000
FP=STACK+0xfe00


class HandoffMethods(RegisterMethods):
    def __init__(self,kernel,sptm=None):
        super().__init__(kernel,sptm)
        raw,parsed,identity,_=view(kernel,'com.apple.kernel')
        for a,z in ((B+0xa8c8cc4,B+0xa8c8cf8),(B+0x7fc5358,B+0x7fc5398),
                    (B+0x816de10,B+0x816de40),(B+0x816db80,B+0x816dbec)):
            data,origin=segment_read(raw,parsed,a,z-a)
            self.add_words(a,data,identity['id'],origin)
        raw,parsed,identity,_=view(kernel,'com.apple.driver.AppleT8110DART')
        for a,z in ((B+0x964c034,B+0x964c0c0),(B+0x964c948,B+0x964c960)):
            data,origin=segment_read(raw,parsed,a,z-a)
            self.add_words(a,data,identity['id'],origin)
        raw=self.sptm.read_bytes();parsed=macho(raw)
        for a,z in ((S+0x602cc,S+0x602d0),(S+0x832b8,S+0x83320),(S+0x85e0c,S+0x85f7c),
                    (S+0x85a34,S+0x85a84),(S+0x85764,S+0x85788),
                    (S+0x7c190,S+0x7c4b8),(S+0x8efc8,S+0x8f1d8)):
            data,origin=segment_read(raw,parsed,a,z-a)
            self.add_words(a,data,'existing target SPTM new handoff path',origin)
        data,origin=segment_read(raw,parsed,S+0x8f1b8,32)
        self.supply(S+0x8f1b8,data,origin='original SPTM immutable class jump offsets')
        data,origin=segment_read(raw,parsed,S+0x58ab8,0xa0)
        self.supply(S+0x58ab8,data,origin='original static class3 fixups; not live PAC pointers')

    def add_words(self,a,data,member,origin):
        rows=decode(data,a)
        self.supply(a,data,origin='original segment backing '+member)
        for pc,word,mnemonic,op in rows:self.code[int(pc,16)]=[word,mnemonic,op]
        self.sources.append(dict(member=member,entry=hex(a),end=hex(a+len(data)),
                                 origin=origin,words=rows))

    def _instruction(self,uc,pc,size,arg):
        if pc==GENTER:
            assert self.code[pc][0]=='20142000'
            self.trace.append([hex(pc),*self.code[pc]])
            self._stop('missing_GXF_destination_world',word='0x00201420',
                selector=hex(uc.reg_read(self.regs[16])),transition_committed=False,
                needs=['same-CPU GXF_ENTER_EL1/GXF_CONFIG',
                       'SPTM destination SP/ASPSR/VBAR exception bank',
                       'shared MMU_EL20 TTBR/SPRR permission view',
                       'same-domain executable mapping and native PAC context'])
            return
        return super()._instruction(uc,pc,size,arg)

    @classmethod
    def restore(cls,kernel,state):
        obj=cls(kernel,state['sptm_image'])
        for b in state['memory']:obj.supply(int(b['address'],16),bytes.fromhex(b['data']),origin=b['origin'])
        for register,value in zip(obj.regs,state['frame']['x']):obj.uc.reg_write(register,int(value,16))
        for key,register in (('sp',obj.SP),('pc',obj.PC),('nzcv',obj.NZCV)):
            obj.uc.reg_write(register,int(state['frame'][key],16))
        obj.stop_pcs={int(p,16)for p in state['stop_pcs']}
        obj.calls=[int(x,16)for x in state.get('calls',[])]
        obj.arch=state.get('arch',{})
        return obj


def check(kernel,sptm,source_root,prior_registers,prior_driver,dt_binding,output):
    output.mkdir(parents=True,exist_ok=True)
    save(output/'execution-experiment.json',dict(
        hypothesis='request9 is an instance ERROR-status mask operation; bit3 comes from independent native boot range producers, with private flags/child/root published before hardware register stores',
        expected='real GENTER stop; original full private allocator; same aperture creates matching bit3; root PA value handoff produces root/TCR/TTBR without copying flags',
        reject='simulate GENTER success, import another Bus RAM, inject flags9 or a prepublished private child'))
    original=OriginalSource(source_root)
    binding=json.loads(dt_binding.read_text())
    # Only scalar inputs cross this API. No old checkpoint memory is restored.
    prior=json.loads((prior_registers/'protected-request-frame.json').read_text())
    args=[int(x,16)for x in prior['frame']['x']]
    prior_runs=json.loads((prior_driver/'execution.json').read_text())
    roots=[e for r in prior_runs for e in r['events']if e.get('kind')=='write' and e.get('pc')==hex(B+0x816dd08)]
    assert roots,'accepted original root publication required'
    root_pte=int(roots[0]['value'],16)
    root_pa=((root_pte>>10)&((1<<28)-1))<<14
    provenance=dict(kind='explicit_scalar_value_handoff',RAM_imported=False,
        request_frame_source=str(prior_registers/'protected-request-frame.json'),
        source_root_store=dict(source=str(prior_driver/'execution.json'),pc=hex(B+0x816dd08),value=hex(root_pte)),
        root_PA=hex(root_pa),archived_DT_aperture_source=str(dt_binding))
    save(output/'input-provenance.json',provenance)
    m=HandoffMethods(kernel,sptm);runs=[];cases=[]
    def record(name,r,condition=True):
        if not condition:save(output/'failed-new-case.json',dict(name=name,result=r))
        assert condition,name
        r['name']=name;runs.append(r);cases.append(dict(name=name,status='PASS'))
    # Execute newly bound segment-backed code from the accepted request values.
    r=m.invoke(B+0xa8c8cc4,registers={n:v for n,v in enumerate(args)})
    record('original gateway reaches real missing TPIDR input',r,
        r['pending']['kind']=='missing_arch_input' and r['pending']['pc']==hex(B+0x7fc5368))
    save(output/'native-wrapper-TPIDR-frame.json',m.snapshot())
    m.arch['tpidr_el1']=[THREAD,'explicit new software AP thread ABI']
    m.u32(THREAD+0x1a8,0,origin='explicit software preemption counter ABI')
    r=m.resume()
    record('original helper publishes preemption count before GXF status read',r,
        r['pending']['pc']==hex(B+0x7fc537c) and m.value(THREAD+0x1a8,4)==1)
    m.arch['s3_6_c15_c8_0']=[0,'explicit software nonguarded XNU EL1 source-world ABI']
    r=m.resume()
    record('original wrapper stops at actual GENTER with unchanged request values',r,
        r['pending']['kind']=='missing_GXF_destination_world' and
        r['final_frame']['x'][:3]==[hex(v)for v in args[:3]] and
        int(r['final_frame']['x'][16],16)==0x300000009)
    save(output/'native-GENTER-frame.json',m.snapshot())
    # Explicit decoder method ABI: there is no world switch or native return.
    m.arch['s3_6_c15_c11_1']=[CPU,'explicit software SPTM decoder CPU ABI']
    m.supply(CPU+0x418,b'\0'*8,origin='explicit software decoder class storage')
    r=m.invoke(S+0x8efc8,(args[16],),stop_pcs=(S+0x602cc,))
    raw_slot=m.value(S+0x58ab8+9*8)
    record('original class3 request9 decoder selects its actual raw callback slot',r,
        r['status']=='component_boundary' and int(r['final_frame']['x'][0],16)==raw_slot
        and m.value(CPU+0x418)==6)
    save(output/'decoder-handoff-frame.json',m.snapshot())
    r=m.invoke(S+0x7c190,args[:3])
    record('native request9 callback retains missing live instance registry',r,
        r['pending']['kind']=='missing_bytes' and r['pending']['pc']==hex(S+0x7c1b4))
    save(output/'native-instance-registry-frame.json',m.snapshot())
    # New private context and archived DT parsed-value boundary. Flags and
    # association destinations start as explicit software backing, not outputs.
    m.supply(CTX,b'\0'*0x1000,origin='explicit new software private IOMMU context ABI')
    m.u32(CTX+0xa20,binding['sid_count'],origin='archived DT sid-count scalar ABI')
    m.u32(CTX+0xa2c,sum(i['kind']=='DART' for i in binding['instances']),
          origin='archived DT DART-only instance count scalar ABI; DAPF excluded')
    m.u32(FP-0xdc,8,origin='explicit successful parsed vm-base property length ABI')
    m.u64(FP-0xd8,ROOT_META,origin='explicit parsed vm-base value CPU VA ABI')
    m.u64(ROOT_META,int(binding['vm_base'],16),origin='archived DT vm-base bytes')
    r=m.invoke(S+0x832c0,registers={19:CTX,20:int(binding['vm_size'],16),22:1<<36,29:FP},stop_pcs=(S+0x83320,))
    start,end=m.value(CTX+0xa14,4),m.value(CTX+0xa10,4)
    record('original parsed-aperture validation produces private page limits',r,
        r['status']=='component_boundary' and start==1<<26 and end==1<<28)
    r=m.invoke(S+0x85e0c,(CTX,0,0))
    record('complete allocator prefix stops at real missing heap cursor',r,
        r['pending']['kind']=='missing_bytes' and r['pending']['pc']==hex(S+0x85e80))
    save(output/'native-private-heap-frame.json',m.snapshot())
    # Restore our own retained Bus and explicitly supply this software arena.
    m=HandoffMethods.restore(kernel,json.loads(json.dumps(m.snapshot())))
    m.u64(S+0xa53e0,HEAP,origin='explicit software SPTM heap CPU VA ABI')
    m.u64(S+0xa53e8,0x20,origin='explicit software SPTM heap remaining cursor ABI')
    m.supply(HEAP,b'\0'*0x1000,origin='explicit zeroed software heap inventory; native allocator not supplied')
    r=m.resume();child=m.value(CTX+0x168)
    record('full original private allocator publishes child bitmap and computed flags',r,
        r['status']=='returned' and child==HEAP+0x20 and m.value(child+0x18,4)==9
        and m.value(child)==0 and m.value(CTX+0x968)==1 and m.value(S+0xa53e8)==0x40)
    save(output/'private-child-produced-frame.json',m.snapshot())
    # Original kernel per-SID metadata ABI consumes the same computed limits.
    m.supply(KCHILD,b'\0'*0x40,origin='explicit new kernel child backing ABI')
    r=m.invoke(B+0x816de10,registers={0:KCHILD,25:start,26:end},stop_pcs=(B+0x816de3c,))
    record('independent kernel producer computes matching bit3 from same limits',r,
        r['status']=='component_boundary' and m.value(KCHILD+0x14,4)==8
        and m.value(KCHILD+8,4)==end and m.value(KCHILD+12,4)==start)
    # The DT property override writer recomputes the private bit from its end.
    m.u64(ROOT_META,root_pa,origin='accepted original kernel root-PTE store decoded to PA; scalar handoff')
    m.supply(ROOT_META+0x10,b'\xcc'*8,origin='explicit software backing-record publication destination')
    m.u64(CTX+0xa18,1<<42,origin='explicit software private PA ceiling ABI')
    r=m.invoke(S+0x85764,registers={28:CTX+0x168},stop_pcs=(S+0x85788,))
    record('actual per-SID override computes private FOUR_LEVELS from produced end',r,
        r['status']=='component_boundary' and m.value(child+0x18,4)==9)
    # Original post-backing descriptor publication and root field production.
    r=m.invoke(S+0x85a34,registers={0:0,8:1,19:CTX,25:ROOT_META,26:0,28:CTX+0x168},stop_pcs=(S+0x85a80,))
    record('original private backing publisher produces root PTE from accepted PA value',r,
        r['status']=='component_boundary' and m.value(child)==root_pte and m.value(child+8)==ROOT_META)
    # Existing original consumer now receives newly produced flags/root on this
    # same Bus. No prior RAM/register-success result is imported.
    m.u64(ROOT_META+0x40,REG,origin='explicit software MMIO CPU VA slot ABI')
    m.u32(FP-0x5c,0,origin='explicit original register method write-branch ABI')
    m.supply(REG+0x1000,b'\xcc'*4,origin='explicit software register destination; no read/completion value')
    m.supply(REG+0x1400,b'\xcc'*4,origin='explicit software register destination; no read/completion value')
    m.u64(CPU+0xdf8,FEATURE,origin='explicit software CPU feature pointer ABI')
    m.u64(FEATURE+0x18,0,origin='explicit CPU feature bit36=0 ABI; not device completion')
    r=m.invoke(S+0x7e06c,registers={0:ROOT_META+0x40,10:child,19:CTX,20:0,21:0,26:CTX+0xa2c,29:FP},stop_pcs=(S+0x7e150,))
    ttbr=int(original.hw.R_TTBR(ADDR=root_pa>>14,VALID=1))
    record('same-Bus produced private flags and root feed actual TCR and TTBR stores',r,
        r['status']=='component_boundary' and m.value(REG+0x1000,4)==9 and m.value(REG+0x1400,4)==ttbr)
    # Real request9 post-registry method ABI reaches ERROR at offset0x100.
    record_ptr=ROOT_META+0x80
    m.u64(record_ptr+0x10,CTX,origin='explicit resolved-instance registry-return ABI')
    m.u64(CTX+8,REG,origin='explicit software instance0 MMIO CPU mapping ABI')
    m.supply(CTX+0xa44,b'\x01\x02',origin='explicit software revision0x201 ABI')
    r=m.invoke(S+0x7c1d0,registers={0:record_ptr,19:0,20:4,21:args[0]})
    record('request9 post-registry ABI stops at actual instance ERROR register',r,
        r['pending']['kind']=='missing_bytes' and r['pending']['pc']==hex(S+0x7c20c)
        and r['pending']['address']==hex(REG+0x100) and m.value(child+0x18,4)==9)
    save(output/'request9-error-register-frame.json',m.snapshot())
    save(output/'source-words.json',m.sources)
    save(output/'execution.json',runs)
    save(output/'cases.json',cases)
    save(output/'final-frame.json',m.snapshot())
    stores=[dict(run=r['name'],**e)for r in runs for e in r['events']if e['kind']=='write']
    save(output/'store-sequence.json',stores)
    report=dict(status='PASS',new_cases=len(cases),old_cases_executed=0,
        target_words_visited=sum(len(r['words'])for r in runs),store_events=len(stores),
        root_PA=hex(root_pa),private_child=hex(child),kernel_flags=hex(m.value(KCHILD+0x14,4)),
        private_flags=hex(m.value(child+0x18,4)),TCR=hex(m.value(REG+0x1000,4)),TTBR=hex(m.value(REG+0x1400,4)),
        flags_source='same archived aperture end-page threshold, independently produced; not request9 flags copy',
        native_Bus_writes=0,other_Bus_RAM_imported=False,GENTER_committed=False,
        unresolved=['native GXF destination exception/SP/MMU/PAC banks','live SPTM instance registry and heap/backing initialization','request9 live ERROR register+0x100'])
    save(output/'checks.json',report);print(json.dumps(report))


def count_projection(kernel,sptm,dt_binding,output):
    """Correct only the DT instance-count ABI on our saved new-path fixture."""
    binding=json.loads(dt_binding.read_text())
    count=sum(i['kind']=='DART' for i in binding['instances'])
    m=HandoffMethods.restore(kernel,json.loads((output/'final-frame.json').read_text()))
    previous=m.value(CTX+0xa2c,4)
    m.u32(CTX+0xa2c,count,origin='archived DT DART-only instance count scalar ABI; DAPF excluded')
    child=m.value(CTX+0x168)
    r=m.invoke(S+0x7e06c,registers={0:ROOT_META+0x40,10:child,19:CTX,20:0,21:0,26:CTX+0xa2c,29:FP},stop_pcs=(S+0x7e150,))
    assert r['status']=='component_boundary' and m.value(REG+0x1000,4)==9 and m.value(REG+0x1400,4)==0x900001
    request=m.invoke(S+0x7c1d0,registers={0:ROOT_META+0x80,19:0,20:4,21:7})
    assert request['pending']['kind']=='missing_bytes' and request['pending']['pc']==hex(S+0x7c20c)
    save(output/'instance-count-execution.json',[r,request])
    save(output/'instance-count-final-frame.json',m.snapshot())
    report=dict(status='PASS',new_cases=2,prior_cases_executed=0,previous_software_count=previous,
        DART_instances=count,DAPF_instances=sum(i['kind']=='DAPF' for i in binding['instances']),
        target_words_visited=len(r['words'])+len(request['words']),
        store_events=sum(e['kind']=='write' for case in (r,request)for e in case['events']),
        TCR=hex(m.value(REG+0x1000,4)),TTBR=hex(m.value(REG+0x1400,4)),
        GENTER_committed=False,native_Bus_writes=0)
    save(output/'instance-count-checks.json',report);print(json.dumps(report))


def ap_metadata(kernel,sptm,dt_binding,output):
    """Run new AP parsed-property -> descriptor -> kernel flag dataflow only."""
    save(output/'ap-metadata-experiment.json',dict(
        hypothesis='the AP driver independently derives per-SID end/start metadata from the same archived vm-base/vm-size that the SPTM initializer consumes',
        expected='original driver stores produce descriptor+20/+24; original kernel metadata loads feed actual child+14 bit3 writer, agreeing with private flags without copying them',
        boundary='explicit parsed-property and finite native component ABI; no IORegistry PAC success or world transition'))
    binding=json.loads(dt_binding.read_text())
    m=HandoffMethods.restore(kernel,json.loads((output/'instance-count-final-frame.json').read_text()))
    driver,descriptor,metadata=0x7c000000,0x7c002000,0x7c004000
    for a,n,origin in ((driver,0x1000,'explicit new AP driver object backing ABI'),
                       (descriptor,0x40,'explicit per-SID parsed descriptor backing ABI'),
                       (metadata,0x928,'explicit kernel metadata object backing ABI')):
        m.supply(a,b'\0'*n,origin=origin)
    m.u64(ROOT_META+0x100,int(binding['vm_base'],16),origin='archived DT parsed vm-base value bytes')
    m.u64(STACK+0xff00+0x80,int(binding['vm_size'],16),origin='archived DT parsed vm-size value ABI')
    runs=[]
    r=m.invoke(B+0x964c034,registers={0:ROOT_META+0x100,19:driver},stop_pcs=(B+0x964c0bc,))
    assert r['status']=='component_boundary'
    assert m.value(driver+0x9b4,4)==m.value(CTX+0xa14,4)
    assert m.value(driver+0x9b8,4)+m.value(driver+0x9b4,4)==m.value(CTX+0xa10,4)
    runs.append(dict(name='AP original parsed vm-base/vm-size validation produces page range',**r))
    r=m.invoke(B+0x964c948,registers={19:driver,24:descriptor},stop_pcs=(B+0x964c95c,))
    assert r['status']=='component_boundary'
    assert m.value(descriptor+0x20,4)==m.value(CTX+0xa10,4)
    assert m.value(descriptor+0x24,4)==m.value(CTX+0xa14,4)
    runs.append(dict(name='AP original writer publishes per-SID end/start descriptor fields',**r))
    # The descriptor pointer is an explicit metadata-array ABI field, not a
    # claim that the whole native metadata allocator/constructor has run.
    m.u64(metadata+0x98,descriptor,origin='explicit original metadata descriptor-array ABI')
    m.u32(driver+0xa28,binding['sid_count'],origin='explicit native context SID bound from archived DT')
    r=m.invoke(B+0x816db80,registers={5:metadata,24:0,28:driver},stop_pcs=(B+0x816dbec,))
    assert r['status']=='component_boundary'
    end,start=[int(r['final_frame']['x'][n],16)for n in (26,25)]
    assert end==m.value(descriptor+0x20,4) and start==m.value(descriptor+0x24,4)
    runs.append(dict(name='original kernel metadata consumer loads actual produced per-SID limits',**r))
    r=m.invoke(B+0x816de10,registers={0:KCHILD,25:start,26:end},stop_pcs=(B+0x816de3c,))
    child=m.value(CTX+0x168)
    assert r['status']=='component_boundary'
    assert ((m.value(KCHILD+0x14,4)^m.value(child+0x18,4))&8)==0
    runs.append(dict(name='original kernel bit3 writer consumes AP-produced metadata values',**r))
    save(output/'ap-metadata-execution.json',runs)
    save(output/'ap-metadata-final-frame.json',m.snapshot())
    stores=[dict(run=r['name'],**e)for r in runs for e in r['events']if e['kind']=='write']
    save(output/'ap-metadata-stores.json',stores)
    save(output/'ap-metadata-source-words.json',m.sources)
    report=dict(status='PASS',new_cases=4,prior_cases_executed=0,
        target_words_visited=sum(len(r['words'])for r in runs),store_events=len(stores),
        start_page=hex(start),end_page=hex(end),
        kernel_flags=hex(m.value(KCHILD+0x14,4)),private_flags=hex(m.value(child+0x18,4)),
        root_PTE=hex(m.value(child)),retained_TCR=hex(m.value(REG+0x1000,4)),retained_TTBR=hex(m.value(REG+0x1400,4)),
        link='both original producers consume equivalent archived aperture values; no kernel-to-SPTM flags copy or GENTER transition',
        GENTER_committed=False,native_Bus_writes=0)
    save(output/'ap-metadata-checks.json',report);print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','sptm','source-root','prior-registers','prior-driver','dt-binding','output'):
        p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--phase',choices=('main','instance-count','ap-metadata'),default='main')
    args=vars(p.parse_args());phase=args.pop('phase')
    if phase=='main':check(**args)
    elif phase=='instance-count':count_projection(args['kernel'],args['sptm'],args['dt_binding'],args['output'])
    else:ap_metadata(args['kernel'],args['sptm'],args['dt_binding'],args['output'])
