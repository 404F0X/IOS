"""Produce AP boot-thread context and the early SMR domain on the saved Bus.

This dependency prelude uses the target cold-image CPU0/startup-phase inputs,
as in xnu_bootstrap. It is not an execution of all preceding boot callbacks.
No RTKit thread state is used by the AP architecture provider.
"""
import argparse
import ctypes as C
from dataclasses import dataclass,field
import json
from pathlib import Path
from initializer_registry import prepare_registry
from initializer_got_runtime import run_maps,load_frame,worker
from initializer_check import InitializerArchitecture
from initializer_registry_thread_discover import B,CPU,THREAD,TEMPLATE,SMR,SMR_INIT,STARTUP_ARG


@dataclass
class APThreadArchitecture(InitializerArchitecture):
    registers:dict=field(default_factory=dict)
    publications:list=field(default_factory=list)

    def operation(self,pc,word,a,b):
        row=dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b))
        self.requests.append(row)
        writes={B+0x7FC5A44:(0xD518D080,'tpidr_el1'),
                B+0x7FC5A54:(0xD51BD042,'tpidr_el0'),
                B+0x7FC5A5C:(0xD51BD061,'tpidrro_el0')}
        reads={B+0x85C08EC:0xD538D088,B+0x8730A04:0xD538D088}
        if pc in writes and word==writes[pc][0]:
            name=writes[pc][1];self.registers[name]=a
            self.publications.append(dict(row,register=name,value=hex(a)))
            return 0
        if reads.get(pc)==word:
            if 'tpidr_el1' not in self.registers:raise KeyError('NEED_TARGET_AP_TPIDR_EL1_PUBLICATION')
            return self.registers['tpidr_el1']
        if (pc,word)==(B+0x85C091C,0xD5033BBF):
            # Ordered, single-CPU functional RAM execution; no cache/MMIO model.
            self.publications.append(dict(row,operation='DMB ISH',model='ordered single-CPU RAM'))
            return 0
        raise KeyError(('NEED_EXPLICIT_AP_THREAD_ARCHITECTURE',hex(pc),hex(word)))


def frame_json(f):
    return dict(x=[hex(v) for v in f.x],pc=hex(f.pc),sp=hex(f.sp),nzcv=hex(f.nzcv),q=bytes(f.q).hex())


def prepare_thread(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory):
    saved,bus,abi,arch,maps,fx=prepare_registry(kernel,payload,artifact_root,source_checkpoint,map_directory)
    arch.provider=APThreadArchitecture()
    roots=(registry_map_directory,Path(__file__).resolve().parents[1]/'xnu_bootstrap',
        artifact_root/'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1')
    for path in roots:
        rec=json.loads((path/'source-receipt.json').read_text())
        code={int(w[0],16):bytes.fromhex(w[1]) for f in rec['functions'] for w in f['words']}
        for a,b in code.items():
            if a in bus.code:assert bus.code[a]==b
        bus.code.update(code);maps.append((path,code))
    for path,code in maps:
        for f in json.loads((path/'source-receipt.json').read_text())['functions']:
            if int(f['entry'],16)!=SMR_INIT:continue
            for a,b,m,op in f['words']:
                if m in ('pacibsp','retab'):arch.format_sites[int(a,16)]=(int.from_bytes(bytes.fromhex(b),'little'),m)
    if 'registry_thread' in saved['initializer']:
        previous=saved['architecture']['ap_thread']
        arch.provider.registers={k:int(v,16) for k,v in previous['registers'].items()}
        arch.provider.publications=previous['publications'];arch.provider.requests=previous['requests']
        arch.events=saved['architecture']['events']
        return saved,bus,abi,arch,maps,fx,saved['initializer']['registry_thread']['explicit_inputs'],0x7D7F00
    parsed,image=bus.views[1]
    # Actual storage bytes and unauthenticated chained relocations. These are
    # initial object storage, never completed thread/SMR field values.
    publication=fx[B+0xAB2C7F0]['target'];assert not fx[B+0xAB2C7F0]['auth']
    ranges=((CPU,0x430,'BootCpuData static storage'),(THREAD,0x578,'boot thread destination storage'),
        (TEMPLATE,0x578,'actual thread template, later copied by target memcpy'),
        (B+0xAB2C7F0,8,'actual unauthenticated boot-thread pointer relocation'),
        (publication,8,'target boot-thread publication slot'),
        (SMR,64,'SMR_DEFINE_FLAGS(system) static initializer'),
        (B+0x7A92E04,4,'startup_phase initial image: before first TUNABLES callback'),
        (B+0x7A78DB8,4,'accepted CPU0 cold-boot input from master_cpu image'),
        (B+0x700E7F0,16,'cpu_data_init constant'),
        (STARTUP_ARG,8,'actual first SMR startup entry argument relocation'))
    inputs=[]
    for a,n,why in ranges:
        assert all(a+k not in bus.bytes for k in range(n)),(hex(a),n)
        value=image.read(a,n);bus.put(a,value)
        inputs.append(dict(address=hex(a),size=n,source=why,image_bytes=value.hex(),
            sections=[dict(name=s['name'],segment=s['segment'],zero_fill=s['zero_fill']) for s in parsed['sections'] if s['va']<=a<a+n<=s['va']+s['size']]))
    stack,size,top=0x7D0000,0x8000,0x7D7F00
    assert all(stack+k not in bus.bytes for k in range(size));bus.put(stack,b'\xCC'*size)
    inputs.append(dict(address=hex(stack),size=size,source='explicit independent boot-dependency producer LAB stack',initial='CC'))
    return saved,bus,abi,arch,maps,fx,inputs,top


def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory,output,prefix_trace=None):
    saved,bus,abi,arch,maps,fx,inputs,top=prepare_thread(kernel,payload,artifact_root,source_checkpoint,map_directory,registry_map_directory)
    assert saved['frame']['pc']==hex(B+0x85C08EC)
    consumer=load_frame(abi,saved)
    helper=abi.Frame();helper.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(helper.q),0xA5,C.sizeof(helper.q));helper.sp=top;helper.x[30]=0x7FFF0000
    continuing='registry_thread' in saved['initializer']
    stages=list(saved['initializer']['registry_thread']['stages']) if continuing else []
    if prefix_trace is not None:
        prefix=json.loads(prefix_trace.read_text());bus.accesses=prefix['accesses'];bus.events=prefix['events']
    def run_step(label,f,entry=None,end=None):
        if entry is not None:f.pc=entry
        before=frame_json(f);start=len(bus.accesses)
        result=run_maps(bus,arch,f,abi,maps,boundary=end)
        stages.append(dict(label=label,initial_frame=before,final_frame=frame_json(f),result=result,
            access_begin=start,access_end=len(bus.accesses)))
        return result
    if not continuing:
        run_step('reused inline cpu_data_init',helper,B+0x814F730,B+0x814F818)
        assert not helper.error and helper.pc==B+0x814F818
        helper.x[8]=int.from_bytes(bus.read(B+0x7A78DB8,4),'little')
        run_step('reused actual CPU address/number publication',helper,B+0x814F998,B+0x814F9A4)
        assert not helper.error and helper.x[23]==CPU
        run_step('reused thread template -> boot thread -> machine_set_current_thread',helper,B+0x814F9FC,B+0x814FA50)
        assert not helper.error and arch.provider.registers['tpidr_el1']==THREAD
        helper.x[0]=int.from_bytes(bus.read(STARTUP_ARG,8),'little');helper.x[30]=0x7FFF0000
        run_step('complete first early __smr_domain_init callback ABI',helper,SMR_INIT,0x7FFF0000)
        assert not helper.error and helper.pc==0x7FFF0000
        assert int.from_bytes(bus.read(SMR+16,8),'little')==SMR+32
    result=run_step('saved symbol-pool SMR consumer continuation',consumer)
    output.mkdir(parents=True,exist_ok=True)
    interim=worker.checkpoint(consumer,arch.provider,bus)
    interim['architecture']=dict(arch.report(),ap_thread=dict(registers={k:hex(v) for k,v in arch.provider.registers.items()},
        publications=arch.provider.publications,requests=arch.provider.requests))
    interim['initializer']=dict(saved['initializer'],registry_thread=dict(explicit_inputs=inputs,stages=stages))
    (output/'continuation-checkpoint.json').write_text(json.dumps(interim,indent=2)+'\n')
    (output/'continuation-trace.json').write_text(json.dumps(dict(accesses=bus.accesses,events=bus.events,pauth=arch.events,stages=stages),indent=2)+'\n')
    # A missing runtime pool hash state remains a genuine dependency. The SMR
    # critical section is intentionally still entered in this checkpoint.
    assert consumer.pc==B+0x85C0920 and consumer.error==1,(hex(consumer.pc),consumer.error,hex(consumer.detail),result)
    assert bus.failed_beat==(B+0xABF7888,8)
    assert int.from_bytes(bus.read(THREAD+0x1A8,4),'little')==1
    assert int.from_bytes(bus.read(SMR+32,8),'little')==2
    cp=worker.checkpoint(consumer,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=dict(registers={k:hex(v) for k,v in arch.provider.registers.items()},
        publications=arch.provider.publications,requests=arch.provider.requests))
    cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),
        registry_thread=dict(explicit_inputs=inputs,stages=stages,boot_thread=hex(THREAD),cpu=hex(CPU),
            early_smr_callback_returned=True,late_smr_allocation_callback_executed=False,
            cold_dependency_prelude=True,all_prior_boot_callbacks_executed=False,
            gIODTPlane_published=False,consumer_resumed=False))
    output.mkdir(parents=True,exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,events=bus.events,pauth=arch.events,
        architecture=cp['architecture']['ap_thread'],stages=stages),indent=2)+'\n')
    report=dict(entry=saved['frame']['pc'],stop_pc=hex(consumer.pc),error=int(consumer.error),
        missing_address=hex(B+0xABF7888),missing_width=8,next_dependency='OSSymbolPool::_hash runtime initialization',
        ap_thread=hex(THREAD),cpu=hex(CPU),cpu_number=int.from_bytes(bus.read(CPU,2),'little',signed=True),
        preemption_count=1,smr_domain=hex(SMR),smr_pcpu=hex(SMR+32),smr_c_rd_seq=2,
        complete_function=hex(SMR_INIT),early_smr_callback_returned=True,
        gIODTPlane_published=False,ap_initializer_consumer_pc=saved['initializer']['consumer_frame']['pc'],
        new_map_words=54,new_ISA_semantics=1,mode_publication_reached=False,
        explicit_context='cold CPU0/image phase0 dependency prelude; existing explicit LAB IA/IB/guard',
        late_smr_allocation_callback_executed=False)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','registry-map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--prefix-trace',type=Path,help='saved earlier native fragment; appended as evidence, not executed')
    resume(**vars(p.parse_args()))
