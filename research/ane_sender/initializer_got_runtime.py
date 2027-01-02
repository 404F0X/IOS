"""Private same-Frame GOT/guard/formatter continuation, no IOKit result fixture."""
import argparse
import json
from pathlib import Path
import sys

from initializer_got import loader,GOTMemory,macho,RejectImagePAC
from ap_pauth import APInstructionPAuth,lab_profile,qarma,authenticate48
from initializer_check import InitializerArchitecture
from check_accounting import load_frame
import check as worker


class FormatterPAuth(APInstructionPAuth):
    """Additional LAB sites only inside the reused three formatting functions."""
    def __init__(self,provider,bus,sites,**kwargs):
        super().__init__(provider,bus,**kwargs);self.format_sites=sites

    def operation(self,pc,word,pointer,modifier):
        if pc not in self.format_sites:return super().operation(pc,word,pointer,modifier)
        expected,operation=self.format_sites[pc]
        if word!=expected or self.bus.code.get(pc)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_BOUND_FORMATTER_TARGET_WORD')
        key_name='APIB' if operation in ('pacibsp','retab') else 'APIA'
        c,k=self._context(pc,key_name)
        args=dict(algorithm=c['algorithm'],version=c['version'])
        if operation in ('pacibsp','pacia'):
            value=qarma.sign_canonical48(pointer,modifier,k['lo'],k['hi'],**args)
        else:
            value,matched=authenticate48(pointer,modifier,k['lo'],k['hi'],**args)
            if not matched:self._stop(pc,'FORMATTER_LAB_AUTHENTICATION_FAILURE')
        self.events.append(dict(pc=hex(pc),word=hex(word),operation=operation,
            pointer=hex(pointer),modifier=hex(modifier),result=hex(value),key_name=key_name,
            key_scope=k['scope'],software_LAB=True,key_material_logged=False))
        return value


def prepare(kernel,payload,artifact_root,source_checkpoint,map_directory):
    saved=json.loads(source_checkpoint.read_text())
    assert saved['architecture'].get('software_LAB') is True
    assert saved['architecture']['profile']==lab_profile()['label']
    raw,outer,ap,image,fixups=loader(kernel,artifact_root)
    ke=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    kernel_image=type(image)(raw,ke['file_offset'],fixups,RejectImagePAC())
    bus=GOTMemory(payload.read_bytes(),ap,image,((macho(raw,ke['file_offset']),kernel_image),))
    for r in saved['ram']:bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    abi=worker.handler_adapter.load_abi(artifact_root)
    paths=(map_directory,Path('runs/xnu-panic-init'),artifact_root/'reconstruction/firmware-runtime/kalloc-zone-format-r181')
    code={};sites={};maps=[]
    selected={0xFFFFFE0008497994,0xFFFFFE0008036178,0xFFFFFE00084979F8}
    for path in paths:
        rec=json.loads((path/'source-receipt.json').read_text())
        own={int(w[0],16):bytes.fromhex(w[1]) for f in rec['functions'] for w in f['words']}
        for a,b in own.items():
            if a in code:assert code[a]==b
        code.update(own);maps.append((path,own))
        for f in rec['functions']:
            if int(f['entry'],16) not in selected:continue
            for a,b,m,op in f['words']:
                if m in ('pacibsp','retab','pacia','blraa'):
                    sites[int(a,16)]=(int.from_bytes(bytes.fromhex(b),'little'),m)
    bus.code=code
    arch=FormatterPAuth(InitializerArchitecture(),bus,sites,config=lab_profile())
    return saved,bus,abi,arch,maps,fixups


def run_maps(bus,arch,frame,abi,maps,boundary=None):
    allcode=dict(bus.code);engines=[]
    for path,code in maps:engines.append((code,abi.Native(bus,arch,frame,path/'map.so')))
    bus.code=allcode;visits=[]
    for _ in range(100):
        chosen=next((engine for code,engine in engines if frame.pc in code),None)
        if chosen is None:return dict(stop='unmapped-function-entry',pc=hex(frame.pc),visits=visits)
        begin=int(frame.pc);stop=chosen.run(boundary)
        visits.append(dict(entry=hex(begin),exit=hex(frame.pc),error=int(frame.error),stop=stop))
        if not stop or frame.error!=2:return dict(stop=stop,pc=hex(frame.pc),visits=visits)
    raise RuntimeError('unexpected map handoff budget')


def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,output,lab_random=None):
    saved,bus,abi,arch,maps,fixups=prepare(kernel,payload,artifact_root,source_checkpoint,map_directory)
    frame=load_frame(abi,saved)
    if frame.pc!=0xFFFFFE0008EB133C:
        assert lab_random is None
        final=run_maps(bus,arch,frame,abi,maps)
        cp=worker.checkpoint(frame,InitializerArchitecture(),bus)
        cp['architecture']=arch.report()
        cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),native_stop=final)
        output.mkdir(parents=True,exist_ok=True)
        (output/'lab-checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,loader_reads=bus.loader_reads,pauth=arch.events,final=final),indent=2)+'\n')
        report=dict(entry=saved['frame']['pc'],final_pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),
            failed_beat=[hex(bus.failed_beat[0]),bus.failed_beat[1]],x21=hex(frame.x[21]),x22=hex(frame.x[22]),x23=hex(frame.x[23]),
            full_initializer_returned=False,mode_publication_reached=False,original_ap_frame_resumed=False)
        (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
        return
    assert frame.pc==0xFFFFFE0008EB133C
    strict=run_maps(bus,arch,frame,abi,maps)
    guard=fixups[0xFFFFFE0007C26E40]['target']
    assert frame.error==1 and frame.pc==0xFFFFFE0008EB1340 and bus.failed_beat==(guard,8)
    output.mkdir(parents=True,exist_ok=True)
    def save(name,result):
        cp=worker.checkpoint(frame,InitializerArchitecture(),bus)
        cp['architecture']=arch.report()
        published=all(guard+k in bus.bytes for k in range(8))
        cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),native_stop=result,
            guard_address=hex(guard),LAB_early_random=None if not published or lab_random is None else hex(lab_random),
            explicit_LAB_guard_published=published,
            full_initializer_returned=False,mode_publication_reached=False)
        (output/(name+'-checkpoint.json')).write_text(json.dumps(cp,indent=2)+'\n')
        return cp
    save('strict-guard',strict)
    producer=None
    if lab_random is not None:
        # Explicit LAB early_random return ABI, not a host guard field value.
        assert 0<=lab_random<1<<64
        assert all(guard+k not in bus.bytes for k in range(8))
        bus.put(guard,b'\xCC'*8)
        helper=abi.Frame();helper.pc=0xFFFFFE000814FE28;helper.x[0]=lab_random;helper.sp=frame.sp
        producer=run_maps(bus,arch,helper,abi,maps,boundary=0xFFFFFE000814FE38)
        assert not helper.error and helper.pc==0xFFFFFE000814FE38
        producer['frame']=dict(x=[hex(v) for v in helper.x],sp=hex(helper.sp),pc=hex(helper.pc))
        final=run_maps(bus,arch,frame,abi,maps)
        cp=save('lab',final)
    else:final=strict;cp=json.loads((output/'strict-guard-checkpoint.json').read_text())
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,loader_reads=bus.loader_reads,
        pauth=arch.events,producer=producer,strict=strict,final=final),indent=2)+'\n')
    report=dict(entry='0xfffffe0008eb133c',strict_stop='0xfffffe0008eb1340',guard=hex(guard),
        LAB_early_random=None if lab_random is None else hex(lab_random),
        produced_guard=None if lab_random is None else hex(int.from_bytes(bytes(bus.bytes[guard+k] for k in range(8)),'little')),
        final_pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),
        failed_beat=[hex(bus.failed_beat[0]),bus.failed_beat[1]],
        x21=hex(frame.x[21]),x22=hex(frame.x[22]),x23=hex(frame.x[23]),
        mode_publication_reached=False,original_ap_frame_resumed=False,
        loader_fixup=fixups[0xFFFFFE0007C26E40],full_initializer_returned=False)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--lab-random',type=lambda v:int(v,0))
    resume(**vars(p.parse_args()))
