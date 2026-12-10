"""Resume only the saved formatter tail using its actual static initializer."""
import argparse
import json
from pathlib import Path
from initializer_format_discover import POLICY
from initializer_got_runtime import prepare,run_maps,load_frame,worker
from initializer_check import InitializerArchitecture


def prepare_format(kernel,payload,artifact_root,source_checkpoint,map_directory):
    saved,bus,abi,arch,maps,fixups=prepare(kernel,payload,artifact_root,source_checkpoint,map_directory)
    kernel_parsed,kernel_image=bus.views[1]
    sec=next(s for s in kernel_parsed['sections'] if s['va']<=POLICY<POLICY+4<=s['va']+s['size'])
    assert sec['name']=='__common' and sec['zero_fill']
    original_read=bus.read
    bus.static_initializer_reads=[]
    def read(address,width):
        if POLICY<=address and address+width<=POLICY+4 and not all(address+k in bus.bytes for k in range(width)):
            value=kernel_image.read(address,width)
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.static_initializer_reads.append(dict(pc=hex(bus.pc),address=hex(address),width=width,
                value=value.hex(),symbol='_doprnt_truncates',producer='target Mach-O S_ZEROFILL / C static initializer'))
            return value
        return original_read(address,width)
    bus.read=read
    return saved,bus,abi,arch,maps,fixups


def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,output):
    saved,bus,abi,arch,maps,fixups=prepare_format(kernel,payload,artifact_root,source_checkpoint,map_directory)
    frame=load_frame(abi,saved)
    assert frame.pc==0xFFFFFE0008036508
    result=run_maps(bus,arch,frame,abi,maps)
    assert frame.pc==0xFFFFFE0008EB1388 and frame.error==1
    assert bus.failed_beat==(0xFFFFFE000ABA4208,8)
    buffer=0x7C2E70
    text=bytes(bus.bytes[buffer+k] for k in range(13))
    assert text==b'/arm-io/ane0\0' and frame.x[0]==12
    cp=worker.checkpoint(frame,InitializerArchitecture(),bus)
    cp['architecture']=arch.report()
    cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),native_stop=result,
        formatter_static_initializer=dict(symbol='_doprnt_truncates',address=hex(POLICY),image_storage='S_ZEROFILL',value=0),
        snprintf_returned=True,snprintf_count=12,snprintf_output=text.hex(),
        full_initializer_returned=False,mode_publication_reached=False)
    output.mkdir(parents=True,exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,loader_reads=bus.loader_reads,
        static_initializer_reads=bus.static_initializer_reads,pauth=arch.events,result=result),indent=2)+'\n')
    report=dict(entry=saved['frame']['pc'],final_pc=hex(frame.pc),missing_address='0xfffffe000aba4208',missing_width=8,
        policy_symbol='_doprnt_truncates',policy_source='version-matched C FALSE and target S_ZEROFILL via existing loader',
        snprintf_returned=True,snprintf_count=int(frame.x[0]),output=text[:-1].decode(),
        x21=hex(frame.x[21]),x22=hex(frame.x[22]),x23=hex(frame.x[23]),root_slot=hex(frame.x[26]),
        mode_publication_reached=False,full_initializer_returned=False,original_ap_frame_resumed=False,
        new_map_words=0,new_ISA_semantics=0)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    resume(**vars(p.parse_args()))
