"""Resume the real typed allocation on the ANE Bus after DT selection.

The source config is still a staged function-suffix ABI. This continuation
retains that contract and the paused DMA Frame; it supplies no heap or zone.
"""
import argparse
import json
import os
from pathlib import Path

from initializer_got_runtime import run_maps, load_frame
from initializer_registry_thread import frame_json
from program_variant import B, prepare, original_check

ENTRY, END = B+0x85ED560, B+0x85ED578


def run(kernel,payload,artifact_root,source_checkpoint,config_checkpoint,
        allocator_map,output):
    from capstone import Cs, CS_ARCH_ARM64
    from initializer_got import loader, macho
    from initializer_registry_discover import original
    from program_variant_build import build
    raw,outer,_,_,_=loader(kernel,artifact_root)
    entry=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    parsed=macho(raw,entry['file_offset'])
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
           for i in Cs(CS_ARCH_ARM64,0).disasm(original(raw,parsed,ENTRY,END-ENTRY),ENTRY)]
    assert len(words)==6 and words[-1][2:] == ['b','#0xfffffe0008026c54']
    output.mkdir(parents=True,exist_ok=True)
    discovery=output/'discovery.json'
    discovery.write_text(json.dumps(dict(entry=hex(ENTRY),end=hex(END),words=words),indent=2)+'\n')
    build(payload,artifact_root,artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77',
          discovery,output/'map',windows=[(ENTRY,END)])
    saved,bus,abi,arch,maps,driver=prepare(kernel,payload,artifact_root,source_checkpoint,output/'map')
    config=json.loads(config_checkpoint.read_text())
    assert config['configuration_complete'] is False and config['consumer_resumed'] is False
    assert config['frame']['pc']==hex(ENTRY) and config['driver']==hex(driver)
    reference=Path(config['source_checkpoint'])
    if config.get('source_reference_kind')=='checkpoint-relative':
        reference=config_checkpoint.parent/reference
    if reference.resolve()!=source_checkpoint.resolve():
        raise ValueError('config and source checkpoint reference differ')
    for region in config['ram_overlay']:
        bus.put(int(region['address'],16),bytes.fromhex(region['data']))
    receipt=json.loads((allocator_map/'source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    # This is the already accepted target instruction map, not its VM RAM.
    if B+0x8026C54 not in code:
        raise ValueError('existing target kalloc entry missing from map')
    for function in receipt['functions']:
        for address,word,mnemonic,operands in function['words']:
            if mnemonic in ('pacibsp','autibsp','retab','pacia','autia','blraa','braa'):
                arch.format_sites[int(address,16)]=(int.from_bytes(bytes.fromhex(word),'little'),mnemonic)
    # Each dispatch map retains its own membership; the fetch view is a union.
    bus.code={**bus.code,**code}
    maps.append((allocator_map,code))
    frame=load_frame(abi,config)
    before,memory=frame_json(frame),dict(bus.bytes)
    result=run_maps(bus,arch,frame,abi,maps)
    accesses=list(bus.accesses)
    after=frame_json(frame)
    oracle=original_check(bus,arch,before,memory,after,dict(bus.bytes),accesses)
    # First required type metadata is deliberately absent until its startup
    # producer is connected. Do not read its cold-image flags as live state.
    assert frame.error==1 and frame.pc==B+0x8026C88 and frame.detail==B+0x7C2F008
    assert frame.x[19]==0x1F1004 and frame.x[20]==0x60
    assert bus.bytes[0x220244]==bus.bytes[0x220245]==0
    extra=[]
    for address in sorted(bus.bytes):
        if memory.get(address)!=bus.bytes[address]:
            if extra and address==int(extra[-1]['address'],16)+len(extra[-1]['data'])//2:
                extra[-1]['data']+=bytes([bus.bytes[address]]).hex()
            else:extra.append(dict(address=hex(address),data=bytes([bus.bytes[address]]).hex()))
    report=dict(status='PASS',entry=hex(ENTRY),next_pc=hex(frame.pc),missing_type_flags=hex(frame.detail),
        public_source='xnu-10063.141.1/iokit/Kernel/IOLib.cpp:IOMallocTypeVarImpl',
        request=dict(tagged_view=hex(int(before['x'][0],16)|1),size=0x60,flags=0x1F1004,site=0),
        configuration_complete=False,consumer_resumed=False,oracle=oracle,result=result)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'checkpoint.json').write_text(json.dumps(dict(
        source_checkpoint=os.path.relpath(config_checkpoint,output),
        original_source=os.path.relpath(source_checkpoint,output),source_reference_kind='checkpoint-relative',
        frame=after,ram_overlay=extra,
        paused_DMA_frame=config['paused_DMA_frame'],contract=config['bootarg_contract'],
        configuration_complete=False,consumer_resumed=False),indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','payload','artifact-root','source-checkpoint','config-checkpoint','allocator-map','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    run(**vars(parser.parse_args()))
