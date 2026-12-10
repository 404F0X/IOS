"""Consume target-produced T8132 config and bind its notify address to raw DT.

This independent caller-entry ABI reuses the config's own Bus. A finite
receiver stores its explicit driver link and endpoint destination only.
It is not a completed H11ANEIn constructor or device MMIO transaction.
"""
import argparse
import ast
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

SENDER=Path(__file__).resolve().parents[1]/'ane_sender'
sys.path.insert(0,str(SENDER))
B=0xfffffe0000000000
ENTRY,END=B+0x8f05a40,B+0x8f05b84
RECEIVER,STACK,ENDPOINT,STRIDE=0x6c000000,0x6c020000,1,0x48


def device_resources(path):
    source=SENDER.parent/'sptm_startup_memory/device_tree.py'
    function=next(n for n in ast.parse(source.read_text()).body
        if isinstance(n,ast.FunctionDef) and n.name=='project_template')
    namespace={'struct':struct}
    exec(compile(ast.Module(body=[function],type_ignores=[]),str(source),'exec'),namespace)
    _,_,nodes=namespace['project_template'](path.read_bytes())
    props=nodes['/device-tree/arm-io/ane']
    if props['compatible']!=b'ane,t8132exclave\0':raise ValueError('wrong target ANE')
    ranges=nodes['/device-tree/arm-io']['ranges']
    if len(ranges)%24 or len(props['reg'])%16:raise ValueError('unsupported DT range tuple')
    buses=[struct.unpack_from('<QQQ',ranges,n) for n in range(0,len(ranges),24)]
    resources=[]
    for n in range(0,len(props['reg']),16):
        child,size=struct.unpack_from('<QQ',props['reg'],n)
        choices=[r for r in buses if r[0]<=child and child+size<=r[0]+r[2]]
        if len(choices)!=1:raise ValueError('ambiguous or absent arm-io range')
        address,parent,span=choices[0]
        resources.append(dict(index=n//16,child=hex(child),size=hex(size),
            physical=hex(parent+child-address),range_child=hex(address),
            range_parent=hex(parent),range_size=hex(span)))
    return dict(node='/device-tree/arm-io/ane',compatible=props['compatible'].rstrip(b'\0').decode(),
        ane_type=int.from_bytes(props['ane-type'],'little'),resources=resources,
        source='unmodified 21G101 j717ap archive DT; address translation, not live MMIO state')


def prepare(kernel,payload,artifact_root,source_checkpoint,config_checkpoint,map_directory):
    from program_variant import prepare as prepare_config
    saved,bus,abi,arch,maps,driver=prepare_config(kernel,payload,artifact_root,source_checkpoint,map_directory)
    config=json.loads(config_checkpoint.read_text())
    reference=Path(config['source_checkpoint'])
    if config.get('source_reference_kind')=='checkpoint-relative':reference=config_checkpoint.parent/reference
    if reference.resolve()!=source_checkpoint.resolve() or config['driver']!=hex(driver):
        raise ValueError('configuration/source identity mismatch')
    if config['configuration_complete'] or config['consumer_resumed']:
        raise ValueError('expected the retained paused configuration boundary')
    for row in config['ram_overlay']:bus.put(int(row['address'],16),bytes.fromhex(row['data']))
    return saved,config,bus,abi,arch,maps,driver


def run(kernel,payload,artifact_root,source_checkpoint,config_checkpoint,device_tree,base_map,output):
    from capstone import Cs,CS_ARCH_ARM64
    from initializer_got import loader
    from initializer_registry_discover import original
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from program_variant import original_check
    from program_variant_build import build
    raw,_,ap,_,_=loader(kernel,artifact_root)
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
        for i in Cs(CS_ARCH_ARM64,0).disasm(original(raw,ap,ENTRY,END-ENTRY),ENTRY)]
    if len(words)!=81:raise ValueError('incomplete notification selection source')
    output.mkdir(parents=True,exist_ok=True)
    source=output/'source.json'
    resources=device_resources(device_tree)
    source.write_text(json.dumps(dict(words=words,DT=resources),indent=2)+'\n')
    build(payload,artifact_root,base_map,source,output/'map',windows=[(ENTRY,END)])
    saved,config,bus,abi,arch,maps,driver=prepare(kernel,payload,artifact_root,
        source_checkpoint,config_checkpoint,output/'map')
    before_abi=dict(bus.bytes)
    def value(a,n):return int.from_bytes(bytes(bus.bytes[a+k]for k in range(n)),'little')
    if (value(driver+0xe118,4),value(driver+0x15c,4))!=(0xc0,resources['ane_type']):
        raise ValueError('target-produced T8132 configuration required')
    destination=RECEIVER+ENDPOINT*STRIDE+0x1b8
    additions=[(RECEIVER+0x220,driver.to_bytes(8,'little')),
               (destination,b'\xcc'*8),(STACK,b'\xcc'*0x1000)]
    for a,data in additions:
        if any(a+n in bus.bytes for n in range(len(data))):raise ValueError('component storage overlap')
        bus.put(a,data)
    frame=abi.Frame();frame.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xa5,C.sizeof(frame.q))
    frame.pc,frame.sp=ENTRY,STACK+0xf00
    frame.x[19],frame.x[8],frame.x[25],frame.x[26]=RECEIVER,ENDPOINT,STRIDE,0xe118
    initial,memory=frame_json(frame),dict(bus.bytes)
    bus.accesses=[]
    result=run_maps(bus,arch,frame,abi,maps,boundary=END)
    if frame.error or frame.pc!=END:raise AssertionError(result)
    final,expected,accesses=frame_json(frame),dict(bus.bytes),list(bus.accesses)
    oracle=original_check(bus,arch,initial,memory,final,expected,accesses)
    oracle['architecture']='no PAuth/system-register operations in this new selection; retained AP LAB context unchanged'
    address=value(destination,8)
    containing=[r for r in resources['resources'] if int(r['physical'],16)<=address
        and address+8<=int(r['physical'],16)+int(r['size'],16)]
    if len(containing)!=1 or containing[0]['index']!=0:
        raise AssertionError('notification is outside the target ANE main resource')
    libpath=output/'readable.so'
    subprocess.run(['gcc','-std=c11','-shared','-fPIC','-O2',str(Path(__file__).with_suffix('.c')),
        '-o',str(libpath)],check=True)
    library=C.CDLL(str(libpath))
    RD=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint,C.POINTER(C.c_uint64))
    WR=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint,C.c_uint64)
    class IO(C.Structure):_fields_=[('context',C.c_void_p),('read',RD),('write',WR)]
    c_memory=dict(memory);rows=[]
    def read(ctx,pc,a,n,out):
        data=bytes(c_memory[a+k]for k in range(n));out[0]=int.from_bytes(data,'little')
        rows.append(('r',pc,a,n,data.hex()));return 1
    def write(ctx,pc,a,n,v):
        data=v.to_bytes(n,'little');c_memory.update({a+k:b for k,b in enumerate(data)})
        rows.append(('w',pc,a,n,data.hex()));return 1
    callbacks=IO(None,RD(read),WR(write))
    library.notify_t8132.argtypes=[C.POINTER(IO)]+[C.c_uint64]*4
    assert library.notify_t8132(C.byref(callbacks),RECEIVER,ENDPOINT,STRIDE,0xe118)==1
    assert c_memory==expected and rows==accesses
    # Compact overlay is relative to the complete retained source+config state.
    overlay=[]
    for a in sorted(expected):
        if before_abi.get(a)==expected[a]:continue
        if overlay and a==int(overlay[-1]['address'],16)+len(overlay[-1]['data'])//2:
            overlay[-1]['data']+=bytes([expected[a]]).hex()
        else:overlay.append(dict(address=hex(a),data=bytes([expected[a]]).hex()))
    checkpoint=dict(frame=final,ram_overlay=overlay,
        source_checkpoint=os.path.relpath(source_checkpoint,output),
        config_checkpoint=os.path.relpath(config_checkpoint,output),reference_kind='checkpoint-relative',
        paused_DMA_frame=config['paused_DMA_frame'],paused_configuration_frame=config['frame'],
        receiver_contract='explicit IPC_initEndPoint selection-entry receiver/driver link and writable endpoint field',
        receiver_constructor_completed=False,endpoint_activated=False,MMIO_write_executed=False)
    with gzip.open(output/'checkpoint.json.gz','wt',encoding='utf-8')as f:json.dump(checkpoint,f)
    report=dict(status='PASS',oracle=oracle,readable_C_full_RAM_and_ordered_reads_writes=True,
        DT=resources,notification_address=hex(address),ANE_resource=containing[0],
        offset_in_resource=hex(address-int(containing[0]['physical'],16)),accesses=accesses,
        full_initializer_returned=False,MMIO_write_executed=False,
        source_config_contract=config['bootarg_contract'])
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','oracle','notification_address','offset_in_resource')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','payload','artifact-root','source-checkpoint','config-checkpoint','device-tree','base-map','output'):
        p.add_argument('--'+name,type=Path,required=True)
    run(**vars(p.parse_args()))
