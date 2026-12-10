"""Actual PE/DT publication and topology entry on the retained ANE Bus.

The enclosing PE invocation and the VM/allocator invocations stay suspended.
Topology is an explicit component entry sharing their persistent Bus, not a
pretend return from a missing SPTM service or a replacement max_cpu_id value.
"""
import argparse
import ctypes as C
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from initializer_registry_vm import prepare, read_checkpoint
from initializer_got_runtime import run_maps, worker, load_frame
from initializer_registry_thread import frame_json

B=0xfffffe0000000000
PE=B+0x8702e2c
PE_DT_READY=B+0x8702f60
TOPOLOGY=B+0x815b764
PE_STATE=B+0x7ad54c8
TOPO_INFO=B+0x7a65238
STACK,STACK_SIZE=0x6e000000,0x10000
BOOTARGS,DT,RETURN=0x6e020000,0x6e100000,0x7fff2000


def project_dt(raw):
    """m1n1 ADT parse/build length convention; retain all property contents."""
    blob=bytearray(raw);changes=[]
    def node(offset):
        count,children=struct.unpack_from('<II',blob,offset);offset+=8
        for _ in range(count):
            length=struct.unpack_from('<I',blob,offset+32)[0]
            size=length&0x7fffffff
            if offset+36+size>len(blob):raise ValueError('property exceeds target template')
            if size!=length:
                changes.append(dict(offset=offset+32,original=length,serialized=size))
                struct.pack_into('<I',blob,offset+32,size)
            offset=(offset+36+size+3)&~3
        for _ in range(children):offset=node(offset)
        return offset
    assert node(0)==len(blob)
    return bytes(blob),changes


def prepare_topology(kernel,payload,artifact_root,source_checkpoint,target_maps):
    saved,bus,abi,arch,maps,image=prepare(kernel,payload,artifact_root,source_checkpoint,target_maps)
    if 'registry_topology' in saved['initializer']:
        return saved,bus,abi,arch,maps,image,saved['initializer']['registry_topology']['fixture']
    if saved['frame']['pc']!=hex(B+0x80cc078):raise ValueError('own suspended vm_map_init topology read required')
    inputs=[]
    def cold(address,size,why):
        value=image.read(address,size)
        # Retain every byte already produced by this lifecycle.
        missing=[n for n in range(size)if address+n not in bus.bytes]
        for n in missing:bus.bytes[address+n]=value[n]
        inputs.append(dict(address=hex(address),size=size,source=why,
                           admitted_initial_bytes=len(missing)))
    cold(PE_STATE,0xb0,'target cold PE_state image, only absent bytes admitted')
    cold(TOPO_INFO,0x70,'target cold topology_info image with real image pointer rebases')
    cold(B+0x7a64cf4,1,'target cold cpu_config_correct')
    cpus=int.from_bytes(image.read(TOPO_INFO+0x18,8),'little')
    clusters=int.from_bytes(image.read(TOPO_INFO+0x20,8),'little')
    cold(cpus,10*0x78,'target static MAX_CPUS=10 cpu table; actual MADD stride0x78')
    cold(clusters,2*0x48,'target static two-cluster table; actual stride0x48')
    cold(B+0x7a65430,16,'target cold two physical cluster_offsets entries')
    raw_path=artifact_root/'firmware/DeviceTree.j717ap.im4p.payload'
    raw=raw_path.read_bytes();dt,projection=project_dt(raw)
    args=bytearray(0x480)
    struct.pack_into('<QI',args,0x60,DT,len(dt))
    for address,value,why in ((STACK,b'\xcc'*STACK_SIZE,'independent LAB PE/topology stack'),
                              (BOOTARGS,args,'explicit LAB BootArgs: DT pointer/size, empty cmdline, video0, other fields0'),
                              (DT,dt,'actual j717ap DT property contents; only property-length bit31 serialization')):
        if any(address+n in bus.bytes for n in range(len(value))):raise ValueError('new explicit storage overlaps retained RAM')
        bus.put(address,value)
        inputs.append(dict(address=hex(address),size=len(value),source=why))
    if int.from_bytes(bus.read(PE_STATE,4),'little')!=0:raise ValueError('PE initialization already executed')
    fixture=dict(inputs=inputs,raw_dt_sha256=hashlib.sha256(raw).hexdigest(),
                 runtime_dt_sha256=hashlib.sha256(dt).hexdigest(),length_projection=projection,
                 cpus=hex(cpus),clusters=hex(clusters),BootArgs=hex(BOOTARGS),DT=hex(DT),
                 physical_memory='not inferred; LAB zeros not used as a populated RAM claim')
    return saved,bus,abi,arch,maps,image,fixture


def frame_for(abi,entry,sp):
    f=abi.Frame();f.pc=entry;f.sp=sp
    f.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(f.q),0xa5,C.sizeof(f.q));f.x[30]=RETURN
    return f


def run(kernel,payload,artifact_root,source_checkpoint,target_maps,output):
    saved,bus,abi,arch,maps,image,fixture=prepare_topology(kernel,payload,artifact_root,source_checkpoint,target_maps)
    output.mkdir(parents=True,exist_ok=False)
    stages=[];previous=saved['initializer'].get('registry_topology')
    if previous:
        pe=load_frame(abi,dict(frame=previous['paused_PE_frame']))
        topology=load_frame(abi,saved);topology.error=topology.detail=0
        before=frame_json(topology);begin=len(bus.accesses)
        result=run_maps(bus,arch,topology,abi,maps,boundary=RETURN)
        stages.append(dict(kind='same topology Frame continuation',initial_frame=before,
                           final_frame=frame_json(topology),result=result,access_begin=begin,access_end=len(bus.accesses)))
    else:
        pe=frame_for(abi,PE,STACK+STACK_SIZE);pe.x[0]=0;pe.x[1]=BOOTARGS
        before=frame_json(pe);begin=len(bus.accesses)
        result=run_maps(bus,arch,pe,abi,maps,boundary=PE_DT_READY)
        stages.append(dict(kind='actual PE_init_platform prefix with inlined SecureDTInit',initial_frame=before,
                           final_frame=frame_json(pe),result=result,access_begin=begin,access_end=len(bus.accesses)))
        topology=None
    if not previous and not pe.error and pe.pc==PE_DT_READY:
        topology=frame_for(abi,TOPOLOGY,STACK+STACK_SIZE//2)
        before=frame_json(topology);begin=len(bus.accesses)
        result=run_maps(bus,arch,topology,abi,maps,boundary=RETURN)
        stages.append(dict(kind='explicit topology function-entry ABI; PE parent retained',initial_frame=before,
                           final_frame=frame_json(topology),result=result,access_begin=begin,access_end=len(bus.accesses)))
    active=topology or pe
    cp=worker.checkpoint(active,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=dict(
        registers={k:hex(v)for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    cp['initializer']=dict(saved['initializer'],registry_topology=dict(
        source_checkpoint=os.path.relpath(source_checkpoint,output),paused_vm_frame=previous['paused_vm_frame']if previous else saved['frame'],
        paused_PE_frame=frame_json(pe),fixture=fixture,stages=stages,
        topology_returned=bool(topology and not active.error and active.pc==RETURN),
        ANE_allocator_resumed=False,contract='explicit early PE/topology function ABIs on own ANE Bus'))
    with gzip.open(output/'checkpoint.json.gz','wt')as f:json.dump(cp,f,separators=(',',':'))
    with gzip.open(output/'effects.json.gz','wt')as f:json.dump(dict(accesses=bus.accesses,events=bus.events,
        admissions=bus.storage_admissions,relocations=bus.vm_relocations),f,separators=(',',':'))
    report=dict(pc=hex(active.pc),error=int(active.error),detail=hex(active.detail),
        failed_beat=[hex(bus.failed_beat[0]),bus.failed_beat[1]],paused_PE_pc=hex(pe.pc),
        PE_bootArgs=hex(int.from_bytes(bus.read(B+0x7ad5568,8),'little')),
        DT_root=hex(int.from_bytes(bus.read(B+0x7ad53d8,8),'little'))if pe.pc>=PE_DT_READY else None,
        stages=stages,topology_returned=cp['initializer']['registry_topology']['topology_returned'],
        VM_frame_retained=True,ANE_allocator_resumed=False)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='stages'}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output'):p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    run(**vars(p.parse_args()))
