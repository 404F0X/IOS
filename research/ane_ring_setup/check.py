"""One new case: complete setup caller allocates and publishes both rings before SendBufMsg."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from check_handler import Memory
from ipc_buffer_validation import read_va
import handler_adapter
import adapter


class NotificationBoundaryMemory(Memory):
    def __init__(self, payload):
        super().__init__(payload)
        self.doorbell_attempts = []
        self.atomic_active = False
        self.atomic_events = []

    def atomic_begin(self):
        assert not self.atomic_active
        self.atomic_active = True

    def atomic_end(self):
        self.atomic_active = False

    def write(self, address, data):
        if address == 0x40000000:
            self.failed_beat = (address, len(data))
            self.doorbell_attempts.append(dict(pc=hex(self.pc), address=hex(address), value=data.hex()))
            raise KeyError(('unbound notification address', self.pc, address, data.hex()))
        return super().write(address, data)


class ExplicitArchitecture:
    def operation(self, pc, word, a, b):
        if (pc, word) == (0x93588, 0xD50B7423):
            return 64  # Explicit fixture granule used by the accepted fill dependency.
        raise KeyError(('unprovided architecture', pc, word, a, b))


def check(payload,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    bus,arch=NotificationBoundaryMemory(raw),ExplicitArchitecture()
    def emit(row):
        assert row[0]=='event' and ((row[1]==0x93588 and row[2]==3) or
            (row[1] in (0x9BAF8,0x9B97C) and row[2]==4)),row
        if row[2]==4:
            assert bus.atomic_active
            bus.atomic_events.append(row)
            bus.atomic_end()
        return True
    bus.emit=emit
    abi=handler_adapter.load_abi(artifact_root)
    manager,message,setup_command,stack=0x200000,0x210000,0x218000,0x300000
    endpoint=2
    command=message+0x14
    resource,ready,old_free=0x240000,0x241000,0x241020
    shared_out,shared_in=0x250000,0x252000
    parent,heap=0x260000,0x260100
    slot=manager+endpoint*8+0x47EC
    record=manager+endpoint*0x1130
    bus.put(manager,bytes([0xAA])*0x5000)
    bus.put(stack,bytes([0xA5])*0x5100)
    for shared in (shared_out,shared_in):
        bus.put(shared,bytes([0xCC])*0x10C0)
    fields=[(manager,'<Q',0xD4508),(manager+8,'<I',0),(manager+0x10,'<Q',parent),
        (record+0x2C0,'<I',0),(manager+endpoint+0x27C,'<B',0),
        (manager+endpoint*8+0x280,'<Q',0),(manager+endpoint*8+0x2A0,'<Q',0),
        (manager+0x47E8,'<B',1),(manager+endpoint*8+0x47A0,'<Q',0),
        (record+4+0x135C,'<I',7),(record+0x2C+0x1384,'<I',9),
        (manager+6*8+0x1DC,'<I',11),(manager+6*8+0x1E0,'<I',13),
        (slot,'<Q',resource),(manager+0x26C,'<I',41),(manager+0x180,'<B',0),
        (resource+0x18,'<Q',old_free),(resource+0x20,'<Q',ready),
        (resource+0x28,'<Q',ready),(resource+0x30,'<Q',1),
        (resource+0x38,'<Q',0),(resource+0x40,'<Q',16),(ready,'<Q',0),(ready+8,'<Q',6),
        (0x50A408,'<Q',heap),(0x50A418,'<Q',0),(0xD9E28,'<Q',0x310000),
        (parent+0x20,'<Q',0),(parent+0x28,'<Q',0),
        (0x50858C,'<B',1),(0x508730,'<Q',0),(0x508738,'<Q',0),
        (0x508740,'<Q',0),(0x508720,'<Q',0),(0xD9D70,'<I',0)]
    # Finite sorted free list: six allocations will choose exact-sized blocks.
    blocks=[(0x270000,0x20),(0x270080,0x20),(0x270100,0x38),
            (0x270180,0x38),(0x272000,0xB0),(0x272200,0xB0)]
    fields.append((heap+0x90,'<Q',blocks[0][0]))
    for n,(address,size) in enumerate(blocks):
        bus.put(address,bytes([0xAA])*(size+8))
        fields.extend([(address,'<Q',size|1),
            (address+8,'<Q',blocks[n-1][0] if n else 0),
            (address+0x10,'<Q',blocks[n+1][0] if n+1<len(blocks) else 0),
            (address+size-8,'<Q',size),(address+size,'<Q',2)])
    setup_fields=[(0x10,'<I',endpoint),(0x14,'<Q',shared_in),(0x1C,'<I',0x10C0),
        (0x20,'<Q',shared_out),(0x28,'<I',0x10C0),(0x2C,'<Q',0x40000000),
        (0x34,'<I',8),(0x38,'<I',0xFFFFFFFF),(0x3C,'<Q',0),(0x44,'<I',0)]
    packet=[(message,'<Q',0x04000044),(message+0x10,'<I',6),
        (command+0x10,'<I',endpoint),(command+0x14,'<I',0x11223344),
        (command+0x18,'<I',0),(command+0x3C,'<I',0)]
    for address,fmt,value in fields+packet+[(setup_command+off,fmt,val) for off,fmt,val in setup_fields]:
        bus.put(address,struct.pack(fmt,value))
    for address in (0xD4E90,0xD45A0):
        bus.put(address,read_va(raw,macho(raw)['segments'],address,8))
    bus.put(0xD9CB0,struct.pack('<Q',0x4F5A7B6C89102132))
    def data(address,width):
        return bytes(bus.bytes[address+n] for n in range(width))
    def get(address,width):
        return int.from_bytes(data(address,width),'little')
    frame=abi.Frame()
    frame.x[:]=[0x100+n for n in range(31)]
    frame.pc,frame.sp,frame.x[30]=0x17A9C,stack+0x5000,0x400200
    frame.x[0],frame.x[1],frame.x[2],frame.x[3],frame.x[4]=manager,0,0,setup_command,0
    frame_address=ctypes.addressof(frame)
    stop=adapter.run(bus,arch,frame,artifact_root=artifact_root,
        map_directory=map_directory,boundary=0x400200)
    assert frame.error==0 and frame.pc==0x400200,(stop,hex(frame.pc),frame.error,bus.failed_beat)
    setup_accesses=list(bus.accesses)
    inbound=get(manager+endpoint*8+0x280,8)
    outbound=get(manager+endpoint*8+0x2A0,8)
    assert (inbound,outbound)==(0x272008,0x272208)
    assert get(inbound+0x40,8)==shared_in and get(outbound+0x40,8)==shared_out
    assert get(outbound+0x98,8)==0x40000000 and get(outbound+0xA0,4)==8
    assert get(manager+endpoint+0x27C,1)==1 and get(record+0x2C0,4)==1
    assert get(heap+0x90,8)==0 and get(0x50A418,8)==0
    assert get(parent+0x28,8)==2 and len(bus.atomic_events)==12
    publications=[a for a in setup_accesses if a[0]=='w' and a[1] in (0x17D24,0x17E2C,0x17EC8,0x1A578)]
    assert publications==[('w',0x17D24,manager+endpoint*8+0x280,8,'0820270000000000'),
        ('w',0x17E2C,manager+endpoint*8+0x2A0,8,'0822270000000000'),
        ('w',0x17EC8,manager+endpoint+0x27C,1,'01'),
        ('w',0x1A578,record+0x2C0,4,'01000000')],publications
    argument_reads=[a for a in setup_accesses if a[0]=='r' and a[1] in (0x17DD8,0x17DE4,0x17DFC,0x17E00)]
    assert [a[2]-setup_command for a in argument_reads]==[0x20,0x28,0x34,0x2C]
    marker=len(bus.accesses)
    frame.pc,frame.x[0],frame.x[1],frame.x[30]=0x25B90,manager,message,0x400000
    stop=adapter.run(bus,arch,frame,artifact_root=artifact_root,
        map_directory=map_directory,boundary=0x400000)
    assert ctypes.addressof(frame)==frame_address
    assert frame.error==1 and frame.pc==0x267CC,(stop,hex(frame.pc),frame.error,bus.failed_beat)
    assert bus.doorbell_attempts==[dict(pc='0x267cc',address='0x40000000',value='08000000')]
    buffer=stack+0x4B10
    assert data(shared_out+0xD0,0xD4)==data(buffer,0xD4)
    assert get(buffer+0x24,2)==5 and get(buffer+0xC,4)==42
    assert get(shared_out+0x80,4)==0x100 and get(outbound+0x7C,4)==0
    report=dict(status='PASS',cases=1,entry='0x17a9c',same_frame_and_bus=True,new_instructions=351,
        explicit_setup_fields=[[hex(off),fmt,hex(val)] for off,fmt,val in setup_fields],
        initial_free_blocks=[[hex(a),hex(s)] for a,s in blocks],
        provenance='Explicit setup command, manager initial idle/null-ring state, finite heap/free-list/parent descriptor, mutex owner and cache switch. Allocations, constructor arguments, both manager ring pointers, configured byte and state1 are target-produced. Notification address is unbound to hardware.',
        argument_loads=argument_reads,publications=publications,atomic_events=bus.atomic_events,
        final_setup=dict(inbound=hex(inbound),outbound=hex(outbound),
            inbound_shared=hex(get(inbound+0x40,8)),outbound_shared=hex(get(outbound+0x40,8)),
            configured=get(manager+endpoint+0x27C,1),endpoint_state=get(record+0x2C0,4),
            remaining_free_head=get(heap+0x90,8),parent_link_count=get(parent+0x28,8),mutex=get(0x50A418,8)),
        message=dict(actual_payload_matches=True,length=0xD4,index=5,sequence=42,write_offset=0x100),
        stop=dict(pc=hex(frame.pc),error=int(frame.error),sp=hex(frame.sp),lr=hex(frame.x[30]),
            x8=hex(frame.x[8]),w9=hex(frame.x[9]&0xffffffff),instruction='str w9,[x8]',
            operation='write32(0x40000000,8), unbound notification address'),
        setup_accesses=setup_accesses,message_accesses=bus.accesses[marker:],
        remaining='Source/lifetime of external setup command, initial heap/manager/cache state, and notification device identity remain input boundaries.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,inbound=hex(inbound),outbound=hex(outbound),
        state=1,configured=1,next_pc=hex(frame.pc),same_frame_and_bus=True)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.artifact_root,a.map_directory,a.output)


