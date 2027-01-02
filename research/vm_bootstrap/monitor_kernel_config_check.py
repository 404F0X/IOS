"""Read retained physical monitor views into the existing XNU libsptm ABI.

Only the new composition runs. Actor-specific caller/constructor/exit overlays
are installed by the existing snapshot reader; source bytes are never filled.
"""
from contextlib import closing
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
import monitor_start_check as source
import libsptm_initialize_check as init
from monitor_ap_input_check import FIELDS

U=C.c_uint64
B=0xfffffe0000000000
CONFIG=B+0x7ad6468
OUT=(HERE.parents[1]/'../../sptm-boot-region-transition-live/monitor-kernel-config').resolve()
UNITS=('monitor_kernel_config','monitor_regions','libsptm_initialize')


class Result(C.Structure):
    _fields_=[('initialize',init.Result)]+[(name,U) for name in
        ('regions','source','reads','bytes','missing','width','output_writes','output_bytes')]+[
        ('stage',C.c_uint),('memory_status',C.c_uint),('published',C.c_uint),('component_status',C.c_int)]


def bind(lib):
    """ctypes entry accepts vm_monitor_published_read directly as physical."""
    fn=lib.vm_monitor_kernel_config
    fn.argtypes=[source.MonitorRead,C.c_void_p,U,U,U,C.POINTER(init.Bus),C.POINTER(Result)]
    fn.restype=C.c_int
    return fn


class Hole(Exception):
    def __init__(self,address,width,kind):
        self.address,self.width,self.kind=address,width,kind


def independent(reader,options):
    physical_reads=[];accesses=[];config=bytearray(b'\xcc'*0x90)
    def physical(address,width):
        try:
            raw=reader.read(address,width)
            if len(raw)!=width:raise KeyError('short read')
        except Exception:raise Hole(address,width,1) from None
        physical_reads.append((address,width));return raw
    count,=struct.unpack('<I',physical(options.count_pa,4))
    rows=[struct.unpack('<QQI',physical(options.rows_pa+i*24,20)) for i in range(count)]
    def locate(address,width):
        matches=[pa+address-va for pa,va,pages in rows
                 if va and va<=address and address+width<=va+pages*0x4000]
        if len(matches)!=1:raise Hole(address,width,2 if not matches else 3)
        return matches[0]
    def read(offset,width,pc):
        address=options.args+0xd0+offset
        data=physical(locate(address,width),width)
        accesses.append(['r',B+pc,address,width,data.hex()]);return data
    def write(offset,data,pc):
        config[offset:offset+len(data)]=data
        accesses.append(['w',B+pc,CONFIG+offset,len(data),data.hex()])
    # Wire field groups and original load-pair-before-store order.
    for off in range(8,0x58,16):
        pc=0x87268bc+((off-8)//16)*0x14
        pair=[read(off+i,8,pc) for i in (0,8)]
        write(off,pair[0],pc+4);write(off+8,pair[1],pc+12)
    write(0x58,read(0x58,4,0x872691c),0x8726924)
    pair=[read(off,8,0x872692c) for off in (0x60,0x68)]
    write(0x60,pair[0],0x8726930);write(0x68,pair[1],0x8726938)
    write(0x70,read(0x70,4,0x872693c),0x8726944)
    version=int.from_bytes(read(0,4,0x8726948),'little')
    if version>=3:
        pair=[read(off,8,0x8726958) for off in (0x78,0x80)]
        write(0x78,pair[0],0x872695c);write(0x80,pair[1],0x8726964)
        write(0x88,read(0x88,4,0x8726968),0x8726970)
    write(0,b'\1',0x8726980)
    return dict(regions=count,config=bytes(config),accesses=accesses,physical_reads=physical_reads,
                locate=locate,version=version)


def execute(fn,reader,options,*,withheld=None,reject_ready=False):
    config=bytearray(b'\xcc'*0x90);accesses=[];failures=[];writes=[]
    @source.MonitorRead
    def physical(_,address,out,width):
        try:
            if withheld is not None and address<withheld[0]+withheld[1] and withheld[0]<address+width:
                raise KeyError('explicit omitted source field')
            raw=reader.read(address,width)
            if len(raw)!=width:raise KeyError('short read')
            C.memmove(out,raw,width);accesses.append((address,width));return 1
        except Exception as error:failures.append([address,width,type(error).__name__]);return 0
    @init.Read
    def unused(*args):raise AssertionError('recipient reads are outside this ABI')
    @init.Action
    def action(*args):raise AssertionError('unexpected architecture request')
    @init.Write
    def write(_,pc,address,width,value):
        if reject_ready and address==CONFIG:return 0
        assert CONFIG<=address and address+width<=CONFIG+len(config)
        data=value.to_bytes(width,'little');config[address-CONFIG:address-CONFIG+width]=data
        writes.append(['w',pc,address,width,data.hex()]);return 1
    bus=init.Bus(None,unused,unused,write,action);result=Result()
    status=fn(physical,None,options.count_pa,options.rows_pa,options.args,C.byref(bus),C.byref(result))
    assert status==result.component_status
    return result,bytes(config),accesses,writes,failures


def compare(fn,phase,actor):
    reader,options,retired=source.install(phase,actor)
    with closing(reader):
        expected=independent(reader,options)
        r,config,accesses,writes,failures=execute(fn,reader,options)
        assert not failures and r.component_status==r.memory_status==0
        assert config==expected['config']
        assert accesses==expected['physical_reads']
        expected_writes=[row for row in expected['accesses'] if row[0]=='w']
        assert writes==expected_writes
        reads=[row for row in expected['accesses'] if row[0]=='r']
        assert (r.regions,r.source,r.reads,r.bytes)==(expected['regions'],options.args+0xd0,len(reads),sum(row[3] for row in reads))
        assert (r.initialize.reads,r.initialize.writes,r.initialize.actions)==(len(reads),len(writes),0)
        assert r.initialize.returned and r.initialize.value==0 and r.initialize.stop==B+0x814f82c
        assert (r.stage,r.published,r.output_writes,r.output_bytes)==(3,1,len(writes),sum(row[3] for row in writes))
        assert writes[-1]==['w',B+0x8726980,CONFIG,1,'01']
        covered={i for _,_,address,width,_ in writes for i in range(address-CONFIG,address-CONFIG+width)}
        ranges=FIELDS if expected['version']>=3 else FIELDS[:2]
        assert covered=={0}|{i for start,end in ranges for i in range(start,end)}
        assert all(config[i]==0xcc for i in range(0x90) if i not in covered)
        result=dict(status='PASS_COMPLETE',regions=r.regions,version=expected['version'],
                    shared_source=hex(r.source),physical_reads=len(accesses),translated_reads=r.reads,
                    translated_bytes=r.bytes,output_writes=r.output_writes,output_bytes=r.output_bytes,
                    covered_offsets=sorted(covered),config=config.hex(),ready_written_last=True,
                    ordered_physical_reads_equal=True,ordered_writes_equal=True,
                    caller_saved_stores_installed=retired)
        negative=None
        if phase=='caller' and actor=='target':
            hole=expected['locate'](options.args+0xd0+0x68,8)
            failed,partial,_,prefix,faults=execute(fn,reader,options,withheld=(hole,8))
            assert (failed.component_status,failed.memory_status,failed.published)==(1,1,0)
            assert (failed.initialize.stop,failed.initialize.missing,failed.initialize.width)==(B+0x872692c,options.args+0xd0+0x68,8)
            assert (failed.missing,failed.width)==(hole,8) and len(faults)==1
            assert partial[0]==0xcc and prefix==expected_writes[:11]
            rejected,_,_,ready_prefix,_=execute(fn,reader,options,reject_ready=True)
            assert (rejected.component_status,rejected.memory_status,rejected.published)==(2,0,0)
            assert (rejected.initialize.stop,rejected.initialize.missing,rejected.initialize.width)==(B+0x8726980,CONFIG,1)
            assert ready_prefix==expected_writes[:-1]
            negative=dict(status='PASS_EXACT_SOURCE_AND_RECIPIENT_BOUNDARIES',
                          source_hole=dict(physical=hex(hole),width=8,stop=hex(failed.initialize.stop),ready=False),
                          rejected_ready=dict(stop=hex(rejected.initialize.stop),ready=False))
        return result,negative


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    library=OUT/'kernel-config.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
             *[str(HERE/(unit+'.c')) for unit in UNITS],'-o',str(library)]
    build=subprocess.run(command,capture_output=True,text=True)
    (OUT/'build.log').write_text(build.stdout+build.stderr)
    assert build.returncode==0,build.stderr
    lib=C.CDLL(str(library));fn=bind(lib);phases={};negative=None
    for phase in ('caller','constructor','exit'):
        actors={}
        for actor in ('target','C'):
            actors[actor],probe=compare(fn,phase,actor);negative=probe or negative
            print(phase,actor,actors[actor]['translated_reads'],actors[actor]['output_bytes'],flush=True)
        assert actors['target']==actors['C'],phase
        phases[phase]=actors
    report=dict(status='PASS_MONITOR_KERNEL_CONFIG',phases=phases,negative=negative,
                ctypes_entry='vm_monitor_kernel_config(vm_monitor_read, void*, uint64 count_pa, uint64 rows_pa, uint64 args, const mapper_bus*, result*)',
                compilation_units=list(UNITS),historical_checks_executed=0,original_instructions_executed=0,
                source_bytes_filled=0,physical_source_writes=0,
                publication='Existing vm_libsptm_initialize_reference receives the caller ABI at 814F824; only its real writes publish the XNU configuration.',
                scope='Shared Args+D0 fields only. Boot-copy and timer remain separate dependencies.')
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report['status'],flush=True)


if __name__=='__main__':main()
