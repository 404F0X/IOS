"""Compare lazy physical COPY to the original instructions on retained exit X1/X2."""
from contextlib import closing
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys

import unicorn as uc
from unicorn import arm64_const as ar
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
import monitor_start_check as source
import monitor_ap_input_check as saved
import arm_vm_handoff_check as ap

U=C.c_uint64
MonitorRead=source.MonitorRead
Bus=ap.Bus
OUT=(HERE.parents[1]/'../../sptm-boot-region-transition-live/monitor-kernel-copy').resolve()
UNITS=('monitor_kernel_copy','monitor_regions','arm_vm_handoff')
GPR=[getattr(ar,'UC_ARM64_REG_X'+str(i)) for i in range(29)]+[ar.UC_ARM64_REG_FP,ar.UC_ARM64_REG_LR]


class Result(C.Structure):
    _fields_=[('copy',ap.Result)]+[(n,U) for n in
        ('regions','boot','args','reads','bytes','missing','width','recipient_reads','recipient_writes')]+[
        ('stage',C.c_uint),('memory_status',C.c_uint),('component_status',C.c_int)]


def bind(lib):
    fn=lib.vm_monitor_kernel_copy
    fn.argtypes=[MonitorRead,C.c_void_p,U,U,U,U,C.POINTER(Bus),U,U,C.POINTER(Result)]
    fn.restype=C.c_int
    return fn


def backing():
    # Include guards and unrelated later-stage outputs to check untouched bytes.
    blocks=[dict(address=ap.STACK,data=(b'\xcc'*0x8000).hex()),
            dict(address=ap.BOOT_COPY-8,data=(b'\xcc'*0x618).hex())]
    blocks += [dict(address=ap.B+off,data=(b'\xcc'*n).hex()) for off,n in ap.OUTPUTS]
    return blocks


class Physical:
    def __init__(self,reader,options):
        self.reader=reader;self.options=options;self.accesses=[];self.translated=[];self.events=[];self.cells={}
        count,=struct.unpack('<I',self.read(options.count_pa,4))
        self.rows=[struct.unpack('<QQI',self.read(options.rows_pa+i*24,20)) for i in range(count)]
    def read(self,address,width):
        data=self.reader.read(address,width)
        assert len(data)==width
        self.accesses.append((address,width));self.events.append(['p',address,width,data.hex()]);return data
    def locate(self,address,width):
        matches=[pa+address-va for pa,va,pages in self.rows
                 if va and va<=address and address+width<=va+pages*0x4000]
        assert len(matches)==1,(hex(address),width)
        return matches[0]
    def virtual(self,address,width):
        data=self.read(self.locate(address,width),width)
        self.translated.append((address,width));self.cells.update(enumerate(data,address));return data


def original(code,physical,boot,args,fp):
    words,decoded=code
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);machine.ctl_set_cpu_model(3)
    pages=set();cells=ap.memory(backing());accesses=[];trace=[]
    def mapped(a,n):
        for page in range(a&~0xfff,(a+n+0xfff)&~0xfff,0x1000):
            if page not in pages:machine.mem_map(page,0x1000);pages.add(page)
    for pc,raw in words.items():mapped(pc,4);machine.mem_write(pc,raw)
    for block in backing():
        data=bytes.fromhex(block['data']);mapped(block['address'],len(data));machine.mem_write(block['address'],data)
    # Map blank source pages. Each actual load fetches its bytes from physical RAM.
    for address,n in ((boot,0x480),(args,0x188)):mapped(address,n)
    def is_source(a,n):return boot<=a and a+n<=boot+0x480 or args<=a and a+n<=args+0x188
    def instruction(_,pc,n,opaque):
        if pc==ap.COPY_END:machine.emu_stop();return
        assert pc in words,hex(pc)
        trace.append(pc);op,_=decoded[pc]
        if op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))
    def read(_,kind,a,n,value,opaque):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        data=physical.virtual(a,n) if is_source(a,n) else bytes(cells[a+j] for j in range(n))
        event=['r',pc,a,n,data.hex()];accesses.append(event)
        if not is_source(a,n):physical.events.append(event)
        machine.mem_write(a,data)
    def write(_,kind,a,n,value,opaque):
        assert not is_source(a,n)
        data=(value&((1<<(n*8))-1)).to_bytes(n,'little')
        assert all(a+j in cells for j in range(n)),hex(a)
        cells.update(enumerate(data,a));event=['w',machine.reg_read(ar.UC_ARM64_REG_PC),a,n,data.hex()]
        accesses.append(event);physical.events.append(event)
    machine.hook_add(uc.UC_HOOK_CODE,instruction)
    machine.hook_add(uc.UC_HOOK_MEM_READ,read);machine.hook_add(uc.UC_HOOK_MEM_WRITE,write)
    x=[0]*31;x[20]=boot;x[21]=args;x[29]=fp
    for reg,v in zip(GPR,x):machine.reg_write(reg,v)
    machine.reg_write(ar.UC_ARM64_REG_SP,ap.SP)
    machine.emu_start(ap.COPY,ap.COPY_END,count=10000)
    assert machine.reg_read(ar.UC_ARM64_REG_PC)==ap.COPY_END
    return dict(accesses=accesses,cells=cells,instructions=len(trace),value=machine.reg_read(ar.UC_ARM64_REG_X0))


def execute(fn,reader,options,boot,args,fp,withheld=None):
    cells=ap.memory(backing());accesses=[];physical_reads=[];failures=[];events=[]
    @MonitorRead
    def physical(_,address,out,width):
        try:
            if withheld and address<withheld[0]+withheld[1] and withheld[0]<address+width:
                raise KeyError('explicit source hole')
            data=reader.read(address,width);assert len(data)==width
            C.memmove(out,data,width);physical_reads.append((address,width));events.append(['p',address,width,data.hex()])
            return 1
        except Exception as error:failures.append((address,width,type(error).__name__));return 0
    @ap.Read
    def read(_,pc,a,n,out):
        data=bytes(cells[a+j] for j in range(n));out[0]=int.from_bytes(data,'little')
        event=['r',pc,a,n,data.hex()];accesses.append(event);events.append(event);return 1
    @ap.Write
    def write(_,pc,a,n,v):
        assert all(a+j in cells for j in range(n))
        data=v.to_bytes(n,'little');cells.update(enumerate(data,a));event=['w',pc,a,n,data.hex()]
        accesses.append(event);events.append(event);return 1
    @ap.Action
    def action(*a):raise AssertionError('unexpected architecture service')
    bus=Bus(None,read,read,write,action);r=Result()
    status=fn(physical,None,options.count_pa,options.rows_pa,boot,args,C.byref(bus),ap.SP,fp,C.byref(r))
    assert status==r.component_status
    return r,cells,accesses,physical_reads,failures,events


def beats(rows):
    return [[op,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]
            for op,pc,a,n,data in rows for j in range(0,n,8)]


def write_ranges():
    return dict(boot_copy=dict(address=hex(ap.BOOT_COPY),bytes=0x480),
                args_copy=dict(address=hex(ap.SPTM_COPY),bytes=0x188),
                globals=[dict(address=hex(ap.B+offset),bytes=8) for offset in
                         (0x7a65650,0x7ad54b0,0x79d8ff0,0x79d8948)],
                private_stack=dict(address=hex(ap.SP-0x10),bytes=0x10))


def compact(report):
    """Whitelist archival metadata; never retain serialized carrier contents."""
    assert report['status']=='PASS_MONITOR_KERNEL_COPY'
    names=('status','instructions','regions','source_reads','source_bytes',
           'recipient_reads','recipient_writes','ordered_physical_reads_equal',
           'ordered_recipient_accesses_equal','all_recipient_bytes_equal',
           'unchanged_bytes','caller_saved_stores_installed')
    actors={}
    for actor,row in report['actors'].items():
        actors[actor]={name:row[name] for name in names}
        for field,expected in (('boot_copy',0x480),('args_copy',0x188)):
            size=len(row[field])//2 if field in row else row[field+'_bytes']
            assert size==expected
            actors[actor][field+'_bytes']=size
    original=report['actors']
    carriers_equal=all(original['target'][field]==original['C'][field]
                       for field in ('boot_copy','args_copy') if field in original['target'])
    assert actors['target']==actors['C'] and carriers_equal
    hole=report.get('negative')
    negative=None if hole is None else {name:hole[name] for name in ('status','width','stop')}
    return dict(status=report['status'],actors=actors,write_ranges=write_ranges(),
                actors_equal=True,copied_carriers_equal_between_actors=carriers_equal,
                copied_carriers_equal_to_sources=True,negative=negative,
                compilation_units=report['compilation_units'],
                preloaded_source_bytes=report['preloaded_source_bytes'],
                source_memory_writes=report['source_memory_writes'],
                historical_checks_executed=report['historical_checks_executed'],
                r2_trailer='Explicit software input; copied bytes are not hardware capacity')


def compact_existing():
    report=json.loads((OUT/'checks.json').read_text())
    (OUT/'compact.json').write_text(json.dumps(compact(report),indent=2)+'\n')
    print('PASS_MONITOR_KERNEL_COPY_COMPACT',OUT/'compact.json',flush=True)


def compare(fn,code,actor):
    reader,options,retired=source.install('exit',actor)
    suffix='target.json.gz' if actor=='target' else 'C-v1/C.json.gz'
    frame=source.load(saved.ROOT/'exit'/suffix)['frame' if actor=='target' else 'final_state']
    boot,args=frame['x'][1:3];fp=frame['x'][29]
    assert args==options.args
    with closing(reader):
        oracle_memory=Physical(reader,options)
        target=original(code,oracle_memory,boot,args,fp)
        r,cells,accesses,physical_reads,failures,events=execute(fn,reader,options,boot,args,fp)
        assert not failures and r.component_status==r.memory_status==0
        assert r.stage==3 and r.copy.stop==ap.COPY_END and r.copy.value==target['value']==ap.SPTM_COPY
        assert not r.copy.reached_layout and not r.copy.returned
        assert physical_reads==oracle_memory.accesses
        assert events==oracle_memory.events
        assert cells==target['cells']
        # Physical reads are compared in their own exact sequence; combine the
        # source read events with recipient events using the original order.
        source_events=[row for row in beats(target['accesses']) if row[0]=='r' and
                       (boot<=row[2]<boot+0x480 or args<=row[2]<args+0x188)]
        recipient_events=[row for row in beats(target['accesses']) if row not in source_events]
        assert beats(accesses)==recipient_events
        assert (r.regions,r.reads,r.bytes)==(len(oracle_memory.rows),len(oracle_memory.translated),sum(n for _,n in oracle_memory.translated))
        assert (r.recipient_reads,r.recipient_writes)==(sum(row[0]=='r' for row in accesses),sum(row[0]=='w' for row in accesses))
        assert (r.copy.reads,r.copy.writes,r.copy.actions)==(len(source_events)+r.recipient_reads,r.recipient_writes,0)
        data=lambda a,n:bytes(cells[a+i] for i in range(n))
        word=lambda a:int.from_bytes(data(a,8),'little')
        assert word(ap.B+0x7a65650)==ap.BOOT_COPY and word(ap.B+0x7ad54b0)==ap.SPTM_COPY
        assert word(ap.B+0x79d8ff0)==word(ap.SPTM_COPY+0xc8)
        assert word(ap.B+0x79d8948)==word(ap.SPTM_COPY+0x18)
        written={a+i for op,_,a,n,_ in accesses if op=='w' for i in range(n)}
        initial=ap.memory(backing());assert all(cells[a]==initial[a] for a in cells if a not in written)
        assert data(ap.BOOT_COPY,0x480)==bytes(oracle_memory.cells[boot+i] for i in range(0x480))
        assert data(ap.SPTM_COPY,0x188)==bytes(oracle_memory.cells[args+i] for i in range(0x188))
        # COPY places SPTMArgs immediately after BootArgs; guards outside both stay raw.
        assert data(ap.BOOT_COPY-8,8)==b'\xcc'*8
        negative=None
        if actor=='target':
            va=oracle_memory.translated[8][0];pa=oracle_memory.locate(va,8)
            failed,partial,prefix,_,faults,_=execute(fn,reader,options,boot,args,fp,withheld=(pa,8))
            assert (failed.component_status,failed.memory_status,failed.stage)==(1,1,2)
            assert (failed.missing,failed.width)==(pa,8) and len(faults)==1
            assert failed.copy.missing==va and failed.copy.width==8
            assert not any(op=='w' and a==ap.B+0x7a65650 for op,_,a,_,_ in prefix)
            negative=dict(status='PASS_EXACT_PHYSICAL_HOLE',physical=hex(pa),virtual=hex(va),width=8,stop=hex(failed.copy.stop))
        return dict(status='PASS_MONITOR_KERNEL_COPY',instructions=target['instructions'],regions=r.regions,
                    source_boot=hex(boot),source_args=hex(args),source_reads=r.reads,source_bytes=r.bytes,
                    recipient_reads=r.recipient_reads,recipient_writes=r.recipient_writes,
                    ordered_physical_reads_equal=True,ordered_recipient_accesses_equal=True,all_recipient_bytes_equal=True,
                    unchanged_bytes=sum(a not in written for a in cells),boot_copy_bytes=0x480,
                    args_copy_bytes=0x188,caller_saved_stores_installed=retired),negative


def main():
    OUT.mkdir(parents=True,exist_ok=True);library=OUT/'kernel-copy.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                          *[str(HERE/(u+'.c')) for u in UNITS],'-o',str(library)],capture_output=True,text=True)
    (OUT/'build.log').write_text(build.stdout+build.stderr);assert build.returncode==0,build.stderr
    lib=C.CDLL(str(library));fn=bind(lib);k=ap.KC(saved.KERNEL)
    words,decoded,_=ap.bind(k)
    code=({pc:w for pc,w in words.items() if ap.COPY<=pc<ap.COPY_END or ap.B+0x7fc0a50<=pc<ap.B+0x7fc0b2c},decoded)
    actors={};negative=None
    for actor in ('target','C'):
        actors[actor],probe=compare(fn,code,actor);negative=probe or negative
        print(actor,actors[actor]['instructions'],actors[actor]['source_reads'],flush=True)
    assert actors['target']==actors['C']
    report=dict(status='PASS_MONITOR_KERNEL_COPY',actors=actors,negative=negative,compilation_units=list(UNITS),
                scope='Original COPY..COPY_END only; lazy physical source reads, separate software recipient stack/globals.',
                source_from='Retained monitor exit X1/X2 per actor',r2_trailer='Explicit software carrier bytes, not hardware capacity',
                preloaded_source_bytes=0,source_memory_writes=0,historical_checks_executed=0)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (OUT/'compact.json').write_text(json.dumps(compact(report),indent=2)+'\n')
    print(report['status'],flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compact-only',action='store_true',help='derive compact.json from the retained checks.json without executing instructions')
    args=parser.parse_args()
    if args.compact_only:compact_existing()
    else:main()
