"""Check only new C semantics using saved AP/firmware original-word results."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess

class Input(C.Structure):
    _fields_=[('driver_mode_address',C.c_uint64),('surface_descriptor_address',C.c_uint64),
        ('physical_address',C.c_uint64),('length',C.c_uint64),('known_fields',C.c_uint32),('driver_mode',C.c_uint8)]
class Stop(C.Structure):
    _fields_=[('pc',C.c_uint64),('address',C.c_uint64),('argument',C.c_uint64),('width',C.c_uint32),('operation',C.c_uint32)]
Allocate=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.POINTER(C.c_uint64))
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.POINTER(C.c_uint64))
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('allocate',Allocate),('read64',Read)]

def memory(path):
    saved=json.loads(path.read_text())
    regions=[(int(r['address'],16),bytes.fromhex(r['data'])) for r in saved['ram']]
    def data(a,n):
        for start,b in regions:
            if start<=a and a+n<=start+len(b):return b[a-start:a-start+n]
        raise KeyError((hex(a),n))
    return data

def check(saved_directory,source_checkpoint,output):
    output.mkdir(parents=True,exist_ok=True)
    library=output/'afpp.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        '-o',str(library),str(Path(__file__).with_name('afpp.c'))],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(library.resolve()))
    for name in ('afpp_write_packet','afpp_write_descriptor'):
        getattr(lib,name).argtypes=[C.c_void_p,C.POINTER(Input),C.POINTER(Stop)]
    lib.afpp_server_prefix.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.POINTER(Services),C.POINTER(C.c_uint64),C.POINTER(Stop)]
    oracle=json.loads((saved_directory/'oracle-checks.json').read_text())
    observed=json.loads((saved_directory/'checks.json').read_text())
    results=[]
    for mode,name in ((0,'ap-mode-zero'),(1,'ap-mode-nonzero')):
        expected=bytes.fromhex(next(r['raw_packet'] for r in oracle['fragments'] if r['case']==name))
        # These are the explicit oracle input words already saved/documented by
        # check_afpp_oracle.py; no ARM execution or live request is performed.
        given=Input(0x7D1000,0x7D0000,0x900008000,0x123400,7,mode)
        packet,descriptor,stop=(C.c_uint8*56)(),(C.c_uint8*48)(),Stop()
        assert lib.afpp_write_packet(packet,C.byref(given),C.byref(stop))==0
        assert bytes(packet)==expected and not stop.pc
        assert lib.afpp_write_descriptor(descriptor,C.byref(given),C.byref(stop))==0
        assert bytes(descriptor)==expected[8:]
        results.append(dict(case=name,packet56_and_descriptor48_equal_saved_original_words=True))
    partial=next(r for r in observed['results'] if r['case']=='ap-header')
    given=Input(0x29E0E9,0,0,0,0,0)
    packet,stop=(C.c_uint8*56)(),Stop()
    assert lib.afpp_write_packet(packet,C.byref(given),C.byref(stop))==1
    assert bytes(packet)==bytes.fromhex(partial['raw_partial_packet'])
    assert (stop.pc,stop.address,stop.width)==(int(partial['pc'],16),int(partial['missing_address'],16),1)
    results.append(dict(case='unknown-mode',partial_packet_and_strict_stop_equal_saved_result=True))
    source=memory(source_checkpoint)
    target=memory(saved_directory/'firmware-consumer-allocation-checkpoint.json')
    server=int.from_bytes(source(0x220178,8),'little')
    size=0x5A78
    initial=source(server,size)
    final=target(server,size)
    trace=json.loads((saved_directory/'firmware-consumer-allocation-trace.json').read_text())
    publications=[a for a in trace['accesses'] if a[0]=='w' and server<=a[2]<server+size]
    assert len(publications)==1 and publications[0][1:4]==[0x886F4,server+0x5180,8]
    recorded_allocation=int.from_bytes(bytes.fromhex(publications[0][4]),'little')
    native=next(r for r in observed['results'] if r['case']=='firmware-consumer-allocation')
    calls=[]
    @Allocate
    def allocate(_,amount,address):
        calls.append(['allocate',amount])
        assert amount==0xC110
        # Replay the saved actual allocator result as an external callee input;
        # the new C prefix itself must perform the sole server publication.
        address[0]=recorded_allocation
        return 1
    @Read
    def unavailable(_,address,value):
        calls.append(['read64',address])
        return 0
    service=Services(None,allocate,unavailable)
    view=(C.c_uint8*size).from_buffer_copy(initial)
    pa,stop=C.c_uint64(0xCCCCCCCCCCCCCCCC),Stop()
    assert lib.afpp_server_prefix(view,0x7D0000,0x40,C.byref(service),C.byref(pa),C.byref(stop))==1
    assert bytes(view)==final
    assert calls==[['allocate',0xC110],['read64',0x7D0028]]
    assert (stop.pc,stop.address,stop.width)==(int(native['pc'],16),int(native['missing_address'],16),8)
    assert pa.value==0xCCCCCCCCCCCCCCCC
    results.append(dict(case='consumer-allocation',entire_server_object_equal_saved_original_words=True,
        exact_publication='886f4 ->server+5180',calls=list(calls),strict_stop=hex(stop.pc),
        allocator_source='saved actual 93ac8 result; allocator/heap internals remain external'))
    # New C-only missing-service semantics must preserve the original object.
    blank_service=Services()
    view=(C.c_uint8*size).from_buffer_copy(initial)
    assert lib.afpp_server_prefix(view,0x7D0000,0x40,C.byref(blank_service),C.byref(pa),C.byref(stop))==1
    assert bytes(view)==initial and (stop.pc,stop.argument)==(0x886F0,0xC110)
    results.append(dict(case='unknown-allocator',server_unchanged=True,strict_stop=hex(stop.pc)))
    # Reusing an actual already-published allocation must not allocate again.
    calls.clear()
    view=(C.c_uint8*size).from_buffer_copy(final)
    assert lib.afpp_server_prefix(view,0x7D0000,0x40,C.byref(service),C.byref(pa),C.byref(stop))==1
    assert calls==[['read64',0x7D0028]] and bytes(view)==final and stop.pc==0x886FC
    results.append(dict(case='existing-allocation',no_reallocation=True,strict_stop=hex(stop.pc)))
    report=dict(status='PASS',cases=len(results),results=results,
        saved_original_results=str(saved_directory),original_words_reexecuted=False,
        remaining='actual AP mode/IOSurface mapping/program and external allocator service are explicit ABI inputs; +245/+244 unchanged')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('saved-directory','source-checkpoint','output'):p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
