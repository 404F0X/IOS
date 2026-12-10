"""Compare new C loader consumption with the saved missing-SPTM-ro trace."""
import argparse
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import struct
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.boot_layout_check import B,U

Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class Property(C.Structure):
    _fields_=[('status',C.c_int32),('size',C.c_uint32),('address',U)]
Query=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,U,U,C.POINTER(Property))
Fallback=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(U))
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('query',Query),('fallback',Fallback)]
class Result(C.Structure):
    _fields_=[(name,U)for name in('stop_pc','diagnostic_pc','diagnostic_origin','format','property','detail','query_caller')]


def entry_from_trace(prior):
    ram=bytearray((prior/'layout-mapping-continuation-entry.ram.bin').read_bytes())
    trace=json.loads((prior/'layout-mapping-continuation-raw-effects.json').read_text())
    for index,(kind,pc,address,value)in enumerate(trace):
        if pc==B+0x72860:break
        if kind=='w':
            value=bytes.fromhex(value);ram[address-B:address-B+len(value)]=value
    else:raise AssertionError('missing first72858 stack store')
    # The saved execution has no intervening data access890a4..890b0, so this
    # reconstructs the exact RAM at890a8 without running any prefix instructions.
    assert any(kind=='w'and pc==B+0x8909c for kind,pc,address,value in trace[:index])
    tail=trace[index:]
    args=[bytes.fromhex(value)for kind,pc,address,value in tail if kind=='w'and pc==B+0x728f4]
    assert len(args)==2
    status,name=map(lambda value:int.from_bytes(value,'little'),args)
    checkpoint=json.loads((prior/'continued.json').read_text())
    assert checkpoint['frame']['pc']==B+0x947d4
    assert checkpoint['frame']['x'][0]==B+0x6b34
    # The raw diagnostic received zero-extended W0=-1 and the SPTM-ro pointer.
    assert status==0xffffffff and name==B+0x66ec
    return bytes(ram),tail,dict(status=status,name=hex(name),stop_pc=hex(B+0x947d4),
        diagnostic_pc=hex(B+0x94a44),format=hex(checkpoint['frame']['x'][0]))


def run(a,out):
    initial,tail,raw=entry_from_trace(a.positive_case)
    (out/'entry.ram.bin').write_bytes(initial)
    so=out/'loader_regions.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('loader_regions.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_loader_regions.argtypes=[C.POINTER(Services),U,C.POINTER(Result)]
    ram=bytearray(initial);accesses=[];queries=[];errors=[]
    def readback(address,n):
        assert B<=address<=B+len(ram)-n,(hex(address),n)
        return bytes(ram[address-B:address-B+n])
    @Read
    def read(ctx,address,value,n):
        data=readback(address,n);C.memmove(value,data,n)
        accesses.append(dict(method='read',address=hex(address),size=n,bytes=data.hex()));return 0
    @Write
    def write(ctx,address,value,n):
        readback(address,n);data=C.string_at(value,n);ram[address-B:address-B+n]=data
        accesses.append(dict(method='write',address=hex(address),size=n,bytes=data.hex()));return 0
    @Query
    def query(ctx,pc,node,name,dt,length,result):
        key=readback(name,32).split(bytes(1))[0]
        queries.append(dict(pc=hex(pc),node=hex(node),name=key.decode(),name_pointer=hex(name),
            dt_base=hex(dt),dt_length=length))
        assert pc==B+0x728a0 and key==b'SPTM-ro'
        assert dt<=node<dt+length
        count,children=struct.unpack('<II',readback(node,8));cursor=node+8
        result[0].status=-1;result[0].size=0;result[0].address=0
        #726a0 queries a named property of this published node. Runtime DT
        #lengths are already the original explicit bit31 loader projection.
        for _ in range(count):
            assert cursor+36<=dt+length
            prop=readback(cursor,32).split(bytes(1))[0]
            size=struct.unpack('<I',readback(cursor+32,4))[0]
            assert cursor+36+size<=dt+length
            if prop==key:
                result[0].status=1;result[0].size=size;result[0].address=cursor+36;break
            cursor=(cursor+36+size+3)&~3
        return 0
    @Fallback
    def fallback(ctx,pc,physical,result):
        errors.append(dict(pc=hex(pc),physical=hex(physical)));return -91
    services=Services(None,read,write,query,fallback);result=Result()
    rc=lib.sptm_loader_regions(C.byref(services),B,C.byref(result))
    assert rc==1 and not errors
    assert result.stop_pc==int(raw['stop_pc'],16)
    assert result.diagnostic_pc==int(raw['diagnostic_pc'],16)
    assert result.diagnostic_origin==B+0x728ec
    assert result.format==int(raw['format'],16)
    assert result.property==int(raw['name'],16)and result.detail==raw['status']
    assert result.query_caller==B+0x890b0 and len(queries)==1
    assert not any(row['method']=='write'for row in accesses),'no loader-field writes after missing SPTM-ro'
    assert bytes(ram)==initial,'new C consumer preserves complete entry RAM'
    # Saved raw suffix writes only its actual call/diagnostic stack. Every byte
    #outside that store interval must equal the new data-level C consumer.
    stores=[(address,len(bytes.fromhex(value)))for kind,pc,address,value in tail if kind=='w']
    lo=min(address for address,n in stores)-B;hi=max(address+n for address,n in stores)-B
    assert B+0x3d0000<=B+lo<B+hi<=B+0x3e0000
    target=(a.positive_case/'continued.ram.bin').read_bytes()
    assert target[:lo]==bytes(ram[:lo])and target[hi:]==bytes(ram[hi:])
    summary=dict(result='PASS',new_cases=1,existing_raw_case=str(a.positive_case),
        positive_word_execution_rerun=False,entry='0xfffffff0270890a8',
        raw_diagnostic=raw,c_result={name:hex(getattr(result,name))for name,_ in Result._fields_},
        query_services=queries,host_loader_property_values=[],
        complete_persistent_ram_equal=True,raw_stack_store_interval=[hex(B+lo),hex(B+hi)],
        actual_stop='72858 missing SPTM-ro ->94a44 ->947d4',
        implemented_successor='SPTM-ro/BootKC-ro/TXM-ro, size16 checks, PA conversion,65008/10/18/20 fields, optionalSPTMDebug->65028, stop89384 before barriers',
        remaining='successful loader-property paths require actual runtime loader inputs; template unchanged')
    (out/'checks.json').write_text(json.dumps(summary,indent=2)+'\n')
    (out/'c-accesses.json').write_text(json.dumps(accesses,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,output=str(out),stop=summary['actual_stop'])))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--positive-case',type=Path,
        default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z')
    a=p.parse_args();out=ROOT/'runs/sptm-loader-regions'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='readable loader consumer reproduces the saved real missing-SPTM-ro diagnostic',
        expected='query statusffffffff,94a44/947d4 and unchanged persistent RAM; no prefix rerun'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
