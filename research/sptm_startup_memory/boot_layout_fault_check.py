"""One new callback-fault case; no positive word/Frame execution is rerun."""
import argparse
import ctypes as C
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.boot_layout_check import Services,Read,Write,Service,Result,U,B


def inject(lib,data,args,kind,address,width,status):
    ram=bytearray(data);accesses=[];writes=[];faults=[];after_fault=[]
    def attempt(method,a,n):
        row=dict(method=method,address=hex(a),size=n)
        accesses.append(row)
        if faults:after_fault.append(row)
        if method==kind and a==address and n==width:
            faults.append(dict(row,status=status,index=len(accesses)-1));return True
        assert B<=a<=B+len(ram)-n,row
        return False
    @Read
    def read(ctx,a,out,n):
        if attempt('read',a,n):return status
        C.memmove(out,bytes(ram[a-B:a-B+n]),n);return 0
    @Write
    def write(ctx,a,source,n):
        if attempt('write',a,n):return status
        value=C.string_at(source,n)
        ram[a-B:a-B+n]=value;writes.append(dict(address=hex(a),bytes=value.hex()));return 0
    @Service
    def service(ctx,pc,x0,x1,out):
        # None of these finite pre-MMU fault inputs needs an external service.
        after_fault.append(dict(method='service',pc=hex(pc)));return 1
    services=Services(None,read,write,service);result=Result()
    rc=(lib.sptm_boot_layout_prefix(C.byref(services),B,*args,C.byref(result))if args is not None
        else lib.sptm_boot_layout_mapping(C.byref(services),B,C.byref(result)))
    assert rc==status,(rc,status)
    assert result.stop_pc==0,hex(result.stop_pc)
    assert len(faults)==1 and not after_fault,(faults,after_fault)
    # Replay precisely the successful writes, preserving all earlier state and
    # proving no later in-memory publication occurred after callback failure.
    expected=bytearray(data)
    for w in writes:
        a=int(w['address'],16)-B;value=bytes.fromhex(w['bytes']);expected[a:a+len(value)]=value
    assert ram==expected,'all committed bytes retained, no extra writes'
    def integer(off,n=8):return int.from_bytes(ram[off:off+n],'little')
    flags=integer(0xa53f8)
    assert not flags&0x100,'MMU-active publication must not occur'
    if args is not None:
        assert not flags&0x40,'record-table release must not occur'
        assert integer(0x594d0)==int.from_bytes(data[0x594d0:0x594d8],'little')
        assert integer(0x5bb30)==int.from_bytes(data[0x5bb30:0x5bb38],'little')
        if kind=='write' and width==0x4000:
            assert integer(0xa5408)!=0 and integer(0x59208,4)==8
            assert ram[address-B:address-B+width]==data[address-B:address-B+width]
    return dict(result='PASS',returned_status=rc,stop_pc=hex(result.stop_pc),fault=faults[0],
        callbacks_after_fault=after_fault,successful_writes=len(writes),flags=hex(flags),
        all_committed_bytes_retained=True,no_later_publication=True),bytes(ram),accesses,writes


def run(a,out):
    prior=a.positive_case;checks=json.loads((prior/'checks.json').read_text())
    args=[int(v,16)for v in checks['entry_abi']]
    entry=(prior/'layout-metadata-root-producer-entry.ram.bin').read_bytes()
    prefix=(prior/'prefix.ram.bin').read_bytes()
    so=out/'boot_layout.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('boot_layout.c')),
        str(Path(__file__).with_name('allocator.c'))],check=True)
    lib=C.CDLL(str(so));lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(Services),U,U,U,U,U,C.POINTER(Result)]
    lib.sptm_boot_layout_mapping.argtypes=[C.POINTER(Services),U,C.POINTER(Result)]
    variants=[('rd-flags',entry,args,'read',B+0xa53f8,8,-71),
        ('wr-layout-cursor',entry,args,'write',B+0xa5e20,8,-72),
        ('zero-dense-metadata',entry,args,'write',B+0x180000,0x4000,-73),
        ('mapping-bulk-sort-read',prefix,None,'read',B+0xa5a78,24,-74)]
    rows=[]
    for name,data,abi,kind,address,width,status in variants:
        row,ram,accesses,writes=inject(lib,data,abi,kind,address,width,status)
        row['variant']=name;rows.append(row)
        (out/(name+'.ram.bin')).write_bytes(ram)
        (out/(name+'-callbacks.json')).write_text(json.dumps(dict(accesses=accesses,writes=writes),indent=2)+'\n')
    assert [row['flags']for row in rows]==['0xb','0x1b','0x3b','0x7b']
    report=dict(result='PASS',new_cases=1,variants=rows,positive_input_reused=str(prior),
        positive_word_execution_rerun=False,
        hypothesis='memory callback failure exits immediately with its exact status; earlier successful writes persist',
        expected='no callback after the injected failure; no later record/MMU release or success boundary')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,variants=len(rows),output=str(out))))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--positive-case',type=Path,
        default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z')
    a=p.parse_args();out=ROOT/'runs/sptm-boot-layout-fault'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
