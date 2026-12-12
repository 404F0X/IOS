"""New raw BootArgs source writer cases, followed by independent C publication."""
from __future__ import annotations
import argparse,ctypes as C,json,os,struct,subprocess
from dataclasses import asdict
from pathlib import Path
import sptm_bootargs_source as b
U=C.c_uint64
class LayoutC(C.Structure):_fields_=[(k,U)for k in b.Layout.__dataclass_fields__]
class Result(C.Structure):
    _fields_=[(k,U)for k in ('required_size','missing_offset','missing_width','available','write_address','write_size','updated_fields')]+[('status',C.c_uint32),('revision',C.c_uint32)]
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.POINTER(C.c_uint8),C.c_size_t)
def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
def raw_input(revision):
    # Complete fresh caller object. These are named software fields, not native
    # observations or the final writer's output, and differ from its layout.
    t=dict(revision=revision,version=0x1234,virt_base=0x1111222233334444,
           phys_base=0x2222333344445555,mem_size=0x3333444455556666,
           top_of_kernel_data=0x4444555566667777,
           video=dict(base=0x5555666677778888,display=1,stride=8192,width=2048,height=1536,depth=32),
           machine_type=0x1c0de,devtree=0x6666777788889999,devtree_size=0x50000,
           cmdline='explicit complete raw BootArgs function ABI -v',
           boot_flags=0x789abcdef0123456,mem_size_actual=0x123456789abcdef0)
    return b.schema(revision).build(t)

def cases():
    layout=b.Layout(phys_base=0x3001910000,mem_size=0xe6f0000,
                    adt_base=0x3008400000,guest_base=0x3003910000,
                    bootargs_off=0x7800000,top_of_kernel_data=0x300b114000)
    out=[]
    def add(name,raw,status=0,**kw):
        out.append(dict(name=name,raw=raw.hex(),layout=asdict(kw.pop('layout',layout)),
                        expected_C_status=status,native_boot_admission=False,**kw))
    for rev in range(4):add('revision-'+str(rev)+'-complete-caller',raw_input(rev))
    r3=raw_input(3);pads=bytearray(r3)
    for off in (4,92,108+1024):pads[off:off+4]=b'PAD!'
    add('revision-3-original-padding-rebuild',pads)
    low=asdict(layout);low['adt_base']=layout.phys_base-0x4000
    add('revision-3-ADT-below-physical-base',r3,layout=b.Layout(**low))
    # Existing entry chain knows precisely this 32-byte software ABI. It has
    # no top_of_kernel_data, video, DT pointer, command line or flags.
    partial=struct.pack('<HHIQQQ',2,0,0,0xfffffe0011910000,layout.phys_base,layout.mem_size)
    add('current-known-32-byte-prefix',partial,1,expected_missing=[32,8,0])
    add('revision-3-last-byte-missing',r3[:-1],1,expected_missing=[0x478,8,7])
    unknown=bytearray(r3);struct.pack_into('<H',unknown,0,4)
    add('unknown-revision-4',unknown,2)
    bad=bytearray(r3);bad[108]=0xff
    add('revision-3-non-ASCII-command-line',bad,3)
    add('revision-3-publication-backing-unknown',r3,5,reject_write=True)
    overflow=asdict(layout);overflow['adt_base']=(1<<64)-1
    add('revision-3-DT-pointer-build-range',r3,4,layout=b.Layout(**overflow))
    add('unknown-revision-bytes',b'',1,expected_missing=[0,2,0])
    return out

def originals(items,out):
    results=[]
    for item in items:
        raw=bytes.fromhex(item['raw']);layout=b.Layout(**item['layout'])
        result=b.source_write(raw,layout,reject_write=item.get('reject_write',False))
        results.append(dict(name=item['name'],**result))
    # The private original tba builder must also preserve unknown fields as
    # actual KeyError instead of supplementing zero; this is not a raw C ABI.
    layout=b.Layout(**items[0]['layout']);tba=b.schema(3).parse(raw_input(3));del tba.video['height']
    missing=b.source_tba(tba,layout)
    tba=b.schema(3).parse(raw_input(3));tba.revision=4
    unsupported=b.source_tba(tba,layout)
    result=dict(source=b.original_functions()[1],cases=results,
                private_tba_missing_height=missing,private_tba_unsupported_revision=unsupported)
    save(out/'source-original.json',result)
    return result

def run_c(lib,item):
    raw=bytes.fromhex(item['raw']);array=(C.c_uint8*len(raw)).from_buffer_copy(raw)
    layout=LayoutC(**item['layout']);result=Result();writes=[]
    @Write
    def write(context,address,data,n):
        if item.get('reject_write',False):return 0
        writes.append(dict(address=address,length=n,data=C.string_at(data,n).hex()));return 1
    lib.vm_sptm_bootargs_source_reference(array,len(raw),C.byref(layout),write,None,C.byref(result))
    return dict(result={name:getattr(result,name)for name,_ in Result._fields_},writes=writes)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=b.Q/'sptm-bootargs-source')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='original m1n1 parser and whole BootArgs writer publish the same wire bytes/address as independent C from unchanged complete caller raw bytes and explicit layout',
        expected='r0/r1/r2/r3 full writes, padding rebuild and inherited fields match; incomplete32-byte input and missing private fields stop without write; unsupported revisions, bad ASCII, range and backing remain pending',
        reject='C templates obtained from original completed bytes, unknown inherited fields replaced, or mismatch in full publication bytes/address or first missing field',
        native_boot_admission=False,old_passed_scopes_reexecuted=0))
    items=cases();input_path=out/'inputs.json';source_path=out/'source-original.json'
    if source_path.exists():
        assert json.loads(input_path.read_text())==items,'refuse to change saved original inputs'
        original=json.loads(source_path.read_text())
    else:
        save(input_path,items);original=originals(items,out)
    # All real original results exist on disk before C compilation/execution.
    build=out/'build';build.mkdir(exist_ok=True)
    cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
         str(b.HERE/'sptm_bootargs_source.c'),'-o',str(build/'bootargs_source.so')]
    proc=subprocess.run(cmd,text=True,capture_output=True,env=dict(os.environ,TMPDIR=str(build)))
    save(build/'build.json',dict(command=cmd,returncode=proc.returncode,stdout=proc.stdout,stderr=proc.stderr))
    assert proc.returncode==0,proc.stderr
    lib=C.CDLL(str(build/'bootargs_source.so'))
    lib.vm_sptm_bootargs_source_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(LayoutC),Write,C.c_void_p,C.POINTER(Result)]
    lib.vm_sptm_bootargs_source_reference.restype=C.c_int
    rows=[]
    for item,source in zip(items,original['cases']):
        assert item['name']==source['name'];actual=run_c(lib,item);errors=[]
        if actual['result']['status']!=item['expected_C_status']:errors.append('C status')
        if source['writes']!=actual['writes']:errors.append('full publication bytes/address')
        if (source['status']=='WRITTEN')!=(item['expected_C_status']==0):errors.append('original pending/returned')
        if 'expected_missing'in item:
            expected=item['expected_missing'];pending=source['pending']
            if [pending['offset'],pending['width'],pending['available']]!=expected:errors.append('original first missing field')
            if [actual['result'][k]for k in ('missing_offset','missing_width','available')]!=expected:errors.append('C first missing field')
        if source['writes']:
            raw=bytes.fromhex(item['raw']);wire=bytes.fromhex(actual['writes'][0]['data'])
            rev=actual['result']['revision'];allowed=set()
            for name,o,n in b.fields(rev):
                if name in ('virt_base','phys_base','mem_size','top_of_kernel_data','devtree')or name.startswith('padding'):allowed.update(range(o,o+n))
                elif raw[o:o+n]!=wire[o:o+n]:errors.append('inherited '+name+' changed')
            if any(x!=y and i not in allowed for i,(x,y)in enumerate(zip(raw,wire))):errors.append('unexpected changed wire bytes')
        row=dict(name=item['name'],**actual,errors=errors);rows.append(row)
        save(out/(item['name']+'-comparison.json'),dict(input=item,original=source,independent_C=row))
    missing=original['private_tba_missing_height'];unknown=original['private_tba_unsupported_revision']
    private_ok=(missing['status']=='PENDING'and not missing['writes']and 'height'in missing['pending']['detail']and
                unknown['status']=='PENDING'and not unknown['writes'])
    result=dict(status='PASS_SPTM_BOOTARGS_SOURCE'if private_ok and all(not r['errors']for r in rows)else'FAIL',
                raw_cases=rows,private_original_cases=2,private_cases_ok=private_ok,
                complete_publications=sum(bool(r['writes'])for r in rows),
                published_bytes=sum(w['length']for r in rows for w in r['writes']),
                native_boot_admission=False,continuous_loader_complete=False,
                C_uses_original_completed_output=False,old_passed_scopes_reexecuted=0)
    save(out/'checks.json',result)
    print(json.dumps({k:v for k,v in result.items()if k!='raw_cases'}))
    if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
