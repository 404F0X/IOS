"""New source-first oslog transformations, partial objects and C rebuilds."""
from __future__ import annotations
import argparse,ctypes as C,json,os,subprocess
from pathlib import Path
import sptm_adt_oslog_source as s
import sptm_adt_source as a
import sptm_adt_source_check as ac
U=C.c_uint64
Snapshot=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(C.c_uint8),C.c_size_t)
class Result(C.Structure):
    _fields_=[('wire',ac.Result)]+[(k,U)for k in ('matches','names_updated','ranges_updated','error_node_offset')]+[(k,C.c_uint32)for k in ('status','transformed','snapshot_retired','published')]
def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
def ranges(n):return bytes(0x80+i%0x7f for i in range(n))
def node(name,names=None,span=None,children=()):
    props={'name':name.encode()+b'\0'}
    if names is not None:props['segment-names']=names.encode()+b'\0'
    if span is not None:props['segment-ranges']=bytes(span)
    return a.encode_node(props,children)
def root(children,own_names=None,own_ranges=None):
    return node('device-tree',children=[node('arm-io',own_names,own_ranges,children)])
def cases():
    deep=node('deep','__OS_LOG',ranges(32))
    nub=node('nub0','__OS_LOG;C',ranges(64),[deep])
    fw=node('fw0','A;__OS_LOG;B;__OS_LOG',ranges(128),[nub])
    missing_but_unused=node('no-log','A;B',None)
    solo=node('solo','__OS_LOG',ranges(32))
    traversal=root([fw,missing_but_unused,solo],own_names='__OS_LOG',own_ranges=ranges(32))
    mismatch=root([node('short','A;B;__OS_LOG',ranges(40)),node('tiny','__OS_LOG;A',ranges(10))])
    partial=root([node('first','__OS_LOG',ranges(32)),node('missing','__OS_LOG;B',None),node('later','__OS_LOG',ranges(32))])
    none=root([node('empty','__OS_LOG;X',b'')])
    template=s.P/'firmware/DeviceTree.j717ap.im4p.payload'
    rows=[]
    for name,raw,status,attempts in [('actual-T8132-template',template.read_bytes(),0,None),
        ('first-match-two-level-traversal',traversal,0,3),
        ('mismatched-short-ranges-clamp',mismatch,0,2),
        ('missing-range-retains-earlier-and-current-names',partial,4,2),
        ('empty-range-None-slice-retains-name-update',none,5,1)]:
        rows.append(dict(name=name,raw=raw.hex(),expected_status=status,attempts=attempts,
                         address=0x3008400000,capacity=0x4c000,native_finalDT=False))
    return rows

def originals(items,out):
    rows=[]
    for c in items:
        transformed=s.source_transform(bytes.fromhex(c['raw']))
        published=s.source_publish(transformed,address=c['address'],capacity=c['capacity'])
        rows.append(dict(name=c['name'],transform=s.record(transformed),publication=published))
    result=dict(source=s.original_method()[1],cases=rows)
    save(out/'source-original.json',result);return result

def load_library(path):
    lib=C.CDLL(str(path))
    lib.vm_sptm_adt_oslog_source_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(ac.Layout),Snapshot,C.c_void_p,ac.Write,C.c_void_p,C.POINTER(Result)]
    lib.vm_sptm_adt_oslog_source_reference.restype=C.c_int
    lib.vm_sptm_adt_oslog_transform.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,Snapshot,C.c_void_p,C.POINTER(Result)]
    lib.vm_sptm_adt_oslog_transform.restype=C.c_int
    return lib

def reference(raw,lib,*,layout=None,recipient_write=None):
    """Return the actual C-owned transformed snapshot and retirement result.

    Passing layout selects transform+build+publication; None is pure transform.
    A partial snapshot is diagnostic only and remains tagged by nonzero status.
    """
    array=(C.c_uint8*len(raw)).from_buffer_copy(raw);result=Result();snapshots=[];writes=[]
    @Snapshot
    def snapshot(context,data,length):snapshots.append(C.string_at(data,length));return 1
    @ac.Write
    def write(context,address,data,length):
        value=C.string_at(data,length)
        if recipient_write is not None and not recipient_write(address,value):return 0
        writes.append(dict(address=address,length=length,data=value.hex()));return 1
    if layout is None:lib.vm_sptm_adt_oslog_transform(array,len(raw),snapshot,None,C.byref(result))
    else:
        dt=ac.Layout(**layout)
        lib.vm_sptm_adt_oslog_source_reference(array,len(raw),C.byref(dt),snapshot,None,write,None,C.byref(result))
    return dict(result={k:getattr(result,k)for k,_ in Result._fields_ if k!='wire'},
                wire={k:getattr(result.wire,k)for k,_ in ac.Result._fields_},
                snapshots=[v.hex()for v in snapshots],writes=writes)

def source_assertions(c,expected):
    t=expected['transform']
    # Initial observer used upstream walk_tree, which omits these nubs. Read
    # the already saved complete original snapshot; do not rerun the method.
    adt=a.original_functions()[0];tree=adt.ADTNode(adt.ADTNodeStruct.parse(bytes.fromhex(t['raw'])))
    states={row['path']:row['properties']for row in s.segment_state(tree)}
    states.update({row['path']:row['properties']for row in t['after']})
    base='/device-tree/arm-io/'
    if c['name']=='first-match-two-level-traversal':
        assert states[base+'fw0']['segment-names']['value']=='A;B;__OS_LOG'
        assert states[base+'fw0/nub0']['segment-names']['value']=='C'
        assert states[base+'fw0/nub0/deep']['segment-names']['value']=='__OS_LOG'
        assert states['/device-tree/arm-io']['segment-names']['value']=='__OS_LOG'
        assert states[base+'solo']['segment-names']['value']==''
        assert 'segment-ranges'not in states[base+'no-log']
    elif c['name']=='mismatched-short-ranges-clamp':
        assert len(bytes.fromhex(states[base+'short']['segment-ranges']['data']))==40
        assert states[base+'tiny']['segment-ranges']['data']==''
    elif c['name']=='missing-range-retains-earlier-and-current-names':
        assert t['pending']['kind']=='AttributeError'
        assert states[base+'first']['segment-names']['value']==''
        assert states[base+'first']['segment-ranges']['data']==''
        assert states[base+'missing']['segment-names']['value']=='B'
        assert states[base+'later']['segment-names']['value']=='__OS_LOG'
    elif c['name']=='empty-range-None-slice-retains-name-update':
        assert t['pending']['kind']=='TypeError'
        assert states[base+'empty']['segment-names']['value']=='X'
        assert states[base+'empty']['segment-ranges']['type']=='NoneType'

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,default=s.Q/'sptm-adt-oslog-source');arg=parser.parse_args()
    out=arg.output.resolve();assert out.is_dir(),'root-provided Q-to-G directory required'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='actual original _remove_oslog and independent C using existing wire tree implementation match traversal, first-match removal,32-byte Python slicing and partial mutations before errors',
        expected='realT8132 template plus explicit raw trees match complete/partial object snapshots and boot publication; missing/None ranges stop after prior names assignment; mismatched counts clamp rather than reject',
        reject='recursive removal beyond two levels, removal of all duplicate names, invented range validation, lost partial state, C uses original completed output, or mismatched snapshots/publication',
        native_finalDT=False,old_passed_scopes_reexecuted=0))
    items=cases();saved=out/'source-original.json'
    if saved.exists():assert json.loads((out/'inputs.json').read_text())==items;source=json.loads(saved.read_text())
    else:save(out/'inputs.json',items);source=originals(items,out)
    # Preserve all real original source results before compiling or running C.
    build=out/'build';build.mkdir(exist_ok=True)
    cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(s.HERE/'sptm_adt_oslog_source.c'),'-o',str(build/'adt_oslog_source.so')]
    proc=subprocess.run(cmd,text=True,capture_output=True,env=dict(os.environ,TMPDIR=str(build)))
    save(build/'build.json',dict(command=cmd,returncode=proc.returncode,stdout=proc.stdout,stderr=proc.stderr));assert proc.returncode==0,proc.stderr
    lib=load_library(build/'adt_oslog_source.so');rows=[]
    for c,expected in zip(items,source['cases']):
        source_assertions(c,expected)
        previous=out/(c['name']+'-C.json')
        if previous.exists()and not json.loads(previous.read_text())['errors']:
            actual=json.loads(previous.read_text()) # unchanged C/input: reuse passed case
        else:actual=reference(bytes.fromhex(c['raw']),lib,layout=dict(address=c['address'],capacity=c['capacity'],known_address=1,known_capacity=1))
        errors=[]
        t=expected['transform'];r=actual['result'];attempts=t['stdout'].count('Removing __OS_LOG from ')
        if r['status']!=c['expected_status']:errors.append('C status')
        if bool(r['transformed'])!=(t['status']=='TRANSFORMED'):errors.append('source transform completion')
        wanted=[]if t['raw']is None else[t['raw']]
        if actual['snapshots']!=wanted:errors.append('full retained object serialization')
        if actual['writes']!=expected['publication']['writes']:errors.append('full boot publication')
        if r['matches']!=attempts or r['names_updated']!=attempts:errors.append('source names assignment prefix')
        expected_ranges=attempts if c['expected_status']==0 else attempts-1
        if r['ranges_updated']!=expected_ranges:errors.append('source range assignment prefix')
        if c['attempts']is not None and attempts!=c['attempts']:errors.append('expected first-match attempts')
        row=dict(name=c['name'],result=r,wire=actual['wire'],snapshot_bytes=[len(v)//2 for v in actual['snapshots']],publication_bytes=[w['length']for w in actual['writes']],original_pending=t['pending'],errors=errors)
        rows.append(row);save(out/(c['name']+'-C.json'),dict(**row,snapshots=actual['snapshots'],writes=actual['writes']))
    result=dict(status='PASS_SPTM_ADT_OSLOG_SOURCE'if all(not r['errors']for r in rows)else'FAIL',cases=rows,
                original_method=s.original_method()[1],C_reuses_existing_wire_tree=True,
                C_uses_original_completed_output=False,native_finalDT=False,old_passed_scopes_reexecuted=0)
    save(out/'checks.json',result);print(json.dumps(dict(status=result['status'],cases=len(rows),matches=sum(r['result']['matches']for r in rows),retained_snapshots=sum(len(r['snapshot_bytes'])for r in rows),publications=sum(bool(r['publication_bytes'])for r in rows))))
    if result['status']=='FAIL':
        print(json.dumps([r for r in rows if r['errors']]));raise SystemExit(1)
if __name__=='__main__':main()
