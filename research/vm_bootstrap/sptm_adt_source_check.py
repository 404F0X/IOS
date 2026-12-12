"""Fresh original ADT publication blocks followed by independent C rebuilding."""
from __future__ import annotations
import argparse,ctypes as C,json,os,struct,subprocess
from pathlib import Path
import sptm_adt_source as s
U=C.c_uint64
class Layout(C.Structure):_fields_=[('address',U),('capacity',U),('known_address',C.c_uint32),('known_capacity',C.c_uint32)]
class Edit(C.Structure):_fields_=[('path',C.c_char_p),('key',C.c_char_p),('data',C.POINTER(C.c_uint8)),('length',C.c_size_t),('kind',C.c_uint32)]
class Result(C.Structure):
    _fields_=[(k,U)for k in ('input_consumed','serialized_size','nodes','properties','missing_offset','missing_width','edit_index','write_address','write_size')]+[(k,C.c_uint32)for k in ('status','parsed','built')]
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.POINTER(C.c_uint8),C.c_size_t)
def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')

def cases():
    plan=json.loads((s.Q/'sptm-loader-plan/large-prefix.json').read_text())
    assert len(plan['memory_map'])==21 and plan['next_required_input']=='RTBuddySeg'
    source_props={'name':b'memory-map\0'}
    for key,pair in plan['memory_map'].items():source_props[key]=struct.pack('<QQ',*pair)
    source_map=s.encode_node(source_props)
    template_path=s.P/'firmware/DeviceTree.j717ap.im4p.payload'
    template=template_path.read_bytes()
    child=s.encode_node({'name':b'leaf\0','empty':b'','opaque':b'\xff'})
    chosen=s.encode_node({'name':b'chosen\0','opaque':b'\xf1'},[child])
    unused=s.encode_node({'name':b'unused\0','drop-me':b'\xf1\xf2\xf3'})
    tree=s.encode_node({'name':b'device-tree\0','probe':b'\xf1\x12\x34'},[chosen,unused])
    edits=[dict(path='/',key='probe',data='fffefdfcfbfa'),
           dict(path='/chosen',key='opaque',data='ffeeddccbbaa998877'),
           dict(path='/chosen/leaf',key='new-empty',data=''),
           dict(path='/unused',key='drop-me',kind='delete')]
    result=[]
    def add(name,raw,changes=(),status=0,**kw):
        result.append(dict(name=name,raw=raw.hex(),edits=list(changes),address=0x3008400000,
                           capacity=0x100000,expected_C_status=status,
                           native_boot_admission=False,**kw))
    add('source21-memory-map',source_map,input_source='all21 committed source-loader memory_map fields; analysis ADT input')
    add('real-T8132-template',template,input_source=str(template_path))
    changes=[dict(path='/chosen/memory-map',key=key,data=struct.pack('<QQ',*pair).hex())for key,pair in plan['memory_map'].items()]
    add('T8132-plus-source21-raw-property-edits',template,changes,input_source=str(template_path),edit_source='committed loader source prefix only; no RTBuddy/LPOL insertion')
    add('nested-length-change-empty-add-and-delete',tree,edits)
    add('capacity-insufficient',tree,edits,6);result[-1]['capacity']=0
    add('missing-source-capacity-field',tree,edits,7);result[-1]['capacity']=None
    add('missing-source-publish-address',tree,edits,8);result[-1]['address']=None
    add('missing-required-name-property',s.encode_node({'opaque':b'xyz'}),(),2)
    add('missing-edit-node',tree,[dict(path='/missing',key='probe',data='00')],4)
    add('delete-missing-property',tree,[dict(path='/chosen',key='missing-property',kind='delete')],5)
    add('missing-wire-root-field',b'',(),1)
    add('publication-backing-unknown',tree,edits,9,reject_write=True)
    pad=bytearray(tree);at=pad.find(b'\xf1\x12\x34');assert at>=0 and pad[at+3]==0;pad[at+3]=0x7f
    add('original-property-padding-rebuild',pad)
    return result

def original(items,out):
    rows=[]
    for item in items:
        result=s.source_publish(bytes.fromhex(item['raw']),item['edits'],address=item['address'],capacity=item['capacity'],reject_write=item.get('reject_write',False))
        rows.append(dict(name=item['name'],**result))
    value=dict(source=s.original_functions()[3],cases=rows)
    save(out/'source-original.json',value);return value

def run_c(lib,item):
    raw=bytes.fromhex(item['raw']);array=(C.c_uint8*len(raw)).from_buffer_copy(raw)
    keep=[];edits=[]
    for edit in item['edits']:
        rawvalue=bytes.fromhex(edit.get('data',''));data=(C.c_uint8*len(rawvalue)).from_buffer_copy(rawvalue);keep.append(data)
        edits.append(Edit(edit['path'].encode(),edit['key'].encode(),data,len(rawvalue),1 if edit.get('kind')=='delete'else 0))
    vector=(Edit*len(edits))(*edits)
    layout=Layout(item['address']or 0,item['capacity']or 0,item['address']is not None,item['capacity']is not None)
    result=Result();writes=[]
    @Write
    def write(context,address,data,length):
        if item.get('reject_write',False):return 0
        writes.append(dict(address=address,length=length,data=C.string_at(data,length).hex()));return 1
    lib.vm_sptm_adt_source_reference(array,len(raw),vector,len(vector),C.byref(layout),write,None,C.byref(result))
    return dict(result={k:getattr(result,k)for k,_ in Result._fields_},writes=writes)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=s.Q/'sptm-adt-source');a=parser.parse_args()
    out=a.output.resolve();assert out.is_dir(),'root-provided Q-to-G result directory required'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='whole original ADT parse/build plus HV.start2327-2330 and independent C from original input wire tree/explicit edits produce identical full publication',
        expected='source21 map and actualT8132 template roundtrip; raw property length changes move child offsets; empty properties and child ordering rebuild; missing source fields/capacity/backing stop',
        reject='C receives original completed build, opaque finished output copied as a substitute for recursive rebuilding, mismatched full publication, or fabricated native finalDT/runtime blobs',
        native_boot_admission=False,continuous_loader_complete=False,old_passed_scopes_reexecuted=0))
    items=cases();inputs=out/'inputs.json';saved=out/'source-original.json'
    if saved.exists():
        assert json.loads(inputs.read_text())==items,'saved original inputs changed';source=json.loads(saved.read_text())
    else:save(inputs,items);source=original(items,out)
    # Preserve actual original results before the independent C is built/run.
    build=out/'build';build.mkdir(exist_ok=True)
    cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(s.HERE/'sptm_adt_source.c'),'-o',str(build/'adt_source.so')]
    proc=subprocess.run(cmd,text=True,capture_output=True,env=dict(os.environ,TMPDIR=str(build)))
    save(build/'build.json',dict(command=cmd,returncode=proc.returncode,stdout=proc.stdout,stderr=proc.stderr));assert proc.returncode==0,proc.stderr
    lib=C.CDLL(str(build/'adt_source.so'))
    lib.vm_sptm_adt_source_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(Edit),C.c_size_t,C.POINTER(Layout),Write,C.c_void_p,C.POINTER(Result)]
    lib.vm_sptm_adt_source_reference.restype=C.c_int
    rows=[]
    for item,expected in zip(items,source['cases']):
        assert item['name']==expected['name'];actual=run_c(lib,item);errors=[]
        if actual['result']['status']!=item['expected_C_status']:errors.append('C status')
        if actual['writes']!=expected['writes']:errors.append('full publication bytes/address')
        if (expected['status']=='PUBLISHED')!=(item['expected_C_status']==0):errors.append('original pending/published')
        if bool(actual['result']['parsed'])!=expected['parsed']:errors.append('original parse completion')
        if (actual['result']['serialized_size']if actual['result']['built']else None)!=expected['built_size']:errors.append('original completed build size')
        row=dict(name=item['name'],**actual,original_pending=expected['pending'],errors=errors);rows.append(row)
        save(out/(item['name']+'-comparison.json'),row)
    result=dict(status='PASS_SPTM_ADT_SOURCE'if all(not r['errors']for r in rows)else'FAIL',cases=rows,
                complete_publications=sum(bool(r['writes'])for r in rows),
                published_bytes=sum(w['length']for r in rows for w in r['writes']),
                native_boot_admission=False,native_finalDT=False,continuous_loader_complete=False,
                C_uses_original_completed_output=False,old_passed_scopes_reexecuted=0)
    save(out/'checks.json',result)
    print(json.dumps({k:v for k,v in result.items()if k!='cases'}))
    if result['status']=='FAIL':
        print(json.dumps([dict(name=r['name'],errors=r['errors'],source_pending=r['original_pending'])for r in rows if r['errors']]))
        raise SystemExit(1)
if __name__=='__main__':main()
