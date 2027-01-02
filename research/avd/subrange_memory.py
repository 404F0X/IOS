"""Complete new IOSubMemoryDescriptor branch over the produced AVD parent."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess

from community_provider import Image,B
from community_packet import execute,IA
from community_irq_copy import Missing,sign
from accessor import NeedInput,blend
from device_memory_segments import SegmentState,raw_target,frame_at
import general_descriptor as d
import general_descriptor_dma as dma

PARENT=0x590000
SUB=0x5B0000
SIZE=0x70
VTABLE=B+0x7A9B080
INIT=B+0x866B270
SEGMENT=B+0x866B59C
STACK=0x764E00
RETURN=0x7FFF9800


class SubState(SegmentState):
    def store(self,address,width,value,pc):
        if (0x5B0000<=address and address+width<=0x5B4000 or
            0x5C0000<=address and address+width<=0x5C0100 or
            0x764000<=address and address+width<=0x765000 or
            address==PARENT+8 and width==4):
            encoded=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            self.memory.update({address+j:v for j,v in enumerate(encoded)})
            self.trace.append(dict(op='store',pc=pc,address=address,width=width,
                value=int.from_bytes(encoded,'little')))
        else:super().store(address,width,value,pc)


class ConstructorBus:
    def __init__(self,state):self.state=state;self.memory=state.memory
    def read(self,pc,address,width):
        try:return self.state.load(address,width,pc)
        except NeedInput as exc:raise Missing(**exc.detail)from exc
    def write(self,pc,address,width,value):
        try:self.state.store(address,width,value,pc)
        except NeedInput as exc:raise Missing(**exc.detail)from exc


def body(state,address,size):return bytes(state.memory[address+j]for j in range(size))
def number_at(state,address,width):return int.from_bytes(body(state,address,width),'little')
def pack(result,state):
    return dict(result,memory=[dict(address=a,value=v)for a,v in sorted(state.memory.items())])


def build_model(path):
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(path),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(path.resolve()));U=C.c_uint64;P=C.POINTER(C.c_uint8)
    lib.subrange_init_fresh.argtypes=[P,P,U,U,U,C.c_uint32]
    lib.subrange_init_fresh.restype=C.c_int
    callback=C.CFUNCTYPE(U,C.c_void_p,U,U,C.c_uint32,C.POINTER(U))
    lib.subrange_segment.argtypes=[P,U,C.POINTER(U),C.c_uint32,callback,C.c_void_p]
    lib.subrange_segment.restype=U
    return lib,callback


def run(args):
    output=args.output;output.mkdir(parents=True,exist_ok=True)
    saved=json.loads(args.previous.read_text());base=saved['frame']
    assert base['pc']==B+0x866C024
    assert [base['x'][r]for r in (22,21,20,19)]==[PARENT,0x4000,0x1400000,0]
    (output/'native-allocation-stop.json').write_text(json.dumps(saved,indent=2)+'\n')
    bindings=json.loads(args.bindings.read_text());literal=bytes.fromhex(bindings['jump_table'])
    state=SubState({r['address']:r['value']for r in saved['memory']},literal)
    original_parent=body(state,PARENT,0xB0)
    assert number_at(state,PARENT+8,4)==1
    code={r['pc']:bytes.fromhex(r['bytes'])for r in bindings['code']}
    image=Image(args.kernel);code_rows=[]
    for a,z in ((0x866C078,0x866C144),(0x866B270,0x866B390),
                (0x866B59C,0x866B644),(0x8580B5C,0x8580B8C),
                (0x85808F4,0x8580954),(0x865E834,0x865E840),
                (0x865E84C,0x865E858)):
        for row in image.window(a,z):
            code[row['pc']]=bytes.fromhex(row['bytes']);code_rows.append(row)
    code[0x764000]=b'';code[0x5C0000]=b''
    for address in (SUB,SUB+0x1000,SUB+0x2000,SUB+0x3000):code[address]=b''
    fixups=[]
    for field,target,div in ((VTABLE+0x128,INIT,0x2E),
            (VTABLE+0x98,SEGMENT,0x649A),
            (B+0x7A9B580+0x20,B+0x8580B5C,0x2E4A),
            (B+0x7A9B580+0x48,B+0x85808F4,0x5635),
            (B+0x7A9B580+0xC0,B+0x865E834,0x4579)):
        f=image.fixup(field)
        assert (f['target'],f['diversity'],f['auth'],f['key'],f['addrdiv'])==(target,div,1,0,1)
        signed=sign(target,blend(field,div),IA).to_bytes(8,'little')
        for j,v in enumerate(signed):state.memory[field+j]=v
        fixups.append(f)
    (output/'target-bindings.json').write_text(json.dumps(dict(vtable=VTABLE,
        size=SIZE,init=INIT,segment=SEGMENT,fixups=fixups,new_words=code_rows,
        source='xnu-xnu-10063.141.1/iokit/Kernel/IOSubMemoryDescriptor.cpp:65..107,123..146',
        parent_implementation='existing general_descriptor/general_descriptor_dma code and readable C'),indent=2)+'\n')
    abi=dict(provenance='NEW_POSTALLOCATION_ZERO_IOSUBMEMORYDESCRIPTOR_COMPONENT',
        size=SIZE,alignment=16,allocation='new explicitly zero-filled local storage; native kt_size/allocator still absent',
        inputs=dict(parent=PARENT,offset=base['x'][21],length=base['x'][20],direction=base['x'][19]),
        constructor='actual target vptr/refcount body, stop before metaclass counter',
        metaclass_counter=B+0xABA2B7C,kt_size=B+0x7AE6A0C,
        software_architecture='existing own functional AVD PAC/guard/cache ABI retained',
        retain='target parent retain->taggedRetain->CASAL; C model normal live refs increment contract',
        C_scope='fresh child only; retargeting/release of an existing parent remains outside this allocation ABI',
        fresh_query_stack=STACK,return_pc=RETURN,
        native_registry_selection='pending; functional parent/request pair only')
    (output/'allocation-abi.json').write_text(json.dumps(abi,indent=2)+'\n')
    lib,callback_type=build_model(output/'subrange_memory.so')
    cases=[]
    def store_result(name,result):
        (output/(name+'.json')).write_text(json.dumps(pack(result,state),indent=2)+'\n')
        cases.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
    def construct(address,name):
        assert not any(address+j in state.memory for j in range(SIZE))
        state.memory.update({address+j:0 for j in range(SIZE)})
        state.trace=[]
        incoming=frame_at(base,B+0x866C078,{0:address},sp=STACK)
        result=execute(code,incoming,ConstructorBus(state),boundaries=(B+0x866C0AC,))
        result.update(incoming_frame=incoming,component_abi=abi,accesses=copy.deepcopy(state.trace))
        assert result['stop']==dict(kind='component_boundary',pc=B+0x866C0AC)
        assert result['frame']['x'][10]==abi['metaclass_counter']
        assert not any(abi['metaclass_counter']+j in state.memory for j in range(4))
        store_result(name+'-constructor',result)
    def init_case(name,address,offset,length,*,native_tail=False):
        construct(address,name)
        child_before=body(state,address,SIZE);parent_before=body(state,PARENT,0xB0)
        model_child=(C.c_uint8*SIZE).from_buffer_copy(child_before)
        model_parent=(C.c_uint8*0xB0).from_buffer_copy(parent_before)
        expected=lib.subrange_init_fresh(model_child,model_parent,PARENT,offset,length,0)
        if native_tail:
            incoming=copy.deepcopy(base);incoming['pc']=B+0x866C0BC;incoming['x'][23]=address
            boundary=B+0x866C0FC
        else:
            incoming=frame_at(base,INIT,{0:address,1:PARENT,2:offset,3:length,4:0},sp=STACK)
            incoming['x'][30]=RETURN;boundary=RETURN
        state.trace=[];result=raw_target(code,incoming,state,boundary=boundary)
        result.update(incoming_frame=incoming,component_abi=abi)
        store_result(name+'-init',result)
        assert result['stop']==dict(kind='returned',pc=boundary),result['stop']
        assert result['frame']['x'][0]==expected
        assert body(state,address,SIZE)==bytes(model_child)
        assert body(state,PARENT,0xB0)==bytes(model_parent)
        if native_tail:
            assert any(e['pc']==B+0x866C0F8 and e.get('authenticated')for e in result['architecture_events'])
            state.trace=[]
            returned=raw_target(code,result['frame'],state,boundary=B+0x85F4544)
            store_result('factory-return-to-real-dt-caller',returned)
            assert returned['stop']==dict(kind='returned',pc=B+0x85F4544)
            assert returned['frame']['x'][0]==address
        return dict(name=name,object=address,offset=offset,length=length,
            result=expected,parent_retain_count=number_at(state,PARENT+8,4),
            object_hex=body(state,address,SIZE).hex())
    initialized=[]
    initialized.append(init_case('real-dt-range',SUB,0x4000,0x1400000,native_tail=True))
    initialized.append(init_case('past-parent-end-rejected',SUB+0x1000,0x4000,0x1400001))
    initialized.append(init_case('zero-length-at-parent-end',SUB+0x2000,0x1404000,0))
    initialized.append(init_case('short-child',SUB+0x3000,0x4000,0x8000))
    assert [r['result']for r in initialized]==[1,0,1,1]
    assert number_at(state,PARENT+8,4)==4
    expected_parent=bytearray(original_parent);expected_parent[8:12]=(4).to_bytes(4,'little')
    assert body(state,PARENT,0xB0)==bytes(expected_parent)
    segments=[]
    for name,child,offset,expected in (
            ('full',SUB,0,(0x3A0004000,0x1400000)),
            ('nonzero',SUB,0x8000,(0x3A000C000,0x13F8000)),
            ('end',SUB,0x1400000,(0,0)),('beyond',SUB,0x1400001,(0,0)),
            ('empty-child',SUB+0x2000,0,(0,0)),
            ('clipped-to-short-child',SUB+0x3000,0,(0x3A0004000,0x8000))):
        before=copy.deepcopy(state.memory);obj=(C.c_uint8*SIZE).from_buffer_copy(body(state,child,SIZE))
        model=SubState(before,literal);dma.bind_first_segment(model,
            library=args.dma_library,map_directory=args.dma_map)
        errors=[]
        @callback_type
        def read_parent(context,parent,translated,options,out_length):
            try:
                value=d.get_physical_segment(model,parent,translated,0x5C00F0,options,
                    stack_pointer=0x764A00,library=args.descriptor_library)
                out_length[0]=number_at(model,0x5C00F0,8);return value
            except BaseException as exc:errors.append(str(exc));return 0
        output_length=C.c_uint64(0xDEADBEEF)
        model_address=lib.subrange_segment(obj,offset,C.byref(output_length),0x800,read_parent,None)
        assert not errors,errors
        state.trace=[]
        incoming=frame_at(base,SEGMENT,{0:child,1:offset,2:0x5C0000,3:0x800},sp=STACK)
        incoming['x'][30]=RETURN
        result=raw_target(code,incoming,state,boundary=RETURN)
        result.update(incoming_frame=incoming,component_abi=abi)
        store_result(name+'-segment',result)
        assert result['stop']==dict(kind='returned',pc=RETURN),result['stop']
        actual=(result['frame']['x'][0],number_at(state,0x5C0000,8))
        assert actual==expected==(model_address,output_length.value)
        assert body(state,child,SIZE)==body(model,child,SIZE)
        assert body(state,PARENT,0xB0)==bytes(expected_parent)
        segments.append(dict(name=name,object=child,offset=offset,
            address=actual[0],length=actual[1],readable_C_equal=True))
    assert not any(B+0x7AE6A0C+j in state.memory for j in range(4))
    summary=dict(status='PASS_FULL_FRESH_IOSUB_INIT_AND_PARENT_SEGMENT_DELEGATION',
        applicable_revision=0x198,inputs=abi['inputs'],initialized=initialized,segments=segments,
        target_actual_parent_retain_count=4,parent_changes='only native retain count1->4',
        new_retired_instructions=sum(r['retired_instructions']for r in cases),cases=cases,
        native_allocation_stop_preserved=True,native_allocator_completed=False,
        native_registry_subrange_type='still pending actual registry parent selection',
        old_cases_executed=0,mapping_IOVA_produced=False,
        next_dependency='native typed kt_size/allocation and metaclass counters; actual registry OSArray/property publication or explicit DART mapping consumer')
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    (output/'check.json').write_text(json.dumps(dict(status='PASS',
        checks=['full target initSubRange matches source C whole child and parent object bytes',
            'target getLength/retain/taggedRetain CASAL/getTag authenticate and execute',
            'parent-boundary reject and empty terminal range follow target/source rules',
            'six target child segments agree with source C reusing actual parent C implementation',
            'real saved factory continuation returns child to original DT caller',
            'native kt_size and metaclass counts remain absent'],
        old_cases_executed=0,additional_guest_instructions_executed=0),indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','previous','bindings','descriptor-library','dma-library','dma-map','output'):
        p.add_argument('--'+n,type=Path,required=True)
    run(p.parse_args())
