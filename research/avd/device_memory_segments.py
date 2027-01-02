"""Actual segment consumers of the completed fresh-allocation AVD object.

Reuses general_descriptor and general_descriptor_dma readable C and their saved
target-word maps. A native entry remains stopped at the missing guard. A named
functional ABI supplies a software guard and an opaque unused mapper token.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path

import unicorn
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

from accessor import State,NeedInput,blend
import general_descriptor as d
import general_descriptor_dma as dma
from community_provider import Image,B
from community_packet import IA,registers,authenticate48
from community_irq_copy import IB,DA,sign
from device_memory_init import OBJECT,SIZE

STACK=0x762B00
RETURN=0x7FFF9700
KEYS=dict(IA=IA,IB=IB,DA=DA)
DISASSEMBLER=Cs(CS_ARCH_ARM64,CS_MODE_ARM)


class SegmentState(State):
    """Own fresh-object state, immutable descriptor and target literal table."""
    def __init__(self,memory,literal):
        super().__init__(memory=copy.deepcopy(memory),
            provenance='own fresh-allocation AVD physical object; explicit segment consumer ABI')
        self.literal=literal

    def load(self,address,width,pc):
        if dma.END<=address and address+width<=dma.END+len(self.literal):
            if pc!=B+0x866314C or width!=4:
                raise NeedInput('unbound_DMA_literal_read',pc=pc,address=address,width=width)
            value=int.from_bytes(self.literal[address-dma.END:address-dma.END+width],'little')
            self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value))
            return value
        return super().load(address,width,pc)

    def store(self,address,width,value,pc):
        if not (0x762000<=address and address+width<=0x763000 or
                0x5A0000<=address and address+width<=0x5A0100):
            raise NeedInput('write_backing',pc=pc,address=address,width=width)
        super().store(address,width,value,pc)

    def authenticate(self,key,raw,modifier,pc):
        value,ok=authenticate48(raw,modifier,*KEYS[key],algorithm='qarma5',version='base')
        if not ok:raise NeedInput('authentication',pc=pc,key=key,raw=raw,modifier=modifier)
        self.trace.append(dict(op='authentication_input',pc=pc,key=key,
            raw=raw,modifier=modifier,result=value))
        return value


def raw_target(code,incoming,state,*,boundary=RETURN):
    """Indexed-load-capable Unicorn caller for the already bound target maps."""
    uc=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(address):
        page=address&~0xfff
        if page not in pages:uc.mem_map(page,4096);pages.add(page)
    for pc,word in code.items():admit(pc);uc.mem_write(pc,word)
    # Keep code-first / RAM-overwrites-code semantics and the same page set,
    # while avoiding one Unicorn FFI call for every byte of a large Bus.
    memory_start=None;memory_chunk=bytearray()
    for address in sorted(state.memory):
        admit(address)
        if memory_chunk and address!=memory_start+len(memory_chunk):
            uc.mem_write(memory_start,bytes(memory_chunk));memory_chunk=bytearray()
        if not memory_chunk:memory_start=address
        memory_chunk.append(state.memory[address])
    if memory_chunk:uc.mem_write(memory_start,bytes(memory_chunk))
    for address in (0x762000,0x5A0000,boundary):admit(address)
    for j,value in enumerate(incoming['x']):uc.reg_write(getattr(A,f'UC_ARM64_REG_X{j}'),value)
    for j,value in enumerate(incoming['q']):uc.reg_write(getattr(A,f'UC_ARM64_REG_Q{j}'),value)
    for name in ('sp','nzcv','fpcr','fpsr'):
        uc.reg_write(getattr(A,'UC_ARM64_REG_'+name.upper()),incoming[name])
    trace=[];events=[];stop=None;pre=None
    def halt(detail):
        nonlocal stop
        if stop is None:stop=detail
        uc.emu_stop()
    def x(index):return 0 if index==31 else uc.reg_read(getattr(A,f'UC_ARM64_REG_X{index}'))
    def setx(index,value):
        if index!=31:uc.reg_write(getattr(A,f'UC_ARM64_REG_X{index}'),value)
    def instruction(machine,pc,size,user):
        nonlocal pre
        pre=registers(uc)
        if pc==boundary:halt(dict(kind='returned',pc=pc));return
        if pc not in code:halt(dict(kind='unbound_code',pc=pc));return
        if len(trace)>=3000:halt(dict(kind='instruction_budget',pc=pc));return
        row=code[pc];word=int.from_bytes(row,'little')
        decoded=next(DISASSEMBLER.disasm(row,pc));op=decoded.mnemonic
        trace.append(dict(pc=pc,bytes=row.hex()))
        if op=='mrs':halt(dict(kind='system_register',pc=pc,operand=decoded.op_str));return
        if op=='pacibsp':
            value=sign(x(30),uc.reg_read(A.UC_ARM64_REG_SP),IB)
            setx(30,value);uc.reg_write(A.UC_ARM64_REG_PC,pc+4)
            events.append(dict(pc=pc,op=op,value=value))
        elif op in ('autda','blraa','braa','retab'):
            if op=='autda':pointer,modifier,key=x(word&31),x(word>>5&31),'DA'
            elif op=='retab':pointer,modifier,key=x(30),uc.reg_read(A.UC_ARM64_REG_SP),'IB'
            else:pointer,modifier,key=x(word>>5&31),x(word&31),'IA'
            try:value=state.authenticate(key,pointer,modifier,pc)
            except NeedInput as exc:halt(exc.detail);return
            events.append(dict(pc=pc,op=op,authenticated=True,result=value))
            if op=='autda':setx(word&31,value);uc.reg_write(A.UC_ARM64_REG_PC,pc+4)
            else:
                if op=='blraa':setx(30,pc+4)
                uc.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        try:observed=state.load(address,width,uc.reg_read(A.UC_ARM64_REG_PC))
        except NeedInput as exc:halt(exc.detail);return
        uc.mem_write(address,observed.to_bytes(width,'little'))
    def write(machine,kind,address,width,value,user):
        try:state.store(address,width,value,uc.reg_read(A.UC_ARM64_REG_PC))
        except NeedInput as exc:halt(exc.detail)
    uc.hook_add(unicorn.UC_HOOK_CODE,instruction)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ,read)
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE,write)
    def absent_page(machine,kind,address,width,value,user):
        admit(address);admit(address+width-1);return True
    uc.hook_add(unicorn.UC_HOOK_MEM_READ_UNMAPPED,absent_page)
    try:uc.emu_start(incoming['pc'],0)
    except unicorn.UcError as exc:
        if stop is None:stop=dict(kind='unicorn_error',pc=uc.reg_read(A.UC_ARM64_REG_PC),error=str(exc))
    blocked=stop['kind'] in ('memory','write_backing','authentication','system_register')
    snapshot_memory=getattr(state,'snapshot_memory',None)
    result=dict(frame=pre if blocked else registers(uc),stop=stop,
        retired_instructions=len(trace)-int(blocked),trace=trace,
        architecture_events=events,accesses=copy.deepcopy(state.trace))
    if callable(snapshot_memory):result['memory']=snapshot_memory()
    return result


def frame_at(base,entry,args,sp=STACK):
    frame=copy.deepcopy(base);frame['pc']=entry;frame['sp']=sp;frame['x'][30]=RETURN
    for index,value in args.items():frame['x'][index]=value
    return frame


def get_segment(state,base_frame,code,offset,length_pointer):
    """Execute target getPhysicalSegment(own fresh object, offset, out, 0x800).

    Returns address+length, the complete stopped/returned Frame and provenance.
    The caller supplies the documented functional consumer ABI in its own State.
    """
    state.trace=[]
    incoming=frame_at(base_frame,d.ENTRY,{0:OBJECT,1:offset,2:length_pointer,3:0x800})
    result=raw_target(code,incoming,state)
    result.update(incoming_frame=incoming,request=dict(descriptor=OBJECT,offset=offset,
        length_pointer=length_pointer,options=0x800),
        provenance='fresh-allocation physical descriptor, not native registry publication')
    if result['stop']['kind']=='returned':
        result['address']=result['frame']['x'][0]
        result['length']=int.from_bytes(bytes(state.memory[length_pointer+j]for j in range(8)),'little')
    if 'memory' not in result:
        result['memory']=[dict(address=a,value=v)for a,v in sorted(state.memory.items())]
    return result


def read_segment_from_checkpoint(checkpoint,bindings,offset):
    """Reusable address+length API; executes only the requested new query.

    checkpoint is this experiment's full/nonzero-offset/end/beyond JSON, which
    retains the explicitly declared functional inputs and own object bytes.
    """
    saved=json.loads(Path(checkpoint).read_text())
    source=json.loads(Path(bindings).read_text())
    if saved.get('provenance')!='fresh-allocation physical descriptor, not native registry publication':
        raise ValueError('own fresh-object segment consumer checkpoint required')
    state=SegmentState({r['address']:r['value']for r in saved['memory']},
        bytes.fromhex(source['jump_table']))
    code={r['pc']:bytes.fromhex(r['bytes'])for r in source['code']}
    return get_segment(state,saved['incoming_frame'],code,offset,0x5A0080)


def run(args):
    global DISASSEMBLER
    output=args.output;output.mkdir(parents=True,exist_ok=True)
    saved=json.loads(args.previous.read_text());base=saved['frame']
    memory={r['address']:r['value']for r in saved['memory']}
    body=bytes(memory[OBJECT+j]for j in range(SIZE))
    assert body[0x8C]==1 and int.from_bytes(body[0x20:0x24],'little')==0x920
    total=int.from_bytes(body[0x50:0x58],'little');pa=int.from_bytes(body[0x78:0x80],'little')
    image=Image(args.kernel);DISASSEMBLER=image.md
    code={};receipts=[]
    for directory in (args.descriptor_map,args.dma_map):
        receipt=json.loads((directory/'source-receipt.json').read_text());receipts.append(receipt)
        for function in receipt['functions']:
            for pc,word,mnemonic,operands in function['words']:
                address=int(pc,16);raw=bytes.fromhex(word)
                assert image.read(address,4)==raw
                code[address]=raw
    table=dma.table_from_map(args.dma_map)
    assert image.read(dma.END,len(table))==table
    for a,z in ((0x85F44F8,0x85F4544),(0x866BFF8,0x866C02C)):
        for row in image.window(a,z):code[row['pc']]=bytes.fromhex(row['bytes'])
    fixups=[]
    for slot,target,div in ((0x90,dma.ENTRY,0xA8A7),(0x98,d.ENTRY,0x649A)):
        f=image.fixup(B+0x7A9B580+slot)
        assert (f['target'],f['diversity'],f['auth'],f['key'],f['addrdiv'])==(target,div,1,0,1)
        encoded=sign(target,blend(f['field'],div),IA).to_bytes(8,'little')
        for j,v in enumerate(encoded):memory[f['field']+j]=v
        fixups.append(f)
    (output/'target-bindings.json').write_text(json.dumps(dict(
        reused_maps=[str(args.descriptor_map),str(args.dma_map)],
        new_method_fixups=fixups,jump_table=table.hex(),
        code=[dict(pc=pc,bytes=word.hex())for pc,word in sorted(code.items())],
        public_sources=['IOMemoryDescriptor.cpp:3347..3473 getPhysicalSegment',
            'IOMemoryDescriptor.cpp DMA first-segment operation',
            'IODeviceTreeSupport.cpp:1408..1421 parent physical base and subrange'],
        descriptor_origin=str(args.previous)),indent=2)+'\n')
    strict=SegmentState(memory,table)
    strict_result=get_segment(strict,base,code,0,0x5A0000)
    assert strict_result['stop']==dict(kind='memory',pc=B+0x8662E48,address=d.GUARD,
        width=8,first_missing=d.GUARD)
    (output/'native-runtime-guard-stop.json').write_text(json.dumps(strict_result,indent=2)+'\n')
    abi=dict(provenance='NEW_FUNCTIONAL_SEGMENT_CONSUMER_ABI',
        software_stack_guard=dict(address=d.GUARD,value=args.guard),
        opaque_cached_mapper=dict(address=d.MAPPER,value=args.cached_mapper,
            body='absent; MapperNone descriptor prevents dereference'),
        native_runtime_values='absent; strict native entry Frame retained separately',
        system_mapper='IOMapper::gSystem@ab3f2c0 remains absent; actual fMapped=0 skips read',
        object=OBJECT,object_origin='completed fresh-allocation branch only',
        software_pac_keys={k:list(v)for k,v in KEYS.items()},
        query_stack=STACK,return_pc=RETURN,query_options=0x800,
        physical_semantics='address is physical, no IOVA/VA mapping provided')
    (output/'functional-abi.json').write_text(json.dumps(abi,indent=2)+'\n')
    for address,value in ((d.GUARD,args.guard),(d.MAPPER,args.cached_mapper)):
        assert not any(address+j in memory for j in range(8))
        for j,v in enumerate(value.to_bytes(8,'little')):memory[address+j]=v
    state=SegmentState(memory,table);cases=[];models=[]
    for name,offset,outptr in (('full',0,0x5A0000),('nonzero-offset',0x4000,0x762E08),
            ('end',total,0x5A0010),('beyond',total+1,0x5A0018)):
        before=copy.deepcopy(state.memory)
        result=get_segment(state,base,code,offset,outptr)
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        assert result['stop']==dict(kind='returned',pc=RETURN),result['stop']
        expected=(pa+offset,total-offset)if offset<total else (0,0)
        assert (result['address'],result['length'])==expected
        model=SegmentState(before,table)
        dma.bind_first_segment(model,library=args.dma_library,map_directory=args.dma_map)
        value=d.get_physical_segment(model,OBJECT,offset,outptr,0x800,
            stack_pointer=STACK,library=args.descriptor_library)
        model_length=int.from_bytes(bytes(model.memory[outptr+j]for j in range(8)),'little')
        assert (value,model_length)==expected
        assert all(state.memory[a]==v for a,v in before.items()if not 0x762000<=a<0x763000
            and not outptr<=a<outptr+8)
        assert bytes(state.memory[OBJECT+j]for j in range(SIZE))==body
        assert not any(dma.SYSTEM+j in state.memory for j in range(8))
        assert not any(r.get('address')==dma.SYSTEM for r in result['accesses'])
        cases.append(dict(name=name,offset=offset,address=value,length=model_length,
            retired_instructions=result['retired_instructions']))
        models.append(dict(name=name,address=value,length=model_length,trace=model.trace))
    # The previous nonzero query wrote its actual output length at SP+8.
    # The real DT caller now derives its offset from the actual parent segment.
    state.trace=[]
    incoming=frame_at(base,B+0x85F44F8,{21:OBJECT,24:cases[1]['address']},sp=0x762E00)
    connected=raw_target(code,incoming,state)
    connected.update(incoming_frame=incoming,component_abi=dict(
        provenance='NEW_DT_PARENT_SUBRANGE_CONSUMER_OF_ACTUAL_SEGMENT_RESULTS',
        parent=OBJECT,child_physical=cases[1]['address'],
        child_length_at_sp8='written by actual preceding nonzero getPhysicalSegment',
        native_registry_selection='pending; this is a functional parent/request pair'),
        memory=[dict(address=a,value=v)for a,v in sorted(state.memory.items())])
    (output/'dt-parent-subrange-connection.json').write_text(json.dumps(connected,indent=2)+'\n')
    assert connected['stop']==dict(kind='memory',pc=B+0x866C024,address=B+0x7AE6A0C,
        width=4,first_missing=B+0x7AE6A0C),connected['stop']
    assert [connected['frame']['x'][r]for r in (22,21,20,19)]==[OBJECT,0x4000,total-0x4000,0]
    assert any(r['pc']==B+0x85F4528 and r['authenticated']for r in connected['architecture_events'])
    assert bytes(state.memory[OBJECT+j]for j in range(SIZE))==body
    assert not any(dma.SYSTEM+j in state.memory for j in range(8))
    preserved=json.loads(args.preserved_frames.read_text())
    (output/'retained-native-frames.json').write_text(json.dumps(preserved,indent=2)+'\n')
    (output/'readable-C-results.json').write_text(json.dumps(models,indent=2)+'\n')
    summary=dict(status='PASS_FRESH_PHYSICAL_SEGMENTS_AND_REAL_DT_SUBRANGE_CALL',
        applicable_revision=0x198,segment_interface='get_segment(state,base_frame,code,offset,length_pointer)',
        source='same completed fresh-allocation object590000; actual native property type pending',
        cases=cases,raw_readable_C_equal=True,native_runtime_stop=strict_result['stop'],
        new_retired_instructions=strict_result['retired_instructions']+
            sum(c['retired_instructions']for c in cases)+connected['retired_instructions'],
        dt_connection=dict(parent=OBJECT,offset=0x4000,length=total-0x4000,
            child_physical=cases[1]['address'],stop=connected['stop']),
        system_mapper_read=False,mapper_dereferences=0,DART_IOVA_produced=False,
        old_cases_executed=0,next_dependency='IOSubMemoryDescriptor runtime typed-view kt_size@7ae6a0c; native registry parent and real runtime guard/cache still pending')
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    (output/'check.json').write_text(json.dumps(dict(status='PASS',
        checks=['four actual target segment returns match reused readable C',
            'actual DMA virtual method authentication and unmapped physical walk',
            'real DT caller consumes actual segment result and produced output length',
            'readonly initialized object and missing gSystem preserved',
            'native runtime and typed-view stops retain preissue Frames'],
        old_cases_executed=0,additional_guest_instructions_executed=0),indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','previous','preserved-frames','descriptor-map','dma-map',
              'descriptor-library','dma-library','output'):
        p.add_argument('--'+n,type=Path,required=True)
    for n in ('guard','cached-mapper'):p.add_argument('--'+n,type=lambda x:int(x,0),required=True)
    run(p.parse_args())
