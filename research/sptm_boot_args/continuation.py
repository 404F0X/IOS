"""New SPTMArgs constructor call on the correctly published loader-DT Bus.

The old CL4-entry probe had no runtime Bus, so it cannot acquire one after
the fact.  This component forks the saved fresh-loader lifecycle: its real
72924 DT publication is retained, not repeated.  Three explicitly declared
LAB suffix calls execute CL4 publication, its flag writer, and the real
75d50 BL into75e14.  Physical conversion/timer/handoff gaps remain strict.
"""
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm import startup
from research.sptm.owner_pac import OwnerPACArch,authenticate48
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.shared_export_words import WORDS as CONSTRUCTOR_WORDS
from research.sptm_startup_memory.post_counter_oracle import original
from research.recovery.sptm_loader_restore import overlays,relative_reference
from research.recovery.sptm_boot_base import jsonable
from research.txm_sptm_panic.panic_target import B,images,image_read
from research.txm_exception_entry.fresh_loader_publisher import restore as restore_loader
from research.txm_exception_entry.txm_entry_publisher import FreshLoaderPublisherArch,live_properties

ARGS=B+0xA5018
PHYSICAL_MISS={B+0x75EE0:'BootArgs.phys_base',B+0x75FA4:'BootKC-ro',B+0x76014:'BootKC-le'}
WRITTEN_FIELDS=((0,8),(8,8),(0x10,8),(0x18,8),(0x20,8),(0x28,8),
    (0x30,8),(0x38,4),(0x40,8),(0x48,8),(0x60,8))


class ConstructorContinuationArch(FreshLoaderPublisherArch):
    def admit_compiled_fetch(self,pc,token,state):
        super().admit_compiled_fetch(pc,token,state)
        if pc in PHYSICAL_MISS:
            self._stop(pc,'NEED_CONSTRUCTOR_PHYSICAL_REGION_'+PHYSICAL_MISS[pc])

    def target_mrs(self,pc,word,register):
        if not B+0x75E14<=pc<B+0x7615C:
            return super().target_mrs(pc,word,register)
        self._bound(pc)
        if self.code_words[pc-B][0]!=word:
            self._stop(pc,'NEED_TARGET_CONSTRUCTOR_MRS')
        if (pc,register)==(B+0x75E18,'s3_6_c15_c8_0'):
            # Pinned hv_sprr.c:1743-1745 produces exactly BIT(0) or zero
            # from the current component world's guarded state.
            value=int(self.state['guarded'])
        elif (pc,register)==(B+0x75E20,'s3_6_c15_c11_1'):
            value=self.genter_state['tpidr_gl2']
            if value!=self.caller.context['cpu_data_pointer']:
                self._stop(pc,'NEED_SAME_CONSTRUCTOR_CPU_BANK')
        elif (pc,register)==(B+0x7610C,'tpidr_el2'):
            value=self.counter_state['registers']['tpidr_el2']
        else:
            self._stop(pc,'NEED_CONSTRUCTOR_ARCHITECTURAL_READ_'+register)
        self.memory.domain._record(self.memory.actor,'constructor-current-component-bank-read',pc,None,8,
            register=register,value=value,provenance='same saved SPTM LAB architecture; pinned m1n1 semantics')
        return value


def install(p,arch,root):
    if not isinstance(arch,FreshLoaderPublisherArch) or p.route.a is not arch:
        raise ValueError('same fresh-loader SPTM Frame/Bus required')
    source=images(root)
    from capstone import Cs,CS_ARCH_ARM64
    decoder=Cs(CS_ARCH_ARM64,0)
    arch.__class__=ConstructorContinuationArch
    arch.code_words=dict(arch.code_words)
    arch.code_words.update(CONSTRUCTOR_WORDS)
    for lo,hi in ((0x74FE8,0x75034),(0x751A0,0x751D8),(0x75D50,0x75D54)):
        for i in decoder.disasm(image_read(source,B+lo,hi-lo),B+lo):
            arch.code_words[i.address-B]=(int.from_bytes(i.bytes,'little'),
                i.mnemonic+(' '+i.op_str if i.op_str else ''))
    arch.function_entries=tuple(sorted(set(arch.function_entries)|{0x75E24}))
    return arch


def new_suffix(p,pc,name):
    p.domain._record(p.memory.actor,'new-sptm-args-component-abi',None,None,0,
        name=name,entry=pc,previous_cursor=p.state['pc'],same_bus_cpu=True,
        original_enclosing_caller_connected=False,historical_backfill=False)
    p.state['pc']=pc


def phase(p,arch,pc,boundary,dt,*,mrs=None):
    new_suffix(p,pc,hex(pc-B))
    initial=copy.deepcopy(p.state)
    physical,stack=bytes(p.backing.data),bytes(p.backing.storages[0]['data'])
    try:
        result=startup.execute(p.route,p.token,pc-B,return_pc=boundary,limit=200000)
    finally:
        synchronize_component_pstate(arch)
    assert result==dict(status='RETURNED',pc=boundary)
    def architecture(u,address,word,text,reg):
        if mrs is None or address not in mrs:return False
        u.reg_write(reg('x'+str(word&31)),mrs[address]);u.reg_write(reg('pc'),address+4);return True
    raw=original(physical,stack,initial,p.backing.abi,arch.key_b,B+0x410000,
        dt,arch.code_words,boundary,architecture=architecture)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}
    assert raw['physical']==bytes(p.backing.data)
    assert raw['stack']==bytes(p.backing.storages[0]['data'])
    return raw,initial,physical,stack


U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class Property(C.Structure):_fields_=[('address',U),('size',C.c_uint32),('status',C.c_int32)]
Query=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.POINTER(Property))
Counter=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(U))
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('property',Query),('counter',Counter)]
class Result(C.Structure):_fields_=[('stop_pc',U),('physical',U),('object',U),('complete',C.c_uint32),('reserved',C.c_uint32)]


def readable(out,initial,dt,expected,cpu,boundary,raw):
    so=out/'continuation.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_suffix('.c')),
        str(ROOT/'research/sptm_startup_memory/shared_export.c')],check=True)
    lib=C.CDLL(str(so));lib.sptm_args_constructor_fields.argtypes=[C.POINTER(Services),U,U,C.POINTER(Result)]
    memory=bytearray(initial);writes=[];queries=[];errors=[]
    def get(address,size):
        if B<=address<=B+len(memory)-size:return bytes(memory[address-B:address-B+size])
        if B+0x410000<=address<=B+0x410000+len(dt)-size:
            return dt[address-(B+0x410000):address-(B+0x410000)+size]
        raise ValueError((hex(address),size))
    def integer(address,size=8):return int.from_bytes(get(address,size),'little')
    @Read
    def read(ctx,address,value,size):
        try:C.memmove(value,get(address,size),size);return 0
        except Exception as exc:errors.append(str(exc));return 2
    @Write
    def write(ctx,address,value,size):
        if not ARGS<=address<=ARGS+0x188-size:errors.append('write outside constructor object');return 2
        data=C.string_at(value,size);memory[address-B:address-B+size]=data
        writes.append((address,data));return 0
    @Query
    def query(ctx,name,out_property):
        name=get(name,32).split(b'\0',1)[0].decode();queries.append(name)
        cursor=integer(B+0x586F8);count=integer(cursor,4);cursor+=8
        for _ in range(count):
            key=get(cursor,32).split(b'\0',1)[0].decode();size=integer(cursor+32,4)
            if key==name:
                out_property[0]=Property(cursor+36,size,1);return 0
            cursor=(cursor+36+size+3)&~3
        out_property[0]=Property(0,0,-1);return 0
    services=Services(None,read,write,query,Counter());result=Result()
    rc=lib.sptm_args_constructor_fields(C.byref(services),B,cpu,C.byref(result))
    assert not errors and rc==1 and result.stop_pc==boundary and not result.complete
    assert memory[ARGS-B:ARGS-B+0x188]==expected[ARGS-B:ARGS-B+0x188]
    beats=lambda rows:[(address+i,value)for address,data in rows for i,value in enumerate(data)]
    target=[(address,bytes.fromhex(data))for _,pc,address,data in raw['writes']if ARGS<=address<ARGS+0x188]
    assert beats(writes)==beats(target)
    return dict(result='PASS',source_readable_complete_field_body=True,
        object_bytes_and_ordered_field_stores_match=True,stop=boundary,
        physical_input=result.physical,queries=queries,object_write_bytes=sum(len(v)for _,v in writes))


def restore(args):
    p,arch,saved=restore_loader(args)
    arch=install(p,arch,args.artifact_root)
    proof=saved['sptm_args_continuation']['pac_frame']
    sp=p.state['sp'];signed=p.backing.integer(sp+0x38)
    target,ok=authenticate48(signed,sp+0x40,arch.key_b['key_lo'],arch.key_b['key_hi'],
        algorithm=arch.key_b['algorithm'],version=arch.key_b['version'])
    assert ok and target==B+0x75D54 and signed==proof['signed_lr'] and sp+0x40==proof['modifier']
    signer=OwnerPACArch(arch.provider,arch.memory,arch.state,config=arch.key_b)
    signer.SIGN_PC=B+0x75E24;signer.SITES={B+0x75E24:arch.code_words[0x75E24][0]}
    signer.active_context=copy.deepcopy(signer._context(p.state['pc']))
    arch.local_signers[B+0x75E24]=[signer]
    return p,arch,saved


def run(args):
    p,arch,saved=restore_loader(args)
    arch=install(p,arch,args.artifact_root)
    args.out.mkdir(parents=True,exist_ok=False)
    dt=(args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    first=len(p.domain.events)
    # Existing target72924 publication is reused as already completed input.
    node,properties=live_properties(p)
    assert all(name in properties for name in ('CL4-entry','CL4-rx','CL4-virt','TXM-ro','BootKC-ro','BootKC-le'))
    cl4,_,_,_=phase(p,arch,B+0x74FE8,B+0x75034,dt)
    assert p.state['x'][20]==B+0x58000
    flag,_,_,_=phase(p,arch,B+0x751A0,B+0x751B8,dt)
    assert p.backing.integer(B+0x58220,1)==1
    cpu=arch.genter_state['tpidr_gl2']
    reads={B+0x75E18:int(p.state['guarded']),B+0x75E20:cpu}
    # The actual selected constructor call is BL75e14 at75d50. Its LR and
    # PAC frame are produced by those target words, rather than host slots.
    constructor,initial,physical,_=phase(p,arch,B+0x75D50,B+0x75FA4,dt,mrs=reads)
    assert p.state['x'][0]==properties['BootKC-ro']['value'][0]
    model=readable(args.out,physical,dt,bytes(p.backing.data),cpu,B+0x75FA4,constructor)
    fields=[dict(offset=off,width=width,value=p.backing.integer(ARGS+off,width))for off,width in WRITTEN_FIELDS]
    signed=p.backing.integer(p.state['sp']+0x38)
    proof=dict(sign_pc=B+0x75E24,modifier=initial['sp'],signed_lr=signed,
        saved_slot=p.state['sp']+0x38,actual_call=B+0x75D50,actual_return=B+0x75D54)
    continued=copy.deepcopy(saved)
    continued.update(frame=p.state,stack_banks=p.bank_arch.stack_context,genter_state=arch.genter_state)
    base_checkpoint=args.checkpoint.parent/saved['fresh_loader_publisher']['base_checkpoint']
    base_json=json.loads(base_checkpoint.read_text());base=(base_checkpoint.parent/base_json['ram']['path']).read_bytes()
    continued['ram']['overlays']=overlays(base,p.backing.data)
    continued['ram']['path']=relative_reference(args.out/'continued.json',args.checkpoint.parent/saved['ram']['path'])
    for key in ('base_checkpoint','source_layout'):
        continued['fresh_loader_publisher'][key]=relative_reference(args.out/'continued.json',
            args.checkpoint.parent/saved['fresh_loader_publisher'][key])
    for key in ('layout','runtime_dt'):
        continued['loader_layout'][key]=relative_reference(args.out/'continued.json',
            args.checkpoint.parent/saved['loader_layout'][key])
    continued['separate_storage'][0]['path']='continued.stack.bin'
    continued['sptm_args_continuation']=dict(source_checkpoint=relative_reference(args.out/'continued.json',args.checkpoint),
        pac_frame=proof,stop=dict(pc=B+0x75FA4,reason='NEED_CONSTRUCTOR_PHYSICAL_REGION_BootKC-ro',
            physical_input=p.state['x'][0],address_provenance='explicit LAB loader allocation; not native M4 RAM'),
        cl4_entry=p.backing.integer(B+0x586E0),sk_bootstrapped=p.backing.integer(B+0x58220,1),
        produced_fields=fields,full_constructor_returned=False,original_enclosing_caller_connected=False)
    (args.out/'continued.stack.bin').write_bytes(p.backing.storages[0]['data'])
    (args.out/'continued.json').write_text(json.dumps(jsonable(continued),indent=2)+'\n')
    rp,ra,_=restore(SimpleNamespace(artifact_root=args.artifact_root,checkpoint=args.out/'continued.json'))
    assert rp.state==p.state and bytes(rp.backing.data)==bytes(p.backing.data)
    assert bytes(rp.backing.storages[0]['data'])==bytes(p.backing.storages[0]['data'])
    assert len(ra.local_signers[B+0x75E24])==1
    result=dict(status='PASS',new_instructions=dict(cl4_publication=len(cl4['visited']),
        sk_flag=len(flag['visited']),constructor=len(constructor['visited'])),
        real_dt_queries=cl4['query_names']+constructor['query_names'],
        target_cl4_entry=p.backing.integer(B+0x586E0),target_sk_bootstrapped=1,
        produced_fields=fields,readable=model,stop=continued['sptm_args_continuation']['stop'],
        original_words_full_frame_backing_stack_match=True,zero_target_restore=True,
        same_bus_cpu=True,existing_dt_publication_reexecuted=False,
        full_constructor_returned=False,xnu_copy_handoff_connected=False,
        later_architectural_input='CNTVCTSS_EL0 at760f0 remains unprovided',
        preserved_object_ranges='3c..3f,50..5f,68..187; target did not write these bytes in this call')
    (args.out/'result.json').write_text(json.dumps(jsonable(result),indent=2)+'\n')
    (args.out/'new-events.json').write_text(json.dumps(jsonable(p.domain.events[first:]),indent=2)+'\n')
    print(json.dumps(jsonable(result)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args()
    args.checkpoint=args.checkpoint or args.artifact_root/'runs/txm-exception-entry-fresh-loader-20261210/continued.json'
    run(args)
