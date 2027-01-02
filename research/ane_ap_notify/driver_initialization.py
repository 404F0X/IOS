"""Same-Bus H11ANEIn lifecycle with explicit unified ANE software PAC keys."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
import types

import driver_constructor as ctor
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *

B=ctor.B
KEYS={'IB':(0x0123456789abcdef,0xfedcba9876543210),
      'IA':(0x1032547698badcfe,0xdcfe98ba54761032),
      'DA':(0x0f1e2d3c4b5a6978,0x8796a5b4c3d2e1f0)}
PROVIDER,PROVIDER_SIZE,PROVIDER_CTOR=0x4b0000,0xd8,B+0x88b0980
PROVIDER_META,PROVIDER_VTABLE=B+0xac85c48,B+0x7b3ed90
INIT,START,START_COMPONENT,INITIALIZER=B+0x8ea47e0,B+0x8eb30a4,B+0x8eb3118,B+0x8eb1308
LAB='fresh same-Bus H11ANEIn lifecycle; unified ANE software PAC method ABI'
WINDOWS=[row for row in ctor.WINDOWS if row[0] in
    ('H11ANEIn_full_postallocation_constructor','IOService_constructor','OSMetaClass_instanceConstructed_complete')]+[
    ('H11ANEIn_init_dictionary_complete',INIT,B+0x8ea47fc),
    ('IOService_init_dictionary_complete',B+0x8613000,B+0x86130a4),
    ('IORegistryEntry_init_dictionary_complete',B+0x85fb490,B+0x85fb810),
    ('AppleARMIODevice_postallocation_constructor_complete',PROVIDER_CTOR,B+0x88b09d8),
    ('AppleARMIODevice_getMetaClass_complete',B+0x88b08ac,B+0x88b08bc),
    ('OSMetaClassBase_safeMetaCast_complete',B+0x857da14,B+0x857da7c),
    ('IOService_start_complete',B+0x860acfc,B+0x860ad08),
    ('H11ANEIn_start_entry_through_provider_publication',START,B+0x8eb3170),
    ('H11ANEIn_initializer_to_live_stack_guard',INITIALIZER,B+0x8eb1348)]


class Architecture(ctor.Architecture):
    def operation(self,pc,word,pointer,modifier):
        expected,op=self.sites[pc];assert word==expected
        if op in ('autda','autia','pacia','braa','blraa'):
            name='DA' if op=='autda' else 'IA';pair=self.keys[name]
            if op=='pacia':
                result=ctor.s.qarma.sign_canonical48(pointer,modifier,*pair,algorithm='qarma5',version='base')
            else:
                result,matched=ctor.s.authenticate48(pointer,modifier,*pair,algorithm='qarma5',version='base')
                assert matched,(hex(pc),op,hex(pointer),hex(modifier))
            self.events.append(dict(pc=hex(pc),operation=op,key=name,result=hex(result),
                software_LAB=True,native_key=False,profile='unified main ANE APIA/APIB plus pool APDA'))
            return result
        return super().operation(pc,word,pointer,modifier)


def build(kernel,artifacts,output):
    # Reuse the existing pure target binder/translator on additional windows;
    # no prior State, checkpoint RAM, or completed execution is imported.
    globals_for_build=dict(ctor.build.__globals__,WINDOWS=WINDOWS)
    reused=types.FunctionType(ctor.build.__code__,globals_for_build)
    source=reused(kernel,artifacts,output)
    sys.path.insert(0,str(ctor.ROOT/'research/avd'))
    from general_descriptor_build import image_binding
    _,_,image,fixups=image_binding(kernel)
    addresses=[B+x for x in (0x7c26e38,0x7ad4100,0x7ad4308,
        0x7c26dc8,0x7b3ed70,0x7b3edc8,0x7c26e40)]
    bindings=[]
    for address in addresses:
        f=fixups[address];value=f['target']
        if f['auth']:
            assert f['key']==0 and f['addrdiv']==1
            value=ctor.s.qarma.sign_canonical48(value,ctor.s.blend(address,f['diversity']),
                *KEYS['IA'],algorithm='qarma5',version='base')
        bindings.append(dict(address=hex(address),fixup=f,software_loaded_value=hex(value)))
    assert fixups[B+0x7b3edc8]['target']==B+0x88b08ac
    assert fixups[B+0x7ad4308]['target']==B+0x860acfc
    assert bytes(image.raw_byte(B+0x7116008+j) for j in range(17))==b'AppleARMIODevice\0'
    source.update(component='H11ANEIn fresh init/provider publication',static_loader_bindings=bindings,
        unified_keys={name:list(map(hex,pair)) for name,pair in KEYS.items()},
        old_constructor_profile_equal=False,
        raw_storage_ABI='fresh zero e380 allocation, as OSObject typed Z_WAITOK_ZERO contract; native allocator not executed',
        public_zero_source='xnu-xnu-10063.141.1/libkern/c++/OSObject.cpp:335',
        provider_ABI=dict(kind='fresh postallocation AppleARMIODevice function component',
            address=hex(PROVIDER),size=PROVIDER_SIZE,constructor=hex(PROVIDER_CTOR),
            metadata=hex(PROVIDER_META),metadata_counter_input=1,native_provider=False),
        publication=dict(pc=hex(B+0x8eb3158),field='driver+0x1f0',
            value='OSMetaClassBase::safeMetaCast(entry X1 provider, AppleARMIODevice metadata)',
            creator='provider original ctor -> original getMetaClass -> original safeMetaCast -> original STR',
            input_registers='start component X19=fresh driver, X20=fresh provider, with explicit independent SP',
            full_start_completed=False),
        lifecycle_order='ctor -> actual IOService/IORegistryEntry init (pending runtime type flags) -> full start requires initialized registry/provider -> initializer -> config',
        next_native_dependency='IORegistryEntry ExpansionData runtime type-view flags; then allocator/registry lifecycle')
    source['functional_ABI']=dict(raw_storage=source['raw_storage_ABI'],
        counters='explicit existing-instance count=1 for H11ANEIn and AppleARMIODevice; actual LDADD makes each 2',
        PAuth='unified main ANE APIA/APIB and independently scoped pool APDA; new fresh construction',
        caller_component='8eb3118 entry X19=driver, X20=target-constructed provider; skips earlier live guard/log prologue',
        lifecycle_complete=False)
    source['config_handoff']=dict(entry=hex(ctor.CONFIG),
        prerequisite='actual initializer 8eb1308 must return before original call8eb316c enters config',
        current_stop=hex(B+0x8eb1340),required_live_guard=hex(B+0xab4d000),config_entered=False)
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',
        str(output/'driver_initialization.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    return source


def install_static_loader_fields(state,source):
    for row in source['static_loader_bindings']:
        address=int(row['address'],16)
        assert all(address+j not in state.memory for j in range(8))
        ctor.put(state,address,8,int(row['software_loaded_value'],16))


def new_call(abi,previous,entry,args,sp):
    frame=abi.Frame.from_buffer_copy(bytes(previous));frame.pc=entry;frame.sp=sp
    frame.x[30]=ctor.RETURN;frame.error=frame.detail=0
    for reg,value in args.items():frame.x[reg]=value
    return frame


def load_checkpoint(path,artifacts):
    """Restore this lifecycle's own exact Bus/Frame and unified key scope.

    Pending init/start Frames are in `saved['pending_native_frames']` on the
    final component checkpoint, with disjoint stacks preserved on this Bus.
    No RAM is copied from another component's checkpoint.
    """
    loader=types.FunctionType(ctor.load_checkpoint.__code__,dict(
        ctor.load_checkpoint.__globals__,LAB=LAB,Architecture=Architecture))
    saved,state,abi,frame,bus,arch=loader(path,artifacts)
    assert arch.keys==KEYS
    words=[w for fn in state.source['functions'] for w in fn['words']]
    arch.sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words
        if w[2] in ('pacibsp','autibsp','retab','pacda','autda','pacia','autia','braa','blraa')}
    return saved,state,abi,frame,bus,arch


def discover(kernel,output):
    sys.path.insert(0,str(ctor.ROOT/'research/avd'))
    from general_descriptor_build import image_binding
    kc=ctor.KC(kernel); raw,parsed,image,fixups=image_binding(kernel)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    member=kc.members['com.apple.driver.AppleH16ANEInterface']
    writers=[];calls=[];entries=[]
    for sec in member['code']:
        decoded=list(cs.disasm(raw[sec['file']:sec['file']+sec['bytes']],sec['start']))
        prior=None
        for index,i in enumerate(decoded):
            if i.mnemonic in ('pacibsp','bti'):prior=i.address;entries.append(i.address)
            if i.mnemonic.startswith(('str','stp')) and any(
                op.type==ARM64_OP_MEM and op.mem.disp==0x1f0 for op in i.operands):
                writers.append(dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,
                    operands=i.op_str,nearest_entry=hex(prior) if prior else None,
                    context=[[hex(w.address),w.bytes.hex(),w.mnemonic,w.op_str]
                        for w in decoded[max(0,index-14):index+9]]))
            if i.mnemonic=='bl':calls.append((i.address,i.operands[0].imm&((1<<64)-1)))
    table=[]
    for off in range(0,0x500,8):
        address=ctor.VTABLE+off
        if address in fixups:
            f=fixups[address]
            base=fixups.get(B+0x7ad4058+off)
            table.append(dict(offset=hex(off),fixup=f,base_fixup=base,
                override=bool(base and f['target']!=base['target'])))
    data=dict(kernel=str(kernel),member=member['name'],writers=writers,vtable=table,
        nearest_entry_calls=[dict(pc=hex(pc),target=hex(target)) for pc,target in calls
            if any(int(w['nearest_entry'],16)<=pc<=int(w['pc'],16)+40 for w in writers)],
        PAC=dict(new_unified_keys=True,old_constructor_checkpoint_unchanged=True,
            APIB='ap_pauth.lab_profile()',APIA='ap_pauth.lab_profile()',APDA='initializer_registry_pool.lab_apda_profile()'))
    (output/'discovery.json').write_text(json.dumps(data,indent=2)+'\n')
    print(json.dumps(dict(writers=writers,overrides=[r for r in table if r['override']]),indent=2))
    return kc,image,fixups,data


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    discover(args.kernel,args.output)
