"""New actual OSValueObject class-initializer and same-Bus wrapper ABIs."""
from __future__ import annotations
import argparse,copy,inspect,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_shared_resource as shared
from driver_shared_resource import B,STACK,SP,RETURN,PROFILE,KC,sign,blend,encode
from mmu_runtime_callbacks_check import save,load
from mmu_runtime_device_mapper_check import compressed
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from general_descriptor_build import image_binding
from locate import macho

META=B+0xacba178;PARENT=B+0xaba40e8;NAME=B+0x731ccf4;VT=B+0x7c27a90
WINDOWS=((0x8f0887c,0x8f088cc),(0x857d86c,0x857d9e8),(0x857e6b4,0x857e788),
    (0x8f09054,0x8f090bc),(0x85c77b8,0x85c77c8),(0x8581240,0x85812a4),
    (0x8581374,0x85813a0),(0x857ee2c,0x857ee4c),(0x8027108,0x802719c),
    (0x8ea7a60,0x8ea7b0c))

def auth(word,pointer,modifier):
    if word==0xdac10a30:return sign(pointer,modifier,'DA')
    return shared.auth(word,pointer,modifier)

# Reuse the accepted strict original-word runner and add just its actual PACDA
# instruction dispatch. Raw opcode, registers and QARMA input stay unchanged.
_original_source=inspect.getsource(shared.original).replace("'blraa','pacia'", "'blraa','pacia','pacda'")
_globals=dict(vars(shared),auth=auth)
exec(compile(_original_source,__file__+':existing-runner-with-PACDA','exec'),_globals)
original=_globals['original']

def cases(fixups,image):
    def base(name,entry):
        return dict(name=name,entry=B+entry,registers=[0]*30+[RETURN],sp=SP,
            blocks=[dict(address=STACK,data=bytes([0xcc])*0x2000)],architecture={},
            PAC=copy.deepcopy(PROFILE),Device=[],successful_callee_services=0,
            provenance='new finite component ABI; no native AP/foreign RAM; no allocation return')
    def field(c,a,n,v):c['blocks'].append(dict(address=a,data=v.to_bytes(n,'little')))
    def declaration(c):field(c,META,40,0)
    def parent(c):
        f=fixups[B+0x7c26df0];assert f['target']==PARENT and not f['auth']
        field(c,B+0x7c26df0,8,f['target']);c['software_loader_parent']=dict(field=B+0x7c26df0,fixup=f)
    rows=[]
    c=base('static-initializer-native-parent-slot',0x8f0887c);declaration(c);rows.append(c)
    c=base('static-initializer-resolved-parent-native-flags',0x8f0887c);declaration(c);parent(c);rows.append(c)
    c=base('static-initializer-compiler-flags-native-zone',0x8f0887c);declaration(c);parent(c)
    flags=int.from_bytes(bytes(image.raw_byte(B+0x7ae47c8+j)for j in range(4)),'little');assert flags==0x64
    field(c,B+0x7ae47c8,4,flags);c['explicit_compiler_declaration_flags']=dict(address=B+0x7ae47c8,value=flags,
        provenance='finite pre-ingestion source-field ABI; no zone/stats/percpu/ExpansionData result')
    rows.append(c)
    c=base('preModLoad-native-lock',0x857e6b4);c['registers'][0]=NAME;rows.append(c)
    for known_size in(False,True):
        c=base('derived-writer-wrapper-'+('compiler-size-native-zone'if known_size else'native-KTV-size'),0x8f088a8)
        c['registers'][0]=META;c['phase2_entry']=B+0x8ea7a60
        c['provenance']='explicit derived-constructor-tail X0 ABI; base fields absent, not completed OSMetaClass startup'
        field(c,META,8,0xcccccccccccccccc)
        # Real tail LDP/RET uses this component's saved frame, not a foreign SP.
        r=c['blocks'][0];data=bytearray(r['data']);data[SP-STACK:SP-STACK+8]=(SP+0x10).to_bytes(8,'little')
        data[SP-STACK+8:SP-STACK+16]=RETURN.to_bytes(8,'little');r['data']=bytes(data)
        slot=VT+0x68;f=fixups[slot];assert(f['target'],f['auth'],f['key'],f['addrdiv'],f['diversity'])==(B+0x8f09054,1,0,1,0x1601)
        field(c,slot,8,sign(f['target'],blend(slot,f['diversity']),'IA'))
        c['software_loader_method_slot']=dict(field=slot,fixup=f,profile='explicit LAB format8 IA signing, no dynamic vptr input')
        if known_size:
            value=int.from_bytes(bytes(image.raw_byte(B+0x7ae50cc+j)for j in range(4)),'little');assert value==0x18
            field(c,B+0x7ae50cc,4,value);c['explicit_compiler_KTV_size']=dict(address=B+0x7ae50cc,value=value)
        rows.append(c)
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--output',type=Path,default=Path('../../ane-driver-resource-metaclass'))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    assert not(a.output/'targets.json.gz').exists(),'new target inputs only; consume existing targets in checker'
    k=KC(a.kernel);_,_,image,fixups=image_binding(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    words={};decoded={}
    for lo,hi in WINDOWS:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    member=k.members['com.apple.driver.AppleH16ANEInterface'];sections=macho(k.raw,member['header'])['sections']
    section_receipts={hex(address):next(s for s in sections if s['va']<=address<s['va']+s['size'])
        for address in(META,B+0x7c26ea8,B+0x7c26df0,VT+0x68,NAME)}
    source=dict(build='21G93',kernel=str(a.kernel),windows=WINDOWS,PAC=PROFILE,section_receipts=section_receipts,
        words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],
        class_name=bytes(image.raw_byte(NAME+j)for j in range(48)).split(b'\0')[0].decode(),
        metaclass=META,instance_size=0x18,static_initializer=B+0x8f0887c,dynamic_vptr_writer=B+0x8f088c0,
        init_pointer_field=B+0x7c26ea8,init_pointer_fixup=fixups[B+0x7c26ea8],
        meta_vtable=VT,meta_alloc=fixups[VT+0x68],instance_vtable=B+0x7c2a858,
        raw_meta_declaration=bytes(image.raw_byte(META+j)for j in range(40)).hex(),
        runner_extension='only dispatch existing original runner PACDA through existing explicit QARMA DA profile',
        public_sources=['libkern/libkern/c++/OSValueObject.h:329-391','libkern/c++/OSMetaClass.cpp:574-638,780-803',
            'libkern/c++/OSObject.cpp:433','libkern/c++/OSValueObject.cpp:37'])
    save(a.output/'experiment.json',dict(hypothesis='exact static class identity, real constructor prefix and derived PACDA writer consumed by wrapper/typed allocator',
        expected='native unknowns strict; no allocation/map/startup success results; original and C persistent RAM/access/PAuth equal',
        native_AP_Bus_modified=False,old_eleven_map_cases_replayed=0))
    save(a.output/'source.json',source);inputs=cases(fixups,image);compressed(a.output/'inputs.json.gz',[encode(c)for c in inputs]);targets={}
    for c in inputs:
        path=a.output/(c['name']+'-target.json.gz')
        if path.exists():target=load(path)
        else:
            first=original(c,words,decoded);stages=[first]
            if 'phase2_entry'in c:
                assert first['status']==0 and first['frame']['sp']==c['sp']+0x10
                phase=copy.deepcopy(c);phase['entry']=c['phase2_entry'];phase['sp']=c['sp']+0x10
                phase['registers']=[0]*30+[RETURN]
                phase['blocks']=[dict(address=r['address'],data=bytes.fromhex(r['data']))for r in first['blocks']]
                second=original(phase,words,decoded);stages.append(second)
            target=copy.deepcopy(stages[-1]);target['stages']=stages
            for key in('accesses','events','trace','architecture_events','pending'):
                target[key]=[item for st in stages for item in st[key]]
            target['instructions']=sum(s['instructions']for s in stages)
            compressed(path,target)
        targets[c['name']]=target
    compressed(a.output/'targets.json.gz',targets)
    print({n:dict(stop=hex(t['stop']),status=t['status'],instructions=t['instructions'])for n,t in targets.items()})
if __name__=='__main__':main()
