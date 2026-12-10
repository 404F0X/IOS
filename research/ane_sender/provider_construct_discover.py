"""Bind the complete AppleARMIODevice constructors and their kernel callees."""
import argparse
import bisect
import json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64
from initializer_got import loader, macho
from initializer_registry_discover import kernel_functions, original

B=0xFFFFFE0000000000


def discover(kernel,artifact_root,output,kernel_entries=()):
    raw,outer,ap,image,fixups=loader(kernel,artifact_root)
    entry=next(e for e in outer['entries']if e['id']=='com.apple.driver.AppleARMPlatform')
    parsed=macho(raw,entry['file_offset'])
    cs=Cs(CS_ARCH_ARM64,0)
    functions=[]
    def add(parsed,a,z,kind):
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            for i in cs.disasm(original(raw,parsed,a,z-a),a)]
        assert len(words)*4==z-a
        functions.append(dict(entry=hex(a),end=hex(z),bounds=kind,words=words))
    # Visible real entry PACIBSP through the next entry; the static initializer
    # is a complete tail-call body and has no PACIBSP of its own.
    for a,z in ((0x88B08BC,0x88B0904),(0x88B0904,0x88B0980),
                (0x88B0980,0x88B09D8),(0x88B09D8,0x88B0A30),
                (0x88B15D4,0x88B1618)):
        add(parsed,B+a,B+z,'actual constructor entry through next entry/thunk boundary')
    inner,starts=kernel_functions(raw,outer)
    for address in (B+0x86194C4,B+0x857EE2C,B+0x857D86C,*kernel_entries):
        n=bisect.bisect_right(starts,address);a,z=starts[n-1:n+1]
        assert a==address,(hex(address),hex(a))
        add(inner,a,z,'kernel LC_FUNCTION_STARTS')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(dict(functions=functions,
        entry_roles={'0xfffffe00088b0904':'allocating construction: first calls operator new at 8581240',
        '0xfffffe00088b0980':'complete non-allocating constructor: legal post-allocation X0 object ABI',
        '0xfffffe00088b09d8':'second identical non-allocating constructor ABI',
        '0xfffffe00088b08bc':'AppleARMIODevice::MetaClass constructor, X0 static object',
        '0xfffffe00088b15d4':'inlined sub-block inside a larger static initializer, not a function entry'},
        super_reference=fixups[B+0x7B3AD30],
        instance_storage_size=0xD8,static_meta_storage_size=0x28,
        public_source='OSMetaClass.h OSMetaClassConstructorInit/OSDefineMetaClassWithInit and fields; OSMetaClass.cpp:574,985'),indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join(f['entry']+'..'+f['end']+'\n'+
        '\n'.join(' '.join(w)for w in f['words'])for f in functions)+'\n')
    print(json.dumps([dict(entry=f['entry'],end=f['end'],words=len(f['words']))for f in functions]))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--kernel-entries',type=lambda s:int(s,0),action='append',default=[])
    discover(**vars(p.parse_args()))
