"""Bound the AP imported-program/IOSurface producers without searching program bytes."""
import argparse,bisect,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from initializer_got import loader,macho
from initializer_registry_discover import kernel_functions,original
B=0xFFFFFE0000000000

def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fx=loader(kernel,artifact_root);cs=Cs(CS_ARCH_ARM64,0)
    components={};functions=[]
    for name,entries in (
        ('com.apple.driver.AppleH16ANEInterface',(B+0x8F03F54,B+0x8EA7A60,B+0x8EA7B0C,B+0x8F05C04,B+0x8F0656C)),
        ('com.apple.iokit.IOSurface',(B+0xA182EC4,B+0xA182F80,B+0xA182BCC))):
        entry=next(e for e in outer['entries'] if e['id']==name)
        parsed=macho(raw,entry['file_offset'])
        # These fileset members have no LC_FUNCTION_STARTS. Bind the real
        # PACIBSP-delimited bodies, retaining that provenance in the receipt.
        components[name]=parsed
        for address in entries:
            segment=next(s for s in parsed['segments'] if s['protection']&4 and s['va']<=address<s['va']+s['file_size'])
            lo=max(segment['va'],address-0x2000);hi=min(segment['va']+segment['file_size'],address+0x4000)
            data=original(raw,parsed,lo,hi-lo)
            starts=[lo+n for n in range(0,len(data)-3,4) if data[n:n+4]==bytes.fromhex('7f2303d5')]
            p=bisect.bisect_right(starts,address);a,z=starts[p-1:p+1]
            rows=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,parsed,a,z-a),a)]
            functions.append(dict(component=name,requested=hex(address),entry=hex(a),end=hex(z),
                bounds='actual PACIBSP prologue through following PACIBSP, including any trailing thunks',words=rows))
    inner,starts=kernel_functions(raw,outer)
    for address in (B+0x84197D8,B+0x841A514,B+0x8656AF0,B+0x8653970,B+0x8656DC0):
        p=bisect.bisect_right(starts,address);a,z=starts[p-1:p+1];assert a==address
        rows=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]
        functions.append(dict(component='com.apple.kernel',requested=hex(a),entry=hex(a),end=hex(z),bounds='LC_FUNCTION_STARTS',words=rows))
    # The IOSurface getter is a genuine BTI/LDR/RET leaf, not PAC-delimited.
    entry=next(e for e in outer['entries'] if e['id']=='com.apple.iokit.IOSurface');si=macho(raw,entry['file_offset'])
    a,z=B+0xA1739E4,B+0xA1739F0
    functions.append(dict(component=entry['id'],requested=hex(a),entry=hex(a),end=hex(z),bounds='BTI/LDR/RET complete leaf',
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,si,a,z-a),a)]))
    report=dict(functions=functions,program_bytes_source='external AP IOSurface backing; no embedded ANEH program supplied',
        source_fields=dict(surface_id='caller command+0x18 -> W1',surface_association='H11ANEIn+0x230',
            descriptor_size='0x48',packet_PA='mapping descriptor+0x10',packet_length='mapping descriptor+0'))
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join(f['component']+' '+f['entry']+'..'+f['end']+'\n'+'\n'.join(' '.join(w) for w in f['words']) for f in functions)+'\n')
    print(json.dumps([dict(entry=f['entry'],end=f['end'],words=len(f['words'])) for f in functions]))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
