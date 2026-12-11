"""Narrow target-only static binding of the native IOKit startup call order.

Read kernel LC_FUNCTION_STARTS and direct B/BL words in its executable sections.
No guest code or retained lock-group scenario is run; no AVD code is analyzed.
"""
import argparse
import bisect
from collections import defaultdict
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM64

B=0xFFFFFE0000000000
IOLIB=B+0x85EBFB4
DISPATCH=B+0x8730C94


def commands(raw,base):
    if struct.unpack_from('<I',raw,base)[0]!=0xFEEDFACF:
        raise ValueError('expected target Mach-O')
    count,size=struct.unpack_from('<II',raw,base+16)
    offset,end=base+32,base+32+size
    for _ in range(count):
        command,length=struct.unpack_from('<II',raw,offset)
        if length<8 or offset+length>end:
            raise ValueError('bad Mach-O command')
        yield command,offset,length
        offset+=length
    if offset!=end:raise ValueError('command size mismatch')


class Target:
    def __init__(self,kernel):
        self.raw=Path(kernel).read_bytes()
        self.kernel_offset=None
        for command,offset,length in commands(self.raw,0):
            if command==0x80000035:
                vm,file,name,_=struct.unpack_from('<QQII',self.raw,offset+8)
                text=self.raw[offset+name:self.raw.index(b'\0',offset+name)].decode()
                if text=='com.apple.kernel':self.kernel_offset=file
        if self.kernel_offset is None:raise ValueError('kernel fileset missing')
        self.segments=[];self.sections=[]
        for command,offset,length in commands(self.raw,self.kernel_offset):
            if command==0x19:
                name,va,vmsize,file,size,_,prot,count,_=struct.unpack_from('<16sQQQQIIII',self.raw,offset+8)
                self.segments.append(dict(name=name.rstrip(b'\0').decode(),va=va,file=file,size=size,protection=prot))
                for n in range(count):
                    sn,sg,a,z,o,*_=struct.unpack_from('<16s16sQQ8I',self.raw,offset+72+80*n)
                    self.sections.append(dict(name=sn.rstrip(b'\0').decode(),segment=sg.rstrip(b'\0').decode(),
                        va=a,size=z,file=o,protection=prot))
            elif command==0x26:
                self.starts_file,self.starts_size=struct.unpack_from('<II',self.raw,offset+8)
        current=next(s['va']for s in self.segments if s['file']==self.kernel_offset)
        self.starts=[];value=shift=0
        for byte in self.raw[self.starts_file:self.starts_file+self.starts_size]:
            value|=(byte&127)<<shift
            if byte&128:shift+=7;continue
            if not value:break
            current+=value;self.starts.append(current);value=shift=0
        self.md=Cs(CS_ARCH_ARM64,0)
        self.xrefs=defaultdict(list)
        self.scanned=[]
        for section in self.sections:
            if not section['protection']&4 or not section['size']:continue
            self.scanned.append(section)
            data=self.raw[section['file']:section['file']+section['size']]
            for j,(word,)in enumerate(struct.iter_unpack('<I',data)):
                if word&0x7C000000!=0x14000000:continue
                immediate=word&0x3FFFFFF
                if immediate&(1<<25):immediate-=1<<26
                pc=section['va']+j*4
                self.xrefs[pc+immediate*4].append(dict(pc=pc,word=word,
                    kind='BL'if word&0xFC000000==0x94000000 else'B'))

    def bytes(self,address,width):
        choices=[s for s in self.segments if s['va']<=address and address+width<=s['va']+s['size']]
        if len(choices)!=1:raise ValueError(f'not uniquely file-backed: {address:x}')
        s=choices[0];offset=s['file']+address-s['va']
        return self.raw[offset:offset+width]

    def bounds(self,address):
        index=bisect.bisect_right(self.starts,address)-1
        if index<0 or index+1>=len(self.starts):raise ValueError('function boundary missing')
        return self.starts[index],self.starts[index+1]

    def callers(self,address):
        return [dict(**r,function_entry=self.bounds(r['pc'])[0],function_end=self.bounds(r['pc'])[1])
                for r in self.xrefs[address]]

    def window(self,a,z):
        data=self.bytes(a,z-a)
        return dict(entry=a,end=z,raw=data.hex(),instructions=[dict(pc=i.address,bytes=i.bytes.hex(),
            mnemonic=i.mnemonic,operands=i.op_str)for i in self.md.disasm(data,a)])

    def reachable(self,entry,destination,excluded=()):
        """Local normal-return CFG; BL has a fallthrough edge, no guest run."""
        start,end=self.bounds(entry)
        rows={i['pc']:i for i in self.window(start,end)['instructions']}
        seen=set(excluded);pending=[entry]
        while pending:
            pc=pending.pop()
            if pc in seen:continue
            if pc==destination:return True
            seen.add(pc)
            if pc not in rows:continue
            row=rows[pc];mnemonic=row['mnemonic'];fallthrough=pc+4
            if mnemonic in ('ret','retab','retaa','br','braa','brab'):continue
            if mnemonic=='b':
                pending.append(int(row['operands'][1:],0));continue
            if mnemonic.startswith('b.')or mnemonic in('cbz','cbnz','tbz','tbnz'):
                pending.append(int(row['operands'].rsplit('#',1)[1],0))
            pending.append(fallthrough)
        return False


def run(kernel,output):
    target=Target(kernel)
    iolib_callers=target.callers(IOLIB)
    assert len(iolib_callers)==1 and iolib_callers[0]['kind']=='BL'
    init=iolib_callers[0]['function_entry']
    init_callers=target.callers(init)
    assert len(init_callers)==1 and init_callers[0]['kind']=='BL'
    pe=init_callers[0]['function_entry']
    pe_callers=target.callers(pe)
    assert (init,pe)==(B+0x85EF498,B+0x87029D0)
    assert [r['pc']for r in pe_callers]==[B+0x8054314]
    assert iolib_callers[0]['pc']==B+0x85EF4D0
    assert init_callers[0]['pc']==B+0x8702DB8
    bootstrap=pe_callers[0]['function_entry']
    assert target.bounds(bootstrap)==(B+0x8053F4C,B+0x805459C)
    # Exact target argument producers and direct dispatcher calls.
    for argument_pc,word,call_pc in ((B+0x8054290,0x528001E0,B+0x8054294),
                                     (B+0x8054318,0x52800200,B+0x805431C)):
        assert target.bytes(argument_pc,4)==word.to_bytes(4,'little')
        assert any(r['pc']==call_pc and r['kind']=='BL'for r in target.callers(DISPATCH))
    assert target.reachable(bootstrap,B+0x8054314)
    assert not target.reachable(bootstrap,B+0x8054314,excluded=(B+0x8054294,))
    assert not target.reachable(bootstrap,B+0x805431C,excluded=(B+0x8054314,))
    labels=[]
    for address,expected in ((B+0x7050695,'bootprofile_init'),(B+0x70506A6,'PE_init_iokit')):
        value=target.bytes(address,64).split(b'\0')[0].decode()
        assert value==expected
        labels.append(dict(address=address,text=value))
    result=dict(scope='STATIC_ONLY; target kernel executable-section B/BL and LC_FUNCTION_STARTS',
        target_kernel=str(kernel),kernel_fileset_offset=target.kernel_offset,
        function_starts=dict(file_offset=target.starts_file,size=target.starts_size,count=len(target.starts)),
        executable_sections_scanned=target.scanned,
        names_bound_by_public_source=dict(IOLibInit=IOLIB,InitIOKit=init,PE_init_iokit=pe),
        iolib_callers=iolib_callers,init_iokit_callers=init_callers,pe_init_iokit_callers=pe_callers,
        dispatcher_callers=target.callers(DISPATCH),
        bootstrap_function=dict(entry=bootstrap,end=target.bounds(bootstrap)[1]),
        native_normal_return_order=[dict(pc=B+0x8054290,op='MOV W0,#15'),
            dict(pc=B+0x8054294,op='BL kernel_startup_initialize_upto'),
            dict(pc=B+0x8730D08,op='STR W19,[startup_phase], W19=upto'),
            dict(pc=B+0x8054314,op='BL PE_init_iokit'),
            dict(pc=B+0x8702DB8,op='BL InitIOKit'),
            dict(pc=B+0x85EF4D0,op='BL IOLibInit'),
            dict(pc=B+0x8054318,op='MOV W0,#16 after PE_init_iokit returns'),
            dict(pc=B+0x805431C,op='BL kernel_startup_initialize_upto')],
        phase_state=dict(address=B+0x7A92E04,record_phase_writer=B+0x8730CDC,
            completed_upto_writer=B+0x8730D08,cursor_address=B+0xAC15B18,
            cursor_load=B+0x8730CB4,cursor_advance_store=B+0x8730CF8,
            end_address=B+0xAC7F728,callback_dispatch=B+0x8730CF0,callback_IA_diversity=0x2ABE),
        context_blocks=[dict(role='SYSCTL upto producer and dispatcher call',entry=B+0x8054290,end=B+0x8054298),
            dict(role='normal-return bridge from SYSCTL to PE_init_iokit',entry=B+0x8054298,end=B+0x8054318),
            dict(role='PE_init_iokit deviceTreeHead argument and InitIOKit call',entry=B+0x8702DB0,end=B+0x8702DBC),
            dict(role='InitIOKit prefix through IOLibInit call',entry=init,end=B+0x85EF4D4),
            dict(role='EARLY_BOOT upto producer and dispatcher call',entry=B+0x8054318,end=B+0x8054320)],
        target_log_labels=labels,
        static_checks=dict(status='PASS',SYSCTL_call_dominates_PE_call=True,
            PE_call_dominates_EARLY_BOOT_call=True,model='intra-function CFG with normal BL returns'),
        public_source_correspondence=[dict(path='osfmk/kern/startup.c',lines=[600,679,695,696,705]),
            dict(path='pexpert/arm/pe_init.c',lines=[245,374,375]),
            dict(path='iokit/Kernel/IOStartIOKit.cpp',lines=[134,146]),
            dict(path='osfmk/kern/startup.c',lines=[213,396,408,419])],
        windows=[target.window(init,init+0x50),target.window(*target.bounds(pe)),
            target.window(DISPATCH,B+0x8730D20)],
        guest_instructions_executed=0,retained_bus_modified=False,
        unresolved='native startup_entries cursor and authenticated callback lifecycle not produced')
    for entry in sorted({r['function_entry']for r in pe_callers}):
        result['windows'].append(target.window(entry,target.bounds(entry)[1]))
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    (output/'binding.json').write_text(json.dumps(result,indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join('\n'.join(
        f"{i['pc']:016x} {i['bytes']} {i['mnemonic']} {i['operands']}"for i in f['instructions'])for f in result['windows'])+'\n')
    print(json.dumps({k:result[k]for k in('names_bound_by_public_source','pe_init_iokit_callers','dispatcher_callers')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();run(a.kernel,a.output)
