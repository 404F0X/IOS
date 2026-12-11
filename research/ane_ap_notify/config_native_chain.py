"""Resume the real config constructor on its retained native stack.

An optional context aliases its Bus and architecture.  Only the saved config
Frame is selected; no independent branch RAM is copied into a caller's Bus.
"""
from __future__ import annotations
import argparse,ctypes as C,inspect,os,subprocess
from pathlib import Path
import resource_pool_native as native
pool,client,thread=native.pool,native.client,native.thread
EXTRA=((0x1CBC8,0x1CF40),(0x3B6FC,0x3B724),(0x4C54,0x4C64),
    (0x2B820,0x2B96C),(0x3B590,0x3B5A8),(0x3B468,0x3B46C),
    (0x9595C,0x95968),(0x95CF8,0x95D0C),(0x95D2C,0x95D3C),
    (0x3B29C,0x3B2C4),(0x96798,0x96804),(0x95E00,0x95E20))


def build(args):
    source=inspect.getsource(pool.build_map)
    extra="""elif instruction.mnemonic == 'ccmn':
                left=ns['val'](instruction,instruction.operands[0]);right=ns['val'](instruction,instruction.operands[1])
                bits=32 if op.startswith('w') else 64
                body=f'if(cond(s,{instruction.cc})){{a={left};b={right};c=a+b;flags(s,a,b,c,{bits},0,0);}}else{{s->nzcv={instruction.operands[2].imm};}}break;'
            elif instruction.mnemonic == 'at' and op == 's1e1r, x8':
                body='archop(s,0xd5087808U,s->x[8],0);break;'
            elif instruction.mnemonic == 'prfm':"""
    marker='    bound={int(w[0],16)'
    assert marker in source
    source=source.replace(marker,"    source=source.replace(\"elif instruction.mnemonic == 'prfm':\","+repr(extra)+")\n"+marker,1)
    namespace=dict(pool.__dict__)
    exec(compile(source,__file__+':reused-pure-builder','exec'),namespace)
    heap=native.heap
    windows=thread.merge(pool.MAIN+pool.PROBE+client.CLIENT+thread.WINDOWS+heap.semaphore.WINDOWS+heap.EXTRA+native.NATIVE+EXTRA)
    windows=thread.merge(windows+heap.shared_tail_windows(args.payload,windows))
    return namespace['build_map'](args.payload,args.artifact_root,args.base_map,args.output/'map',windows)


def serial_barriers(arch):
    if getattr(arch,'config_serial_barriers',False):return
    previous=arch.operation
    def operation(pc,word,a,b):
        if(pc,word)in((0x967D0,0xD5033F9F),(0x967D4,0xD5033FDF),(0x967EC,0xD5033FDF)):
            arch.events.append(dict(pc=hex(pc),word=hex(word),result=0,contract='single-thread synchronous RAM, completed prior writes; DSB/ISB ordering'))
            return 0
        return previous(pc,word,a,b)
    arch.operation=operation;arch.config_serial_barriers=True


class Config:
    def __init__(self,args,context=None,config_frame=None):
        self.args=args;self.out=args.output;self.out.mkdir(parents=True,exist_ok=True)
        self.rows=[];self.inputs=[];self.aliased_context=context is not None
        self.saved,self.bus,self.arch,self.original_caller,_=(native.restore_checkpoint(args.payload,args.artifact_root,args.parent)if context is None else context)
        self.abi=pool.load_abi(args.artifact_root)
        if config_frame is None:
            state=self.saved['check']['configuration_native_prefix_frame']
            config_frame=pool.restore_frame(self.abi,state)
        self.pending=pool.restore_frame(self.abi,pool.frame_json(config_frame))
        assert self.pending.pc==0x1CBC8 and self.pending.x[0]==self.pending.x[19]
        self.entry_state=pool.frame_json(self.pending)
        self.cfg=int(self.pending.x[19]);self.initial_daif=self.arch.daif
        old=dict(self.bus.code)
        self.code,self.words,self.raw,self.image=build(args)
        assert all(old[p]==self.code[p]for p in old.keys()&self.code.keys())
        self.bus.code={**old,**self.code}
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        assert all(self.bus.code[p]==word for p,word in old.items())
        previous=self.bus.write
        allowed={(0x1CC00,0x5085B8,8),(0x2B864,0x508718,8),(0x2B874,0x508710,8),
            (0x2B880,0x508700,8),(0x2B8A0,0x508708,8),(0x3B2B4,0x5087C0,1)}
        def write(address,data):
            if(self.bus.pc,address,len(data))in allowed:
                missing=[address+j for j in range(len(data))if address+j not in self.bus.bytes]
                for a in missing:self.bus.bytes[a]=0xCC
                if missing:self.bus.storage_admissions.append(dict(pc=hex(self.bus.pc),address=hex(address),size=len(data),role='actual config/VM global publisher raw storage'))
            return previous(address,data)
        self.bus.write=write
        rows={hex(p):[hex(p),word.hex(),'retained same-Bus code','']for p,word in self.bus.code.items()}
        rows.update({r[0]:r for r in self.words})
        pool.write(self.out/'source.json',dict(words=list(rows.values()),target_UUID=self.image['uuid'],
            entry='1cbc8 retained real1cb34 Frame/stack',early_publisher='1cc00 ->5085b8',
            VM_constructor='3b6fc ->2b820 ->323c4',VM_publisher='2b864 ->508718',
            table_producer='1cc40 allocator/1cc4c pointer/1cc54 clear, after full VM constructor returns',
            aliased_context=self.aliased_context,other_branch_RAM_imported=False))

    def stage(self,name,frame,boundary):
        from factory_receiver import Receiver
        path=self.out/(name+'.json.gz')
        if path.exists():
            cached=pool.read(path)
            assert client.unpack(cached['initial_ram'])==self.bus.bytes,'new context requires a distinct output directory'
        return Receiver.stage(self,name,frame,boundary)

    def admit(self,address,data,role):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),data=data.hex(),role=role))

    def cold(self,address,size,role):
        section=next(s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address and address+size<=int(s['address'],16)+int(s['size'],16))
        assert int(section['flags'],16)&255==1
        self.admit(address,bytes(size),role+'; fresh same-Bus S_ZEROFILL first-use state')

    def save(self,frame,extra):
        check=dict(status='PASS_COMPLETE_CONFIG'if not frame.error else'PASS_NATIVE_CONFIG_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),configuration=hex(self.cfg),
            aliased_context=self.aliased_context,allocation_return_services=0,base_return_services=0,
            old_inputs_reexecuted=0,other_branch_RAM_imported=False,inputs=self.inputs,stages=self.rows,
            pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),**extra)
        saved=dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='REAL_CONFIG_CONSTRUCTOR_CONTINUATION_ON_NATIVE_POOL_BUS',
            frame=pool.frame_json(frame),frame_error=int(frame.error),frame_detail=hex(frame.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),software_DAIF=hex(self.arch.daif),check=check,
            config_entry_frame=self.entry_state,retained_other_caller_frame=pool.frame_json(self.original_caller),
            serial_barriers=bool(getattr(self.arch,'config_serial_barriers',False)))
        pool.write(self.out/'checkpoint.json',saved);pool.write(self.out/'checks.json',check)
        return saved,self.bus,self.arch,frame,self.engine


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=native.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay']);bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch.daif=int(saved['software_DAIF'],16)
    if saved['serial_barriers']:serial_barriers(arch)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def continue_config(args,context=None,config_frame=None):
    """Return saved,bus,arch,frame,engine; supplied context's Bus is mutated in place.

    context follows restore_checkpoint's five-item tuple. config_frame is the
    original pool config Frame when context metadata belongs to another caller.
    A distinct output directory is required for each new context input.
    """
    args.output.mkdir(parents=True,exist_ok=True)
    pool.write(args.output/'experiment.json',dict(
        hypothesis='the preserved native1cbc8 config Frame/live stack resumes on the real pool Bus, publishing5085b8 and constructing its VM/registry dependencies with native allocators until return or a genuine MMU input',
        expected='real config/VM fields and precise AT/PAR pending Frame; dynamic table allocation only when actual control reaches1cc40',
        ABI='same software thread, heaps, pools and preserved native config call stack; optional context aliases caller Bus without RAM transfer',
        possible_inputs=['target file-backed alignment initializerd9d7c','cold S_ZEROFILL first VM singleton and translation critical word','serial completed-memory DSB/ISB'],
        forbidden='supply successful AT/PAR, import another Bus RAM, jump over unfinished VM constructor, claim early publication as completed config'))
    c=Config(args,context,config_frame);bus=c.bus
    progress=dict(complete_constructor=False,dynamic_table_produced=False)
    first=pool.value(bus,native.heap.METHOD+0x90);remaining=C.c_uint64(pool.value(bus,first)&~7)
    so=args.output/'reference.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));lib.method_heap_pop.argtypes=[C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64,C.POINTER(C.c_uint64)];lib.method_heap_pop.restype=C.c_uint64
    lib.first_vm_critical_word.argtypes=[C.c_uint32];lib.first_vm_critical_word.restype=C.c_uint32
    f=c.stage('real-config-publication-and-native-VM-object-allocation',c.pending,0x1CC10)
    if f.error:return c.save(f,progress)
    header=C.c_uint64();expected=lib.method_heap_pop(first,C.byref(remaining),0x78,C.byref(header))
    assert f.x[0]==expected and pool.value(bus,expected-8)==header.value and pool.value(bus,first)==remaining.value|1
    assert pool.value(bus,0x5085B8)==c.cfg and pool.value(bus,c.cfg+0x1B0)==64
    progress.update(real_config_publisher='1cc00',native_VM_allocation=hex(f.x[0]),independent_C_native_allocation=True,configuration_entry_count=64)
    f=c.stage('full-native-VM-base-registry-and-first-root',f,0x7BD8)
    if(f.error,f.pc,f.detail)==(1,0x2B84C,0x508718):
        c.cold(0x508718,8,'first VM singleton before actual2b864 publication')
        f=c.stage('native-first-VM-root-and-geometry',f,0x7BD8)
    if(f.error,f.pc,f.detail)==(1,0x95960,0xD9D7C):
        c.admit(0xD9D7C,pool.read_va(c.raw,c.image['segments'],0xD9D7C,4),'actual target file-backed alignment initializer; native live value unobserved')
        f=c.stage('native-geometry-publishers-and-translation-entry',f,0x7BD8)
    if(f.error,f.pc,f.detail)==(1,0x968B8,0x50A548):
        c.cold(0x50A548,4,'first VM translation critical-section word')
        f=c.stage('native-VM-critical-state-to-architecture-boundary',f,0x7BD8)
    if(f.error,f.pc)==(3,0x967D0):
        serial_barriers(c.arch)
        f=c.stage('serial-memory-barriers-to-real-MMU-input',f,0x7BD8)
    if(f.error,f.pc)==(3,0x967E8):
        assert pool.value(bus,0x50A548,4)==lib.first_vm_critical_word(c.initial_daif)
        progress.update(AT_operation='AT S1E1R, X8',AT_word=hex(f.detail),translation_VA=hex(f.x[8]),
            PAR_EL1_supplied=False,critical_section_word=pool.value(bus,0x50A548,4),
            translation_input='same firmware EL1 translation regime/page tables or sourced AT/PAR result')
    if all(0x508700+j in bus.bytes for j in range(8)):
        progress.update(VM_root=hex(pool.value(bus,0x508718)),alignment=pool.value(bus,0x508710),page_bytes=pool.value(bus,0x508700),page_mask=pool.value(bus,0x508708))
        shift=int.from_bytes(pool.read_va(c.raw,c.image['segments'],0xB4080,4),'little')
        for name in ('page','page_mask'):
            function=getattr(lib,'config_native_'+name);function.argtypes=[C.c_uint32];function.restype=C.c_uint64
        for name in ('query_page','query_va'):
            function=getattr(lib,'config_native_'+name);function.argtypes=[C.c_uint64,C.c_uint32];function.restype=C.c_uint64
        assert progress['page_bytes']==lib.config_native_page(shift)
        assert progress['page_mask']==lib.config_native_page_mask(shift)
        if(f.error,f.pc)==(3,0x967E8):
            assert f.x[0]==lib.config_native_query_page(0x3B29C,shift)
            assert f.x[8]==lib.config_native_query_va(0x3B29C,shift)
        assert pool.value(bus,0x5087C0,1)==1
        progress.update(target_page_shift=shift,independent_C_geometry_query=True,
            query_origin='3b2a4 ADR X0,3b29c ->95cf8 shifts to page index ->967e4 reconstructs VA',
            VM_registration_flag=1,VM_constructor_return='3b720 pending before config+100 store1cc28',
            table_boundary='1cc40/1cc4c/1cc54 after VM constructor returns')
    if not f.error and f.pc==0x7BD8:
        progress.update(complete_constructor=True,dynamic_table_produced=True,
            dynamic_table=hex(pool.value(bus,c.cfg+0x1A8)),VM_constructor_return='complete')
    return c.save(f,progress)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-resource-pool-native'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-config-native-chain')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    result=continue_config(p.parse_args());print(__import__('json').dumps(result[0]['check'],indent=2))
