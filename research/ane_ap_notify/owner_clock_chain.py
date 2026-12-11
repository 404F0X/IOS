"""Continue the native owner on its own Bus with a finite software clock."""
from __future__ import annotations
import argparse,ctypes as C,inspect,os,subprocess,types
from pathlib import Path
import owner_native_chain as parent
pool,client,thread,heap=parent.pool,parent.client,parent.thread,parent.heap
CLOCK=dict(profile='LAB_FINITE_MONOTONIC_COUNTER_V1',frequency_hz=1_000_000,
    initial_ticks=0,increment_per_read=1,maximum_reads=1_000_000,
    source='independent software input; no device counter/frequency sample; exact94644 MRS rule from ane_thread_switch.machine.SwitchState')
EXTRA=((0x9B660,0x9B764),(0x9B768,0x9B824),(0x968A4,0x96900),(0xA5120,0xA512C),
    (0x94754,0x94774),(0xA57A8,0xA57B0),(0xA0224,0xA0390),(0xA5524,0xA552C),(0x87AA4,0x87B28),
    (0x3751C,0x37578),(0x37378,0x373FC),(0x1DCBC,0x1DCE0),
    (0x2355C,0x23C84),(0x1DC64,0x1DC84),(0x2AE44,0x2AF20),
    (0x9088,0x90A0),(0x92CC,0x92D4),(0x9B170,0x9B200),(0x9F7AC,0x9F80C))


class Architecture(thread.Architecture):
    def __init__(self):
        super().__init__();self.software_irq=True;self.counter_reads=0;self.system_inputs={}
    def operation(self,pc,word,a,b):
        if (pc,word)==(0x94644,0xD53BE028):
            if self.counter_reads>=CLOCK['maximum_reads']:raise KeyError('finite software counter exhausted')
            result=CLOCK['initial_ticks']+self.counter_reads*CLOCK['increment_per_read'];self.counter_reads+=1
            return result
        if (pc,word)in self.system_inputs:
            value=self.system_inputs[(pc,word)]
            if value=='daif':return self.daif
            if value=='fiq-mask':self.daif|=0x40;return 0
            if value=='fiq-unmask':self.daif&=~0x40;return 0
            return value
        return super().operation(pc,word,a,b)
    def state(self):
        return dict(daif=hex(self.daif),counter_reads=self.counter_reads,
            system_inputs=[[hex(pc),hex(word),value]for(pc,word),value in self.system_inputs.items()])
    def load(self,s):
        self.daif=int(s['daif'],16);self.counter_reads=s['counter_reads']
        self.system_inputs={(int(pc,16),int(word,16)):v for pc,word,v in s['system_inputs']}


def install_object_boundary(bus):
    """An absent C++ receiver cannot acquire ROM-header bytes as object RAM."""
    if getattr(bus,'owner_clock_object_boundary',False):return
    previous=bus.read
    def read(address,width):
        if bus.pc==0x37530 and not all(address+j in bus.bytes for j in range(width)):
            bus.failed_beat=(address,width);bus.accesses.append(('fault',bus.pc,address,width))
            raise KeyError((bus.pc,address,width))
        return previous(address,width)
    bus.read=read;bus.owner_clock_object_boundary=True


def original(bus,arch,initial,ram,final,expected,accesses,trace,visits=1,partial=None):
    """Reuse the original-word oracle; only declared architecture reads differ."""
    source=inspect.getsource(thread.original)
    marker='    namespace=dict(pool.__dict__,dc_hook=dc_hook'
    assert marker in source
    source=source.replace(marker,"    irq_sites.update({0x94644:(0xD53BE028,8,False)})\n"
        "    irq_sites.update({pc:(word,None if isinstance(v,str) and v.startswith('fiq-') else word&31,isinstance(v,str) and v.startswith('fiq-')) for (pc,word),v in arch.system_inputs.items()})\n"+marker)
    source=source.replace('initial_daif=0x80','initial_daif=arch.daif')
    if partial:
        # A real STP can commit its first beat before its second beat faults.
        # Execute that original instruction in UC and catch the identical strict
        # write failure, rather than stopping before its committed first beat.
        start='        uc.emu_start(int(initial_frame[\'pc\'], 16), final_pc + 4, count=3000000)'
        if visits>1:start=start.replace('final_pc + 4','0')
        replacement='        try:\n    '+start+'\n        except KeyError as exc:\n            assert exc.args[0]=='+repr(tuple(partial))
        marker_exec="    exec(compile(source,__file__+':original-unicorn','exec'),namespace)"
        patch="    source=source.replace("+repr(start)+","+repr(replacement)+")\n"+marker_exec
        source=source.replace(marker,"    source=source.replace("+repr(marker_exec)+","+repr(patch)+")\n"+marker)
    namespace=dict(thread.__dict__);exec(compile(source,__file__+':original-word-counter','exec'),namespace)
    check=namespace['original'](bus,arch,initial,ram,final,expected,accesses,trace,visits)
    check['architecture']='original Unicorn words/CAS/DCZVA; inherited software DAIF80 and explicit finite monotonic counter'
    return check


class Continuation:
    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[];self.factory_started=False
        self.saved,self.bus,old,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        install_object_boundary(self.bus)
        self.abi=pool.load_abi(args.artifact_root);self.arch=Architecture();self.arch.daif=old.daif
        self.cfg=int(self.saved['check']['configuration'],16);self.owner=int(self.saved['check']['owner_under_construction'],16)
        self.factory_state=self.saved['original_factory_frame']
        self.stacks={a:bytes(self.bus.bytes[a+j]for j in range(0x10000))for a in(0x7D200000,0x7D500000)}
        pool.write(self.out/'native-counter-boundary.json.gz',dict(frame=pool.frame_json(self.pending),error=int(self.pending.error),
            detail=hex(self.pending.detail),ram_overlay=pool.pack_overlay({},self.bus.bytes),source_checkpoint=str(args.parent/'checkpoint.json'),guest_replay=0))
        self.resumed=None
        if args.resume:
            self.resumed=pool.read(self.out/'checkpoint.json');check=self.resumed['check']
            self.bus.bytes=client.unpack(self.resumed['ram_overlay']);self.arch.load(self.resumed['architecture'])
            self.pending=pool.restore_frame(self.abi,self.resumed['frame'],self.resumed['frame_error'],int(self.resumed['frame_detail'],16))
            self.rows=list(check['stages']);self.inputs=list(check['inputs']);self.factory_started=check['owner_complete']
        source=pool.read(self.out/'source.json')if(self.out/'source.json').exists()else None
        bound={int(w[0],16)for w in source['words']}if source else set()
        if source and all(a in bound for lo,hi in EXTRA for a in range(lo,hi,4)):
            self.words=source['words'];self.code={int(w[0],16):bytes.fromhex(w[1])for w in self.words}
            self.raw=args.payload.read_bytes();self.image=pool.macho(self.raw)
        else:
            build=types.FunctionType(parent.build.__code__,dict(parent.build.__globals__,EXTRA=parent.EXTRA+EXTRA))
            self.code,self.words,self.raw,self.image=build(args)
        self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],clock=CLOCK,parent_guest_replay=0,
            original_factory_frame=self.factory_state,allocation_return_services=0,base_return_services=0))

    def stage(self,name,f,boundary):
        self.last_stage=name;path=self.out/(name+'.json.gz');target=self.out/(name+'-target.json.gz')
        initial=pool.frame_json(f);ram=dict(self.bus.bytes);arch_before=self.arch.state()
        if path.exists():
            saved=pool.read(path);assert saved['initial_frame']==initial and client.unpack(saved['initial_ram'])==ram and saved['architecture_before']==arch_before
            self.bus.bytes=client.unpack(saved['ram_overlay']);self.arch.load(saved['architecture_after']);self.rows.append(saved['check'])
            return pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
        if target.exists():
            saved=pool.read(target);assert saved['initial_frame']==initial and client.unpack(saved['initial_ram'])==ram and saved['architecture_before']==arch_before
            self.bus.bytes=client.unpack(saved['ram_overlay']);self.arch.load(saved['architecture_after'])
            f=pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16));accesses=saved['accesses']
        else:
            self.bus.accesses=[];f.error=f.detail=0;self.engine.frame=f;result=self.engine.run(boundary);accesses=list(self.bus.accesses)
            saved=dict(initial_frame=initial,initial_ram=pool.pack_overlay({},ram),architecture_before=arch_before,
                architecture_after=self.arch.state(),frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
                result=result,ram_overlay=pool.pack_overlay({},self.bus.bytes),accesses=accesses)
            pool.write(target,saved)
        arch_after=self.arch.state();self.arch.load(arch_before)
        # A strict instruction may be reached repeatedly before it finally faults.
        visits=sum(1 for r in accesses if r[1]==f.pc and r[0]=='fault');partial=None
        if f.error==1:
            # Successful visits to the faulting PC each produce one same-width access.
            fault=next((r for r in reversed(accesses)if r[0]=='fault'and r[1]==f.pc),None)
            if fault is None:fault=('fault',*saved['result'][1][-1])
            visits=sum(1 for r in accesses if r[1]==f.pc and r[0]in('r','w')and r[3]==fault[3])+1
            mnemonic=next((w[2]for w in self.words if int(w[0],16)==f.pc),'')
            if mnemonic=='stp':
                writes=sum(r[0]=='w'and r[1]==f.pc for r in accesses);visits=writes//2+1
                if writes%2:partial=tuple(fault[1:]);visits+=1
        check=original(self.bus,self.arch,initial,ram,pool.frame_json(f),dict(self.bus.bytes),accesses,self.out/(name+'-pcs.gz'),max(1,visits),partial)
        assert self.arch.state()==arch_after,(self.arch.state(),arch_after)
        check.update(name=name,status='PASS_STRICT_BOUNDARY'if f.error else'PASS',pc=hex(f.pc),error=int(f.error),detail=hex(f.detail),
            counter_reads=arch_after['counter_reads']-arch_before['counter_reads'],partial_pair_store_checked=bool(partial))
        saved['check']=check;pool.write(path,saved);self.rows.append(check)
        print(name,check['instructions'],hex(f.pc),int(f.error),hex(f.detail),flush=True)
        return f

    def admit(self,address,data,role):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),
            data=data.hex()if len(data)<=32 else('CC write backing'if set(data)=={0xCC}else'actual file bytes'),role=role))
        pool.write(self.out/'input.json',dict(clock=CLOCK,inputs=self.inputs,architecture=self.arch.state()))

    def sources(self,f,boundary,label):
        while f.error:
            if f.error==2 and int(f.pc)in self.bus.code:
                f=self.stage(label+'-bound-original-'+hex(f.pc)[2:],f,boundary);continue
            if f.error==3:
                sites={(0xA4540,0xD53B423B):'daif',(0xA4564,0xD53B4228):'daif',
                    (0xA4544,0xD50341DF):'fiq-mask',(0xA4574,0xD50341DF):'fiq-mask',(0xA456C,0xD50341FF):'fiq-unmask',
                    (0x9B6D8,0xD53B4237):'daif',(0x9B3A0,0xD5384248):4,
                    (0x94754,0xD5384248):4,(0x94760,0xD5384208):1}
                key=(int(f.pc),int(f.detail))
                if key not in sites:break
                self.arch.system_inputs[key]=sites[key]
                self.inputs.append(dict(pc=hex(f.pc),word=hex(f.detail),value=sites[key],
                    role='explicit software EL1h cold bootstrap architecture input (CurrentEL1/SPSEL1); existing call stack is active software SP_EL1; exact WorkerState operation rule, native strict Frame saved'))
                pool.write(self.out/'input.json',dict(clock=CLOCK,inputs=self.inputs,architecture=self.arch.state()))
                f=self.stage(label+'-architecture-'+hex(f.pc)[2:],f,boundary);continue
            if f.error!=1:break
            address=int(f.detail);snapshot=pool.read(self.out/(self.last_stage+'.json.gz'))
            if label=='factory'and address==0x5086F8:break
            fault=next((r for r in reversed(snapshot['accesses'])if r[0]=='fault'and r[1]==f.pc and r[2]==address),None)
            if fault is None:fault=('fault',*snapshot['result'][1][-1])
            size=fault[3]
            section=next((s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address and address+size<=int(s['address'],16)+int(s['size'],16)),None)
            if(f.pc,address)==(0x9B610,0x50A5B8):
                self.admit(address,b'\xCC'*0x400,'write-only ready-list-head storage admission; actual9b5f4..9b61c loops64x16 and produces every empty self-link; size bound9b600')
            elif address==0xD9D28:
                self.admit(address,CLOCK['frequency_hz'].to_bytes(4,'little'),'explicit LAB software timer frequency, not hardware initialization')
            elif section and(section['name']=='__const' or address in(0xD9D40,0xD9D60,0xD9D64) or 0xDA060<=address<0xDA0F0):
                self.admit(address,pool.read_va(self.raw,self.image['segments'],address,size),
                    'actual file initializer; explicit cold timer/library object ABI'if address>=0xD9D00 else'actual immutable target file input')
            elif section and int(section['flags'],16)&255==1:
                self.admit(address,bytes(size),'fresh software cold target S_ZEROFILL first-use bytes after strict missing Frame; native code remains producer')
            else:break
            f=self.stage(label+'-source-'+hex(f.pc)[2:]+'-'+hex(address)[2:],f,boundary)
        return f

    def save(self,f,extra):
        assert bytes(self.bus.bytes[0x7D200000+j]for j in range(0x10000))==self.stacks[0x7D200000]
        if not self.factory_started:assert bytes(self.bus.bytes[0x7D500000+j]for j in range(0x10000))==self.stacks[0x7D500000]
        check=dict(status='PASS_OWNER_CLOCK_CONTINUATION',new_original_instructions=sum(r['instructions']for r in self.rows),
            parent_guest_replay=0,allocation_return_services=0,base_return_services=0,old_RAM_imported=False,
            configuration=hex(self.cfg),owner_under_construction=hex(self.owner),clock=CLOCK,counter_reads=self.arch.counter_reads,
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),config_live_stack_preserved=True,
            factory_stack_preserved_during_interposition=True,inputs=self.inputs,stages=self.rows,**extra)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='NATIVE_OWNER_WITH_EXPLICIT_SOFTWARE_CLOCK',frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),architecture=self.arch.state(),original_factory_frame=self.factory_state,check=check))
        pool.write(self.out/'checks.json',check);return check

    def owner_result(self):
        bus=self.bus;get=lambda a,n=8:pool.value(bus,a,n)
        wrappers=get(self.owner+0x78);queue=get(self.owner+0x80);capacity=get(queue,4);cells=get(queue+0x18)
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
        lib=C.CDLL(str((self.out/'reference.so').resolve()))
        reference=lib.owner_clock_free_queue;reference.argtypes=[C.c_void_p,C.c_uint32,C.c_uint32,C.c_uint32,C.c_uint32]
        assert reference(bytes(bus.bytes[cells+j]for j in range(capacity*9)),capacity,get(queue+0x10,4),get(queue+0x14,4),128)
        terminator=get(0x50AA08);registry=get(0x50AE10);assert get(0x50AE18,4)==2 and get(registry+8)==terminator and get(terminator+0x10)==1
        name=bytes(bus.bytes[wrappers+2+j]for j in range(32)).split(b'\0')[0];assert name==b'TASKTERMINATOR'
        assert get(terminator+0x28,1)==62 and get(wrappers,1)==1
        model=lib.owner_clock_ready_heads;model.argtypes=[C.c_void_p,C.c_uint64,C.c_uint32,C.c_uint64]
        assert model(bytes(bus.bytes[0x50A5B8+j]for j in range(0x400)),0x50A5B8,62,terminator)
        assert get(0x50A5A8)==1<<62 and get(0x50A5B0,4)==1
        semaphores=[get(wrappers+j*0xF0+0x70)for j in range(1,128)]
        assert len(set(semaphores))==127 and all(get(s)==0 for s in semaphores)
        convert=lib.owner_clock_convert;convert.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint32,C.c_uint32];convert.restype=C.c_uint64
        sample=CLOCK['initial_ticks'];expected=convert(sample,get(0xD9D40),get(0xD9D64,1),get(0xD9D60,4),get(0xD9D28,4))
        stats=get(self.owner+0xB8);assert get(stats+0x90)==expected==get(stats+0xC0)
        return dict(owner=hex(self.owner),owner_free_queue=hex(queue),owner_available_slots=127,
            reserved_TASKTERMINATOR=hex(terminator),terminator_registry_id=1,registry_capacity=2,
            reserved_name=name.decode(),reserved_priority=62,ready_threads=1,ready_priority_mask=hex(1<<62),
            free_wrapper_semaphores=127,first_accounting_timestamp=expected,
            independent_C=dict(free_queue=True,ready_heads=True,clock_conversion=True),
            owner_publisher='37c7c ->5087a0;1dd2c ->cfg+80')

    def credit_pool(self,f):
        """Real cfg block produces the additional factory credit counter."""
        assert(f.error,f.pc,f.detail)==(1,0x37530,0x48)
        # Keep the attempted null-receiver Frame; restart at the actual caller's
        # saved LDR after installing its previously missing dependency.
        pool.write(self.out/'native-missing-credit-pool.json',dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),retry_ABI='saved85c04 caller before failed dependency load; current Bus retained'))
        stack=0x7D700000;self.admit(stack,b'\xCC'*0x10000,'new credit-pool component stack; live config/factory stacks retained')
        frame=pool.restore_frame(self.abi,pool.frame_json(f));frame.pc=0x1DCBC;frame.sp=stack+0xFF00;frame.x[19]=self.cfg;frame.x[30]=stack+0x10000
        frame=self.stage('actual-config-credit-pool-caller-1dcbc',frame,0x1DCE0)
        frame=self.sources(frame,0x1DCE0,'credit-pool')
        if frame.error:return frame,False
        credit=pool.value(self.bus,0x508798);assert credit==pool.value(self.bus,self.cfg+0x78)
        assert [pool.value(self.bus,credit+a)for a in(0x40,0x48,0x50,0x58)]==[1024,1024,0,0]
        call=pool.read(self.out/'factory-source-85c04-508798.json.gz')['initial_frame']
        frame=self.stage('actual85c04-caller-retry-after-native-credit-publisher',pool.restore_frame(self.abi,call),0x3D2B4)
        frame=self.sources(frame,0x3D2B4,'factory')
        return frame,True

    def dispatch_pool(self,f):
        assert(f.error,f.pc,f.detail)==(1,0x23588,0x5086F8)
        native=pool.frame_json(f);frame=pool.restore_frame(self.abi,native)
        frame.pc=0x1DC64;frame.sp=0x7D70FF00;frame.x[19]=self.cfg;frame.x[30]=0x7D710000
        frame=self.stage('actual-config-dispatch-pool-caller-1dc64',frame,0x1DC84)
        frame=self.sources(frame,0x1DC84,'dispatch-pool')
        if frame.error:return frame,{}
        obj=pool.value(self.bus,0x5086F8);assert obj==pool.value(self.bus,self.cfg+0x58)
        count=pool.value(self.bus,obj+0x40);assert count==pool.value(self.bus,self.cfg+0xC0)==64
        q=pool.value(self.bus,obj+0x50);cells=pool.value(self.bus,q+0x18)
        ids=[pool.value(self.bus,cells+9*j+1)for j in range(count)]
        assert len(set(ids))==count and all(bytes(self.bus.bytes[a+j]for j in range(0x38))==bytes(0x38)for a in ids)
        assert(pool.value(self.bus,q,4),pool.value(self.bus,q+0x10,4),pool.value(self.bus,q+0x14,4))==(65,0,64)
        frame=self.stage('original23588-consumes-real-dispatch-inventory',pool.restore_frame(self.abi,native),0x3D2B4)
        frame=self.sources(frame,0x3D2B4,'factory')
        return frame,dict(dispatch_pool=hex(obj),dispatch_resources_produced=count,dispatch_resource_bytes=0x38)

    def registry_growth_result(self,f):
        assert(f.error,f.pc,f.detail)==(1,0x9F7BC,0x7C300FF8)
        bus=self.bus;new=pool.value(bus,0x50AE10);capacity=pool.value(bus,0x50AE18,4);assert capacity==10
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
        lib=C.CDLL(str((self.out/'reference.so').resolve()));model=lib.owner_clock_registry_grow
        model.argtypes=[C.c_void_p,C.c_uint32,C.c_void_p,C.c_uint32]
        result=(C.c_ubyte*80)();model(bytes(bus.bytes[0x7C301000+j]for j in range(16)),2,result,10)
        assert bytes(result)==bytes(bus.bytes[new+j]for j in range(80))
        assert pool.value(bus,new)==0x7C300000 and pool.value(bus,new+8)==pool.value(bus,0x50AA08)
        return dict(registry_growth=dict(old_pointer='0x7c301000',old_capacity=2,new_pointer=hex(new),new_capacity=capacity,
            producer='9b41c add capacity8 ->9b170 native allocation/copy/zero ->9b1d8/1e0 publication',
            independent_C_all_registry_bytes=True,new_worker_ID_not_registered=True,
            pending_old_free='9b1e8 ->a58b8 ->9f7ac ->9f7bc LDUR[pointer-8]; finite software registry lacks native allocation header'))


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');previous=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,_,_,_=parent.restore_checkpoint(payload,artifact_root,previous)
    abi=pool.load_abi(artifact_root);source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    bus.bytes=client.unpack(saved['ram_overlay']);arch=Architecture();arch.load(saved['architecture'])
    install_object_boundary(bus)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    pool.write(args.output/'experiment.json',dict(hypothesis='an explicitly finite software monotonic clock continues the same native owner allocation/base chain through its reserved thread and free queue to real5087a0 publication, then original factory2300c',
        clock=CLOCK,inputs='only code rules reused from ane_worker; no architecture/fixture RAM import; exact static file or cold S_ZEROFILL admitted after strict saved read',
        invariant='original CNTPCT stop retained; initial registry capacity2 changes only through actual9b170 growth caller, never ABI expansion;0 allocation/base services; independent config/factory/live component stacks retained',
        exclusion='next native CPU/thread/system input is strictly saved before any explicit additional ABI',
        credit_pool_extension='if actual37530 faults on null48: retain Frame, use actual cfg1dcbc block/37378 to construct1024 credits from already produced cfg+e8, then explicit saved85c04 dependency-retry caller ABI on current Bus',
        dispatch_extension='actual23588 missing5086f8 remains strict; interpose cfg1dc64/2af1c with native64x38 inventory, then resume unchanged23588 Frame'))
    o=Continuation(args)
    if o.resumed:
        check=o.resumed['check']
        keys=('owner_complete','full_factory_returned','owner','owner_free_queue','owner_available_slots','reserved_TASKTERMINATOR',
            'terminator_registry_id','registry_capacity','reserved_name','reserved_priority','ready_threads','ready_priority_mask',
            'free_wrapper_semaphores','first_accounting_timestamp','independent_C','owner_publisher','credit_pool_complete',
            'dispatch_pool','dispatch_resources_produced','dispatch_resource_bytes')
        progress={k:check[k]for k in keys if k in check};f=o.pending
        f=o.sources(f,0x3D2B4 if progress['owner_complete']else 0x1DD30,'factory'if progress['owner_complete']else'owner')
    else:
        f=o.stage('software-counter-continues-native-owner',o.pending,0x1DD30)
        f=o.sources(f,0x1DD30,'owner');progress=dict(owner_complete=False,full_factory_returned=False)
    if not f.error and not progress['owner_complete']:
        assert pool.value(o.bus,0x5087A0)==o.owner==pool.value(o.bus,o.cfg+0x80)
        progress.update(o.owner_result(),owner_complete=True);o.factory_started=True
        f=o.stage('original-factory2300c-consumes-native-owner',pool.restore_frame(o.abi,o.factory_state),0x3D2B4)
        f=o.sources(f,0x3D2B4,'factory')
    if(f.error,f.pc,f.detail)==(1,0x37530,0x48):
        f,progress['credit_pool_complete']=o.credit_pool(f)
    if(f.error,f.pc,f.detail)==(1,0x23588,0x5086F8):
        f,fields=o.dispatch_pool(f);progress.update(fields)
    if(f.error,f.pc,f.detail)==(1,0x9F7BC,0x7C300FF8):progress.update(o.registry_growth_result(f))
    for name,global_address in [('owner',0x5087A0),('dispatch',0x5086F8)]:
        if global_address in o.bus.bytes and pool.value(o.bus,global_address):
            obj=pool.value(o.bus,global_address);q=pool.value(o.bus,obj+(0x80 if name=='owner'else 0x50));capacity=pool.value(o.bus,q,4);cells=pool.value(o.bus,q+0x18)
            progress[name+'_available_at_stop']=sum(pool.value(o.bus,cells+j*9,1)!=0 for j in range(capacity))
    if progress.get('credit_pool_complete'):
        credit=pool.value(o.bus,0x508798);progress['credit_pool']=hex(credit)
        progress['credit_state_at_stop']=[pool.value(o.bus,credit+a)for a in(0x40,0x48,0x50,0x58)]
    progress['full_factory_returned']=not f.error and f.pc==0x3D2B4
    return o.save(f,progress)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-owner-native-chain'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-owner-clock-chain')]:p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true',help='resume this new continuation checkpoint without guest replay')
    result=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in result.items()if k not in('stages','inputs')},indent=2))
