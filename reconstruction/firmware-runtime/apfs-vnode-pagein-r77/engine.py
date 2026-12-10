"""Persistent engines, without fixtures or stage entry installations."""
import ctypes as C
import json
import pathlib
import unicorn as uc
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from runtime import Frame,Env,U

class Bus:
    def __init__(self,image):
        self.image=image;self.regions={};self.log=[];self.event_gate=None;self.pc=0;self.raw_access=[]
        self.step=(0,0);self.logical=[];self.code={};self.cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);self.uninitialized=set()
        self.physical=None;self.domain=None;self.atomic_locked=False
    def attach_physical(self,store,domain='xnu'):
        if self.physical is not None:raise ValueError('physical store already attached')
        self.physical=store;self.domain=domain
    def declare_alias(self,va,pa,width,permissions,source,generation):
        if self.physical is None:raise ValueError('physical store missing')
        if any(va<b+len(d) and b<va+width for b,d in self.regions.items()):raise ValueError('alias overlaps anonymous resource')
        if any(va<a+n and a<va+width for a,n,*_ in self.image.segments):raise ValueError('alias overlaps embedded image')
        return self.physical.alias(self.domain,va,pa,width,permissions,source,generation)
    def physically_mapped(self,address,width):
        return self.physical is not None and all(any(a.domain==self.domain and a.va<=v<a.va+a.length for a in self.physical.aliases) for v in range(address,address+width))
    def atomic_begin(self):
        if self.physical is not None:
            if self.atomic_locked:raise RuntimeError('nested guest atomic')
            self.physical.lock.acquire();self.atomic_locked=True
    def atomic_end(self):
        if self.atomic_locked:self.atomic_locked=False;self.physical.lock.release()
    def logical_access(self,direction,address):
        if not self.logical or self.logical[-1]['instruction']!=self.step:
            i=next(self.cs.disasm(self.code[self.pc],self.pc));name=i.op_str.split(', ')[0]
            width=1 if i.mnemonic.endswith('b') else 2 if i.mnemonic.endswith('h') else 4 if name.startswith(('w','s')) else 16 if name.startswith('q') else 8
            pair=i.mnemonic in ('ldp','ldnp','stp','stnp')
            widths=[width,width] if pair and name.startswith(('q','d','s')) else [width*2] if pair else [64] if i.mnemonic=='dc' else [width]
            self.logical.append(dict(instruction=self.step,pc=self.pc,mnemonic=i.mnemonic,address=address,widths=widths,beats=[],fault=None))
        return self.logical[-1]
    def emit(self,row):
        self.log.append(row)
        try:
            if self.atomic_locked and row[0]=='event' and row[2] in (4,5,6):
                pc,kind,width,address,expected,desired,old=row[1:]
                if self.physically_mapped(address,width):
                    instruction=next(self.cs.disasm(self.code[pc],pc))
                    self.physical.history.append(('guest-atomic',self.domain,pc,self.physical.resolve(self.domain,address,'r'),width,instruction.mnemonic,expected,desired,old))
            return True if self.event_gate is None else self.event_gate(row)
        finally:
            if row[0]=='event' and row[2] in (4,5,6):self.atomic_end()
    def declare(self,address,data):
        if any(address<b+len(d) and b<address+len(data) for b,d in self.regions.items()):raise ValueError('overlap')
        self.regions[address]=bytearray(data)
    def locate(self,address,width):
        for base,data in self.regions.items():
            if base<=address and address+width<=base+len(data):return data,address-base
        return None,None
    def reserve_output(self,address,width):
        """Writable storage with no readable entry bytes until guest stores."""
        self.declare(address,bytes(width));self.uninitialized.update(range(address,address+width))
    def beat_width(self):
        i=next(self.cs.disasm(self.code[self.pc],self.pc))
        if i.mnemonic in ('ldp','ldnp','stp','stnp') and i.op_str.startswith(('w','s')):return 4
        return 8
    def read_backing(self,address,width):
        if self.physically_mapped(address,width):return self.physical.read(self.domain,address,width,(self.pc,self.step))
        data,offset=self.locate(address,width)
        if data is not None:return bytes(data[offset:offset+width])
        parts=[]
        for a in range(address,address+width):
            if self.physically_mapped(a,1):
                parts.append(self.physical.read(self.domain,a,1,(self.pc,self.step)));continue
            data,k=self.locate(a,1)
            parts.append(bytes(data[k:k+1]) if data is not None else self.image.read(a,1))
        return b''.join(parts)
    def write_backing(self,address,value):
        if self.physically_mapped(address,len(value)):
            self.physical.write(self.domain,address,value,(self.pc,self.step));return
        data,offset=self.locate(address,len(value))
        if data is not None:data[offset:offset+len(value)]=value;return
        if not any(self.locate(a,1)[0] is not None or self.physically_mapped(a,1) for a in range(address,address+len(value))):
            self.image.write(address,value);return
        # Validate the entire Normal-memory beat before any byte is committed.
        destinations=[]
        for a in range(address,address+len(value)):
            if self.physically_mapped(a,1):
                pa=self.physical.resolve(self.domain,a,'w');self.physical.locate(pa)
                destinations.append((a,'physical',pa));continue
            data,k=self.locate(a,1)
            if data is None:self.image.raw_byte(a)
            destinations.append((a,data,k))
        for v,(a,data,k) in zip(value,destinations):
            if data=='physical':self.physical.write(self.domain,a,bytes([v]),(self.pc,self.step))
            elif data is None:self.image.write(a,bytes([v]))
            else:data[k]=v
    def read(self,address,width):
        logical=self.logical_access('r',address)
        attempt=['r',self.pc,address,width,None,self.step];self.raw_access.append(attempt)
        pieces=[]
        quantum=self.beat_width()
        for k in range(0,width,quantum):
            target=address+k;size=min(quantum,width-k);self.failed_beat=(target,size)
            try:
                if any(a in self.uninitialized for a in range(target,target+size)):raise KeyError(('uninitialized',hex(target)))
                value=self.read_backing(target,size)
            except KeyError:logical['fault']=['r',target,size];raise
            pieces.append(value);self.log.append(['r',self.pc,target,value.hex()])
            logical['beats'].append(['r',target,size,value.hex()])
        value=b''.join(pieces)
        attempt[4]=value.hex()
        return value
    def write(self,address,value):
        logical=self.logical_access('w',address)
        attempt=['w',self.pc,address,len(value),None,self.step];self.raw_access.append(attempt)
        quantum=self.beat_width()
        for k in range(0,len(value),quantum):
            target=address+k;part=bytes(value[k:k+quantum]);self.failed_beat=(target,len(part))
            try:
                self.write_backing(target,part)
            except KeyError:logical['fault']=['w',target,len(part)];raise
            self.uninitialized.difference_update(range(target,target+len(part)))
            self.log.append(['w',self.pc,target,part.hex()])
            logical['beats'].append(['w',target,len(part),part.hex()])
        attempt[4]=bytes(value).hex()

class Arch:
    def __init__(self,pac,registers):
        self.pac=pac;self.registers=dict(registers);self.cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def operation(self,pc,word,a,b):
        ins=next(self.cs.disasm(word.to_bytes(4,'little'),pc));m=ins.mnemonic
        if m in ('pacibsp','paciasp'):return self.pac.sign(a,b,'ib' if m=='pacibsp' else 'ia')
        if m in ('retab','retaa','autibsp','autiasp'):return self.pac.auth(a,b,'ib' if m in ('retab','autibsp') else 'ia')
        if m in ('pacda','pacdb','pacia','pacib','paciza'):
            return self.pac.sign(a,b,{'pacda':'da','pacdb':'db','pacia':'ia','pacib':'ib','paciza':'ia'}[m])
        if m in ('autda','autdb','autia','autib','braa','blraa','blraaz'):
            return self.pac.auth(a,b,{'autda':'da','autdb':'db','autia':'ia','autib':'ib','braa':'ia','blraa':'ia','blraaz':'ia'}[m])
        if m=='mrs':
            name=ins.op_str.split(', ')[1];value=self.registers[name]
            if name=='cntvctss_el0':self.registers[name]+=24
            return value
        if m=='dc' and ins.op_str.startswith('zva,'):return self.registers['dczva_bytes']
        if m in ('xpaci','xpacd'):
            # QEMU v9.2 pauth_strip does not authenticate. This finite software
            # profile uses the same canonical VA shape for code and data;
            # opaque registered tokens resolve without checking key/modifier.
            matches={pointer for (key,modifier,token),pointer in self.pac.tokens.items() if token==a}
            if len(matches)==1:return matches.pop()
            if not matches and (a<1<<48 or a>>48==0xffff):return a
        raise KeyError(('architecture',hex(pc),m,a,b))

class Original:
    def __init__(self,bus,arch,frame,code):
        self.bus=bus;self.arch=arch;self.frame=frame;self.code=code;self.stop=None
        self.u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);self.pages=set();self.cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
        self.cs.detail=True
        self.bus.code=code;self.invocations=0
        # Unicorn page translation is not Bus availability. Pre-map image and
        # declared ranges so its page-fault granularity cannot choose a
        # different cutpoint from strict, ordered Bus beats.
        for va,vm,file,filesize,name in bus.image.segments:self.map(va,vm)
        for address,data in bus.regions.items():self.map(address,len(data))
        for address,word in code.items():self.map(address,len(word));self.u.mem_write(address,word)
        self.u.hook_add(uc.UC_HOOK_CODE,self.hook)
        self.u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.memory)
        self.u.hook_add(uc.UC_HOOK_MEM_INVALID,self.invalid)
    def map(self,address,width):
        for page in range(address&~0x3fff,(address+width+0x3fff)&~0x3fff,0x4000):
            if page not in self.pages:self.u.mem_map(page,0x4000);self.pages.add(page)
    def reg(self,name):
        name={'fp':'x29','lr':'x30'}.get(name,name)
        return getattr(A,'UC_ARM64_REG_'+name.upper())
    def readreg(self,name):return 0 if name in ('xzr','wzr') else self.u.reg_read(self.reg(name))
    def writereg(self,name,value):
        if name not in ('xzr','wzr'):self.u.reg_write(self.reg(name),value)
    def fail(self,cause,error=1,detail=0):
        self.stop=cause;self.frame.error=error;self.frame.detail=detail;self.u.emu_stop()
    def invalid(self,u,kind,address,width,value,ctx):
        if kind==uc.UC_MEM_FETCH_UNMAPPED:self.fail(('pc',address),2,address);return False
        try:
            if kind==uc.UC_MEM_WRITE_UNMAPPED:
                # All declared/image ranges are pre-mapped. An unbacked store
                # must still report its actual Bus attempt and fault cutpoint.
                self.bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
                raise RuntimeError('new writable Bus range was not mapped at entry')
            data=self.bus.read(address,width)
            self.completed_read=(address,width,data)
            self.map(address,width);u.mem_write(address,data);return True
        except KeyError as exc:
            self.rollback=True;self.fault_address=self.bus.failed_beat[0]
            self.fail(('strict',exc.args),1,self.fault_address);return False
    def memory(self,u,kind,address,width,value,ctx):
        try:
            if kind==uc.UC_MEM_READ:
                completed=getattr(self,'completed_read',None)
                if completed is not None and completed[0]==address and width<=completed[1]:
                    data=completed[2][:width]
                    self.completed_read=(address+width,completed[1]-width,completed[2][width:]) if width<completed[1] else None
                else:data=self.bus.read(address,width)
                u.mem_write(address,data)
            else:self.bus.write(address,(value&((1<<(width*8))-1)).to_bytes(width,'little'))
        except KeyError as exc:
            self.rollback=True;self.fault_address=self.bus.failed_beat[0]
            self.fail(('strict',exc.args),1,self.fault_address)
    def hook(self,u,pc,size,ctx):
        if pc in self.boundaries:u.emu_stop();return
        if pc not in self.code:self.fail(('pc',pc),2,pc);return
        self.bus.pc=pc
        self.bus.step=(self.invocations,self.instruction_counter);self.instruction_counter+=1
        self.before=([self.readreg('x'+str(j)) for j in range(31)],self.readreg('sp'),self.readreg('nzcv'),[self.readreg('q'+str(j)) for j in range(32)],pc)
        raw=self.code[pc];word=int.from_bytes(raw,'little');i=next(self.cs.disasm(raw,pc));m=i.mnemonic;names=i.op_str.split(', ')
        self.current_instruction=i;self.before_log=len(self.bus.log)
        try:
            if m=='dc' and names[0]=='zva':
                address=self.readreg(names[1]);granule=self.arch.operation(pc,word,address,0)
                if granule!=64:raise KeyError(('dczva_granule',granule))
                if not self.bus.emit(['event',pc,3,word,0,address,0,granule]):
                    self.fail(('native',6,pc),6,pc);return
                for offset in range(0,64,8):
                    target=(address&~63)+offset
                    try:self.bus.write(target,bytes(8))
                    except KeyError as exc:self.fail(('strict',exc.args),1,target);return
                    self.map(target,8);u.mem_write(target,bytes(8))
                self.writereg('pc',pc+4)
            elif m in ('pacibsp','paciasp','retab','retaa','autibsp','autiasp','pacda','pacdb','pacia','pacib','autda','autdb','autia','autib','braa','blraa','blraaz','paciza','mrs','xpaci','xpacd'):
                sp=m.endswith('sp') or m in ('retab','retaa')
                a=self.readreg('x30' if sp else names[0]) if m!='mrs' else 0
                b=self.readreg('sp') if sp else self.readreg(names[1]) if len(names)>1 and m!='mrs' else 0
                result=self.arch.operation(pc,word,a,b)
                if not self.bus.emit(['event',pc,3,word,0,a,b,result]):
                    self.fail(('native',6,pc),6,pc);return
                if m in ('retab','retaa','braa','blraa','blraaz'):
                    if m.startswith('bl'):self.writereg('x30',pc+4)
                    self.writereg('pc',result)
                else:self.writereg('x30' if sp else names[0],result);self.writereg('pc',pc+4)
            elif m in ('ldset','ldseta','ldsetl','ldsetal','ldadd','ldadda','ldaddl','ldaddal','casa','casl','casal','casalh'):
                self.bus.atomic_begin()
                address=self.readreg(names[2].strip('[]'));expected=self.readreg(names[0]);desired=self.readreg(names[1]);width=2 if m.endswith('h') else 4 if names[0].startswith('w') else 8
                if address&(width-1):raise KeyError(('alignment',address))
                old=int.from_bytes(self.bus.read(address,width),'little');mask=(1<<(width*8))-1
                operation=2 if m.startswith('ldset') else 1 if m.startswith('ldadd') else 0
                if operation or old==(expected&mask):
                    new=old|expected if operation==2 else old+expected if operation==1 else desired
                    data=(new&mask).to_bytes(width,'little');self.bus.write(address,data);self.map(address,width);u.mem_write(address,data)
                if not self.bus.emit(['event',pc,6 if operation==2 else 5 if operation else 4,width,address,expected,0 if operation else desired,old]):
                    self.fail(('native',6,pc),6,pc);return
                self.writereg(names[1] if operation else names[0],old)
                self.writereg('pc',pc+4)
            elif m=='ldapur':
                memory=i.operands[1].mem
                if memory.index:raise KeyError(('unsupported_ldapur_index',pc))
                address=(self.readreg(i.reg_name(memory.base))+memory.disp)&((1<<64)-1)
                width=4 if names[0].startswith('w') else 8
                value=int.from_bytes(self.bus.read(address,width),'little')
                if not self.bus.emit(['event',pc,10,word,address,0,0,value]):
                    self.fail(('native',6,pc),6,pc);return
                self.writereg(names[0],value);self.writereg('pc',pc+4)
        except KeyError as exc:
            if exc.args and isinstance(exc.args[0],tuple) and exc.args[0][0]=='alignment':
                self.fail(('native',7,address),7,address)
            elif m in ('ldset','ldseta','ldsetl','ldsetal','ldadd','ldadda','ldaddl','ldaddal','casa','casl','casal','casalh','ldapur'):
                self.fail(('strict',exc.args),1,address)
            else:self.fail(('strict',exc.args),3,word)
        finally:self.bus.atomic_end()
    def run(self,boundaries,limit=100000):
        self.boundaries=set(boundaries);self.stop=None;f=self.frame
        self.invocations+=1;self.instruction_counter=0
        self.rollback=False
        self.completed_read=None
        # Stop-marker fetch mappings expose no Bus bytes or executable PCs.
        for boundary in self.boundaries:self.map(boundary,4)
        f.error=0;f.detail=0
        for j in range(31):self.writereg('x'+str(j),f.x[j])
        self.writereg('sp',f.sp);self.writereg('nzcv',f.nzcv<<28)
        for j in range(32):self.writereg('q'+str(j),int.from_bytes(bytes(f.q[j]),'little'))
        try:self.u.emu_start(f.pc,0,count=limit)
        except uc.UcError as exc:
            if self.stop is None:
                pc=self.readreg('pc')
                self.stop=('original_exception',pc,str(exc));f.error=11;f.detail=pc
        if self.rollback:
            registers,sp,nzcv,q,pc=self.before
            ins=self.current_instruction
            # SIMD pairs are two sequential FP loads (QEMU trans_LDP_v).
            # A completed first element survives a fault in the second.
            if ins.mnemonic in ('ldp','ldnp') and ins.reg_name(ins.operands[0].reg).startswith(('q','d','s')):
                name=ins.reg_name(ins.operands[0].reg);width={'q':16,'d':8,'s':4}[name[0]]
                mem=ins.operands[2].mem;base=ins.reg_name(mem.base)
                base_value=sp if base=='sp' else registers[int({'fp':'x29','lr':'x30'}.get(base,base)[1:])]
                first=base_value+mem.disp
                observed={}
                for row in self.bus.log[self.before_log:]:
                    if row[0]=='r' and row[1]==pc:
                        observed.update((row[2]+k,v) for k,v in enumerate(bytes.fromhex(row[3])))
                if self.fault_address>=first+width and all(first+k in observed for k in range(width)):
                    value=bytes(observed[first+k] for k in range(width))+bytes(16-width)
                    q[int(name[1:])]=int.from_bytes(value,'little')
            for j in range(31):self.writereg('x'+str(j),registers[j])
            self.writereg('sp',sp);self.writereg('nzcv',nzcv);self.writereg('pc',pc)
            for j in range(32):self.writereg('q'+str(j),q[j])
        for j in range(31):f.x[j]=self.readreg('x'+str(j))
        f.sp=self.readreg('sp');f.pc=self.readreg('pc');f.nzcv=self.readreg('nzcv')>>28
        for j in range(32):f.q[j][:]=self.readreg('q'+str(j)).to_bytes(16,'little')
        if self.stop is None and f.pc not in self.boundaries:self.stop=('instruction_limit',f.pc)
        return self.stop

class Native:
    def __init__(self,bus,arch,frame,library):
        self.bus=bus;self.arch=arch;self.frame=frame;self.stop=None
        self.invocations=0
        receipt=json.loads((pathlib.Path(library).parent/'source-receipt.json').read_text())
        bus.code={int(w[0],16):bytes.fromhex(w[1]) for fn in receipt['functions'] for w in fn['words']}
        Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,C.c_uint)
        ArchOp=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint32,U,U,C.POINTER(U))
        Event=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(U))
        Observe=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint)
        ArchRead=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint32,C.POINTER(U))
        @Read
        def read(ctx,address,destination,width):
            bus.pc=self.library.r77_current_pc()
            bus.step=(self.invocations,self.library.r77_current_step())
            try:C.memmove(destination,bus.read(address,width),width);return 1
            except KeyError as exc:
                self.library.r77_set_fault(bus.failed_beat[0]);self.stop=('strict',exc.args);return 0
        @Read
        def write(ctx,address,source,width):
            bus.pc=self.library.r77_current_pc()
            bus.step=(self.invocations,self.library.r77_current_step())
            try:bus.write(address,C.string_at(source,width));return 1
            except KeyError as exc:
                self.library.r77_set_fault(bus.failed_beat[0]);self.stop=('strict',exc.args);return 0
        @ArchOp
        def architecture(ctx,pc,word,a,b,destination):
            try:destination[0]=arch.operation(pc,word,a,b);return 1
            except KeyError as exc:self.stop=('strict',exc.args);return 0
        @Event
        def event(ctx,row):return int(bus.emit(['event']+list(row[:7])))
        @Observe
        def observe(ctx,pc,address,width):
            # Approval to perform the transaction is not its result.
            bus.atomic_begin()
            return 1
        @ArchRead
        def arch_read(ctx,word,destination):
            self.stop=('unimplemented_arch_read',word);return 0
        self.callbacks=(read,write,architecture,event,observe,arch_read)
        pointer=lambda callback:C.cast(callback,C.c_void_p).value
        self.environment=Env(None,pointer(read),pointer(write),pointer(arch_read),pointer(event),pointer(observe))
        self.arch_callback=architecture;self.library=C.CDLL(str(library))
        self.library.reason3_run.argtypes=[C.POINTER(Env),ArchOp,C.POINTER(Frame)]
        self.library.reason3_run.restype=C.c_int
        self.library.r77_current_pc.restype=U
        self.library.r77_set_fault.argtypes=[U]
        self.library.r77_current_step.restype=U
        self.library.r77_set_boundary.argtypes=[U]
    def run(self,boundary=None):
        self.stop=None
        self.invocations+=1
        self.library.r77_set_boundary(0 if boundary is None else boundary)
        try:result=self.library.reason3_run(C.byref(self.environment),self.arch_callback,C.byref(self.frame))
        finally:self.bus.atomic_end()
        if result and self.stop is None:self.stop=('pc',int(self.frame.detail)) if self.frame.error==2 else ('native',int(self.frame.error),int(self.frame.detail))
        return self.stop
