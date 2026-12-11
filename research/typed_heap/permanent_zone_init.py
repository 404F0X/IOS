"""Dependency diagnostic: in-flight allocator -> zone_init call block.

Cold C declarations are explicit first-zone lifecycle inputs. Ticket/stats/
usable-zone outputs remain absent until target writes. No donor RAM is used.
The ordered continuation starts at the pre-allocation ancestor instead; see
permanent_zone_phase.py. This diagnostic's RAM is not an ordered boot result.
"""
import argparse,copy,ctypes as C,inspect,json,re,subprocess,types
from pathlib import Path
import thread_inventory as thread
import policy_startup as policy
from locate import macho
v,s,B=thread.v,thread.s,thread.B
PARENT='typed-thread-inventory/allocator-after-thread.json.gz'
ENTRY,END=B+0x8731b5c,B+0x8731b84
ZONE,ARRAY=B+0xab61000,B+0xab60f40
STACK,SP,RETURN=0x800000,0x807f00,0x7fff8f00

class State(s.State):
    """Writable object extent permits real stores, not speculative read values."""
    output_extents=()
    def store(self,address,width,value,pc):
        if any(address+j not in self.memory for j in range(width)):
            if not any(lo<=address and address+width<=hi for lo,hi in self.output_extents):
                return super().store(address,width,value,pc)
            value&=(1<<(8*width))-1
            self.memory.update((address+j,b)for j,b in enumerate(value.to_bytes(width,'little')))
            self.trace.append(dict(op='store',pc=pc,address=address,width=width,value=value));return
        return super().store(address,width,value,pc)

class SerialBus(s.Bus):
    def __init__(self,state):super().__init__(state);self.atomic_active=False
    def atomic_begin(self):
        if self.atomic_active:raise KeyError('nested serial atomic')
        self.atomic_active=True
    def atomic_end(self):self.atomic_active=False
    def emit(self,row):
        self.events.append(row)
        if row[0]=='event'and row[2]in(4,5,6):
            assert self.atomic_active;self.atomic_end()
        return True

class Architecture(policy.Architecture):
    def __init__(self,state,sites,keys,registers):
        super().__init__(state,sites,keys);self.registers=dict(registers)
    def operation(self,pc,word,pointer,modifier):
        assert self.sites[pc][0]==word
        if self.sites[pc][1]=='mrs'and word&0xffffffe0==0xd538d080:
            if 'tpidr_el1'not in self.registers:
                self.required=dict(kind='architecture_input',pc=pc,name='tpidr_el1');raise KeyError(self.required)
            return self.registers['tpidr_el1']
        return super().operation(pc,word,pointer,modifier)

def build(kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    frozen=artifacts/'runs/vfs-permanent-inventory'
    receipt=json.loads((frozen/'source-receipt.json').read_text())
    words={int(w[0],16):w for f in receipt['functions']for w in f['words']}
    lines={int(m[1],16):line for line in(frozen/'lifted.inc').read_text().splitlines()
        if(m:=re.match(r'case (0x[0-9a-f]+)ULL:',line))}
    callback=fixups[B+0x79d3c48];assert(callback['target'],callback['auth'],callback['key'],callback['addrdiv'],callback['diversity'])==(B+0x808adb0,1,0,1,0)
    spans=[('actual_zone_init_permanent_call_block',ENTRY,END)]
    for name,address in[('zone_create_ext',B+0x808a2f8),('permanent_creation_callback',callback['target']),
        ('all_zones_unlock',B+0x802fb84),('zone_ticket_unlock',B+0x802f57c),('zalloc_permanent',B+0x8085140)]:
        spans.append((name,*thread.function_bounds(raw,outer,address)))
    cases=[];functions=[]
    for name,a,z in spans:
        selected=[words[pc]for pc in range(a,z,4)];cases.extend(lines[pc]for pc in range(a,z,4))
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=selected))
    ke=next(e for e in outer['entries']if e['id']=='com.apple.kernel');km=macho(raw,ke['file_offset'])
    def cold(a,n,role):
        sec=next(x for x in km['sections']if x['va']<=a and a+n<=x['va']+x['size'])
        data=bytes(image.raw_byte(a+j)for j in range(n));assert sec['zero_fill']and not any(data)
        return dict(address=hex(a),data=data.hex(),role=role,source=dict(segment=sec['segment'],section=sec['name'],zero_fill=True))
    declarations=[cold(B+0xabe4398,8,'all_zones_lock first-lifecycle C initializer'),
        cold(B+0xab60f06,2,'num_zones first-lifecycle C initializer'),
        cold(B+0xabe4490,2,'num_zones_in_use first-lifecycle C initializer')]
    for i in range(38):
        declarations.append(cold(ARRAY+i*0xc0,8,'reserved zone cold self declaration'))
        declarations.append(cold(ARRAY+i*0xc0+0x3c,4,'reserved zone cold flags declaration'))
    # Bind future callback relocation explicitly; it is not yet consumed at
    # the first missing startup_phase boundary.
    source=dict(parent=PARENT,kernel=str(kernel),functions=functions,cold_declarations=declarations,
        output_extents=[dict(address=hex(ARRAY),end=hex(ARRAY+38*0xc0))],
        callback_field=hex(B+0x79d3c48),callback=callback,
        next_startup_phase_writers=[dict(pc=hex(B+a),word=bytes(image.raw_byte(B+a+j)for j in range(4)).hex())
            for a in(0x8730cdc,0x8730d08)],
        component_ABI='first-zone constructor call block; cold global declarations on own Bus, separate producer stack',
        runtime_ticket_stats_page_inventory_admitted=False,donor_RAM_imported=False,
        public_sources=['osfmk/kern/zalloc.c:9213-9306','osfmk/kern/zalloc.c:10400-10466'])
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((frozen/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),
        str(Path(__file__).with_suffix('.c'))],check=True)
    return source

def persistent(st):return{a:x for a,x in st.memory.items()if not STACK<=a<STACK+0x8000}
def accesses(st):return policy.check.ordered_bytes(r for r in st.trace if not STACK<=r['address']<STACK+0x8000)

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-permanent-zone-init';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'new constructor input already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    source=build(kernel,artifacts,out)
    if not(q/PARENT).exists():
        print(json.dumps(dict(status='BINDING_READY',required_checkpoint=str(q/PARENT))));return
    abi=s.load_abi(artifacts);saved,restored,pending=policy.restore(q/PARENT,source,abi)
    assert pending.pc==B+0x8085184 and pending.error==1
    state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    State.output_extents=tuple((int(x['address'],16),int(x['end'],16))for x in source['output_extents'])
    registers={k:int(x,16)for k,x in saved['registers'].items()}
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    assert registers['tpidr_el1']==thread.THREAD
    before_preempt=int.from_bytes(bytes(state.memory[thread.THREAD+0x1a8+j]for j in range(4)),'little');assert before_preempt==1
    assert not any(ZONE+0x80+j in state.memory for j in range(4))
    for decl in source['cold_declarations']:
        a=int(decl['address'],16);data=bytes.fromhex(decl['data'])
        assert not any(a+j in state.memory for j in range(len(data))),decl['role']
        state.memory.update((a+j,x)for j,x in enumerate(data))
    assert not any(STACK+j in state.memory for j in range(0x8000))
    state.memory.update((STACK+j,0xcc)for j in range(0x8000))
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.pc=ENTRY;frame.sp=SP;frame.x[30]=RETURN;frame.nzcv=9;C.memset(C.addressof(frame.q),0xbc,C.sizeof(frame.q))
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words
        if w[2]in('pacibsp','retab','autibsp','pacia','blraa','mrs','wfe')}
    arch=Architecture(state,sites,keys,registers)
    if(out/'target-checkpoint.json.gz').exists():
        executed,restored,frame=policy.restore(out/'target-checkpoint.json.gz',source,abi)
        assert executed['check']['status']=='TARGET_EXECUTED'
        state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
        bus=SerialBus(state);bus.required=executed['required']
    else:
        bus=SerialBus(state)
        abi.Native(bus,arch,frame,out/'map/map.so').run(END)
        s.save(out/'target-checkpoint.json.gz',frame,state,dict(check=dict(status='TARGET_EXECUTED'),
            paused_allocator_frame=s.snapshot(pending),required=bus.required or arch.required,
            software_LAB_keys=saved['software_LAB_keys'],registers=saved['registers']))
    # Same full raw-word oracle, with this serial atomic Bus and already
    # published architecture bank. Its code does not run old CPU/thread inputs.
    rawscope=dict(policy.original.__globals__,s=types.SimpleNamespace(Bus=SerialBus),
        Architecture=lambda st,si,ke:Architecture(st,si,ke,registers))
    rawsource=inspect.getsource(policy.original)
    old="regs[word&31] if op == 'pacia' else regs[30]"
    assert rawsource.count(old)==1
    # The policy checker originally stopped before MRS. Here its architectural
    # hook must write MRS's actual encoded Rt, as in thread_inventory.original.
    exec(compile(rawsource.replace(old,"regs[word&31] if op in ('pacia','mrs') else regs[30]"),
        __file__+':raw-word-checker','exec'),rawscope)
    rawcheck=rawscope['original']
    count=rawcheck(initial,code,sites,frame,state,keys)
    assert frame.error==1 and frame.pc==B+0x808a664,(s.snapshot(frame),bus.required)
    failures=[];exceptions=[]
    @s.READ
    def read(ctx,pc,a,n,result):
        try:result[0]=reference.load(a,n,pc);return 1
        except s.NeedInput as ex:failures.append(ex.detail);return 0
        except BaseException as ex:exceptions.append(ex);return 0
    @s.WRITE
    def write(ctx,pc,a,n,value):
        try:reference.store(a,n,value,pc);return 1
        except BaseException as ex:exceptions.append(ex);return 0
    lib=C.CDLL(str(out/'reference.so'));lib.permanent_zone_defaults.argtypes=[C.POINTER(v.Environment),s.U]
    env=v.Environment(None,read,write);assert lib.permanent_zone_defaults(C.byref(env),thread.THREAD)==0
    if exceptions:raise exceptions[0]
    assert failures==[bus.required]
    assert persistent(reference)==persistent(state),'independent C persistent RAM'
    assert accesses(reference)==accesses(state),'independent C ordered persistent bytes'
    def get(a,n):return int.from_bytes(bytes(state.memory[a+j]for j in range(n)),'little')
    assert get(ZONE+0x80,4)==0x144 and get(ZONE+0x3c,4)==0x400
    assert get(thread.THREAD+0x1a8,4)==1 and not any(ZONE+8+j in state.memory for j in range(8))
    row=dict(status='PASS',new_original_instructions=count,stop=hex(frame.pc),required=bus.required,
        full_Frame_RAM_ordered_byte_accesses_equal=True,independent_C_persistent_RAM_ordered_bytes_equal=True,
        reserved_defaults_produced=38,zone1_ticket=hex(get(ZONE+0x80,4)),zone1_flags=hex(get(ZONE+0x3c,4)),
        native_zone_self_published=False,zone1_stats_published=False,permanent_page_inventory_produced=False,
        preemption_restored_to_suspended_allocator=1,pending_allocator_resumed=False,old_inputs_reexecuted=False,
        next_dependency='startup_phase real writer before remaining zone initialization')
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=row,paused_allocator_frame=s.snapshot(pending),
        software_LAB_keys=saved['software_LAB_keys'],registers=saved['registers'],publications=saved['publications'],
        output_extents=source['output_extents'],LAB=source['component_ABI']))
    (out/'checks.json').write_text(json.dumps(row,indent=2)+'\n');print(json.dumps(row,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
