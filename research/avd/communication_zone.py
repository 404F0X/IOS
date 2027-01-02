"""Real same-Bus CPU/thread publication -> normal IOBuffer zone continuation."""
from __future__ import annotations
import argparse
import bisect
import copy
import ctypes as C
from pathlib import Path
import json
import struct
import subprocess
import communication_frames as parent
from communication_zone_execute import execute
from general_descriptor_build import image_binding
from locate import macho

B=parent.B
CPU,THREAD,TEMPLATE=(B+n for n in (0xab4c630,0xac15d88,0x79d3488))
CPU_NUMBER,LITERAL,GOT,ALL_LOCK=(B+n for n in (0x7a78db8,0x700e7f0,0xab2c7f0,0xabe4398))
STACK,END,RETURN=0x8050000,0x8060000,0x7fffa400
RANGES=((0x814f730,0x814f818),(0x814f998,0x814f9a4),(0x814f9fc,0x814fa50),
        (0x7fc5a44,0x7fc5a64),(0x808a34c,0x808a3c8))


def function_end(raw,outer,address):
    """Pure LC_FUNCTION_STARTS reader, from typed_heap/thread_inventory.py."""
    offset=next(e['file_offset']for e in outer['entries']if e['id']=='com.apple.kernel')
    inner=macho(raw,offset);cursor=offset+32;blob=None
    for _ in range(struct.unpack_from('<I',raw,offset+16)[0]):
        cmd,n=struct.unpack_from('<II',raw,cursor)
        if cmd==0x26:
            a,z=struct.unpack_from('<II',raw,cursor+8);blob=raw[a:a+z]
        cursor+=n
    assert blob is not None
    current=next(s['va']for s in inner['segments']if s['file_offset']==offset)
    starts=[];value=shift=0
    for byte in blob:
        value|=(byte&127)<<shift
        if byte&128:shift+=7;continue
        if not value:break
        current+=value;starts.append(current);value=shift=0
    i=bisect.bisect_right(starts,address)-1;assert starts[i]==address
    return starts[i+1]


def binding(kernel):
    im,code,rows,sizes,bss=parent.binding(kernel)
    end=function_end(im.raw,im.outer,B+0x7fc0a50)
    for lo,hi in (*RANGES,(0x7fc0a50,end-B)):
        for r in im.window(lo,hi):code[r['pc']]=bytes.fromhex(r['bytes']);rows.append(r)
    _,_,image,fixups=image_binding(Path(kernel));publication=fixups[GOT]
    assert not publication['auth'];published=publication['target']
    declarations=[]
    for address,size,role in ((CPU,0x430,'new cold BootCpuData object'),
        (THREAD,0x578,'new boot-thread destination'),(TEMPLATE,0x578,'target compile-time thread template'),
        (GOT,8,'immutable boot-thread publication relocation'),(published,8,'fresh boot-thread publication storage'),
        (CPU_NUMBER,4,'cold component boot CPU ordinal declaration'),(LITERAL,16,'immutable CPU initializer literal')):
        data=bytearray(image.raw_byte(address+j)for j in range(size));relocations=[]
        for a in sorted(a for a in fixups if address<=a<address+size):
            f=fixups[a];assert a+8<=address+size and not f['auth'],hex(a)
            data[a-address:a-address+8]=f['target'].to_bytes(8,'little')
            relocations.append(dict(field=a,fixup=f))
        declarations.append(dict(address=address,size=size,role=role,bytes=data.hex(),relocations=relocations,
            origin='target compiled declaration with target format8 relocation; fresh explicit CPU/thread component'))
    lock=bytes(image.raw_byte(ALL_LOCK+j)for j in range(8))
    assert lock==bytes(8)
    for a,n in ((CPU,0x430),(THREAD,0x578),(TEMPLATE,0x578),(published,8),(ALL_LOCK,8),(STACK,END-STACK)):
        for page in range(a&~4095,(a+n+4095)&~4095,4096):code.setdefault(page,b'')
    code.setdefault(RETURN,b'')
    return im,code,rows,sizes,declarations,published,lock


class Bus(parent.Bus):
    def __init__(self,inner_size,published):super().__init__(inner_size);self.published=published
    def write(self,pc,a,n,v):
        if any(lo<=a and a+n<=hi for lo,hi in ((CPU,CPU+0x430),(THREAD,THREAD+0x578),
            (TEMPLATE,TEMPLATE+0x578),(self.published,self.published+8),(ALL_LOCK,ALL_LOCK+8),(STACK,END))):
            v&=(1<<(8*n))-1;parent.parent.parent.put(self.memory,a,v,n)
            self.accesses.append(dict(op='write',pc=pc,address=a,width=n,value=v))
        else:super().write(pc,a,n,v)


def restore(kernel,checkpoint):
    s=parent.parent.load(checkpoint);assert s['provenance']=='SAME_AVD_BUS_CPU_THREAD_AND_NORMAL_ZONE'
    old=parent.restore(kernel,s['parent_checkpoint']);_,code,_,sizes,_,published,_=binding(kernel)
    bus=Bus(sizes['inner'],published);bus.memory=old['bus'].memory
    for d in s['memory_delta']:bus.memory.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
    return dict(bus=bus,frame=s['frame'],code=code,registers=s['registers'],
        factory_frame=s['factory_frame'],caller_frame=s['caller_frame'],paused_zone_frame=s['paused_zone_frame'],
        input_abi=s['input_abi'],native_frames=s['native_frames'],stop=s['stop'])


def run(kernel,results_root,output,*,cold_all_zones_lock):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    if (out/'checks.json').exists():
        c=parent.parent.load(out/'checks.json');assert c['cold_all_zones_lock']==cold_all_zones_lock
        print(json.dumps(dict(c,cached=True),indent=2));return c
    parent.parent.save(out/'experiment.json',dict(
        hypothesis='three actual BootCpuData/thread-publication windows construct this Bus CPU/thread and publish TPIDR through real MSR; the preserved normal IOBuffer zone Frame then performs real preemption and lock operations until absent zone inventory',
        expected='target-copied578B thread and actual bank publication; pending class/factory/caller stacks intact; no guessed num_zones/VM stock',
        reject='copy other Bus RAM/PAC/bank/output, fake zone result, switch tracking/debug branch, supply memory capacity/BootArgs/zone inventory',
        cold_all_zones_lock=cold_all_zones_lock,
        lock_ABI='if requested, separately explicit first-use SIMPLE_LOCK_DECLARE(all_zones_lock,0) compiler initializer; original missing-live-lock Frame preserved',
        old_cases_reexecuted=0))
    source=q/'avd-communication-frames/checkpoint.json.gz';old=parent.restore(kernel,source)
    im,code,rows,sizes,declarations,published,lock=binding(kernel)
    bus=Bus(sizes['inner'],published);bus.memory=old['bus'].memory;before=dict(bus.memory)
    pending=copy.deepcopy(old['frame']);factory=copy.deepcopy(old['factory_frame']);caller=copy.deepcopy(old['caller_frame'])
    assert pending['pc']==B+0x808a34c
    registers={};publications=[];stages=[];native={};accesses=[];admissions=[]
    for d in declarations:
        a=d['address'];data=bytes.fromhex(d['bytes'])
        existing=sum(a+j in bus.memory for j in range(len(data)))
        if existing:
            assert existing==len(data),'partially established CPU/thread declaration requires its own lifecycle'
            assert bytes(bus.memory[a+j]for j in range(len(data)))==data,'existing object differs; do not reset'
        else:
            bus.memory.update({a+j:v for j,v in enumerate(data)});admissions.append(d)
    initial_cpu=bytes(bus.memory[CPU+j]for j in range(0x430))
    initial_template=bytes(bus.memory[TEMPLATE+j]for j in range(0x578))

    def stage(name,f,boundaries=()):
        path=out/(name+'.json.gz');r=None;prior_bank=dict(registers)
        if path.exists():
            c=parent.parent.load(path);valid=c['incoming_frame']==f and c['registers_before']==prior_bank;written=set()
            for e in c['accesses']:
                if e['op']=='write':written.update(range(e['address'],e['address']+e['width']))
                else:valid&=all(a in written or bus.memory.get(a)==v for a,v in
                    zip(range(e['address'],e['address']+e['width']),e['value'].to_bytes(e['width'],'little')))
            valid&=all(code.get(t['pc'],b'').hex()==t['bytes']for t in c['trace'])
            valid&=c['stop']['kind']!='memory'or c['stop']['first_missing']not in bus.memory
            if valid:
                for e in c['accesses']:
                    if e['op']=='write':parent.parent.parent.put(bus.memory,e['address'],e['value'],e['width'])
                registers.clear();registers.update(c['registers']);r=c
        if r is None:
            bus.accesses=[];r=execute(code,f,bus,registers,boundaries=boundaries)
            r.update(incoming_frame=copy.deepcopy(f),accesses=copy.deepcopy(bus.accesses),registers_before=prior_bank)
            parent.parent.save(path,r)
        publications.extend(r['publications']);accesses.extend(r['accesses'])
        stages.append(dict(name=name,instructions=r['retired_instructions'],stop=r['stop']));return r

    def snapshot(name,r):
        c=dict(provenance='SAME_AVD_BUS_CPU_THREAD_AND_NORMAL_ZONE',parent_checkpoint=str(source),
            frame=r['frame'],stop=r['stop'],paused_zone_frame=pending,factory_frame=factory,caller_frame=caller,
            memory_delta=parent.parent.delta(before,bus.memory),registers=dict(registers),publications=copy.deepcopy(publications),
            native_frames=copy.deepcopy(native),stages=copy.deepcopy(stages),
            input_abi=dict(admissions=copy.deepcopy(admissions),inherited=old['input_abi'],
                explicit_component='cold BootCpuData + target compiled boot-thread template; three finite real startup windows, not full arm_init',
                CPU_bank_source='only actual target MSR instructions on this Bus; no imported register bank',
                native_zone_inventory_known=False))
        parent.parent.save(out/name,c);return c

    f=copy.deepcopy(pending);f.update(pc=B+0x814f730,sp=END-0x100);f['x'][30]=RETURN
    r=stage('01-real-cpu-data-inline-initialization',f,(B+0x814f818,))
    assert r['stop']==dict(kind='component_boundary',pc=B+0x814f818)
    f=copy.deepcopy(r['frame']);f['pc']=B+0x814f998
    f['x'][8]=int.from_bytes(bytes(bus.memory[CPU_NUMBER+j]for j in range(4)),'little')
    r=stage('02-real-cpu-ordinal-publication',f,(B+0x814f9a4,))
    assert r['stop']==dict(kind='component_boundary',pc=B+0x814f9a4)
    f=copy.deepcopy(r['frame']);f['pc']=B+0x814f9fc
    r=stage('03-real-thread-copy-and-MSR-publication',f,(B+0x814fa50,))
    assert r['stop']==dict(kind='component_boundary',pc=B+0x814fa50)
    assert registers['tpidr_el1']==THREAD
    cpu_checkpoint=snapshot('thread-publication.json.gz',r)
    r=stage('04-resume-original-zone-to-native-all-zones-lock',pending)
    assert r['stop']==dict(kind='memory',pc=B+0x808a364,address=ALL_LOCK,width=8,first_missing=ALL_LOCK),r['stop']
    native['all_zones_lock']=r['frame'];native_lock=snapshot('native-zone-lock.json.gz',r)
    if cold_all_zones_lock:
        assert all(ALL_LOCK+j not in bus.memory for j in range(8))
        bus.memory.update({ALL_LOCK+j:v for j,v in enumerate(lock)})
        admissions.append(dict(address=ALL_LOCK,size=8,bytes=lock.hex(),
            role='explicit separate first-use lock component: source SIMPLE_LOCK_DECLARE(all_zones_lock,0)',
            native_prior_value_known=False,zone_inventory_supplied=False))
        r=stage('05-real-zone-lock-acquisition-to-native-inventory',r['frame'])
        assert r['stop']==dict(kind='memory',pc=B+0x808a37c,address=B+0xab60f06,width=2,first_missing=B+0xab60f06),r['stop']
        native['num_zones']=r['frame']
    final=snapshot('checkpoint.json.gz',r)
    parent.parent.save(out/'target-bindings.json',dict(words=rows,declarations=declarations,
        all_zones_lock_initializer=lock.hex(),source='XNU cpu_data_init/thread template/machine_set_current_thread; zalloc.c:480,zone_create_find',
        reused_code='typed_heap/thread_inventory.py function boundaries and three startup windows; ane_sender/typed_cold.c semantic model only',
        reused_other_Bus_RAM=False,imported_CPU_bank=False))
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),
                    '-o',str(out/'communication_zone.so')],check=True)
    lib=C.CDLL(str((out/'communication_zone.so').resolve()));ptr=C.c_void_p;u64=C.c_uint64
    cpu=C.create_string_buffer(initial_cpu,0x430);thread=C.create_string_buffer(0x578)
    lib.cold_cpu_data.argtypes=[ptr,ptr,C.c_uint16,u64]
    number=int.from_bytes(bytes(bus.memory[CPU_NUMBER+j]for j in range(4)),'little')
    lib.cold_cpu_data(cpu,bytes(bus.memory[LITERAL+j]for j in range(16)),number,THREAD)
    lib.ap_boot_thread.argtypes=[ptr,u64,ptr];lib.ap_boot_thread(initial_template,CPU,thread)
    lib.zone_normal_prefix.argtypes=[ptr,ptr,u64,C.c_int]
    lock_c=C.create_string_buffer(8);lib.zone_normal_prefix(thread,lock_c,THREAD,int(cold_all_zones_lock))
    assert cpu.raw==bytes(bus.memory[CPU+j]for j in range(0x430))
    assert thread.raw==bytes(bus.memory[THREAD+j]for j in range(0x578))
    assert int.from_bytes(bytes(bus.memory[published+j]for j in range(8)),'little')==THREAD
    assert bytes(bus.memory[TEMPLATE+0x2f8+j]for j in range(16))==bytes(16)
    assert registers==dict(tpidr_el1=THREAD,
        tpidr_el0=int.from_bytes(cpu.raw[0x428:0x430],'little'),
        tpidrro_el0=int.from_bytes(thread.raw[0x130:0x138],'little'))
    if cold_all_zones_lock:assert lock_c.raw==bytes(bus.memory[ALL_LOCK+j]for j in range(8))
    assert all(bus.memory.get(a)==v for a,v in before.items()),'pending component/caller bytes changed'
    assert all(B+0xab60f06+j not in bus.memory for j in range(2))
    assert all(parent.ZONE+j not in bus.memory for j in range(8))
    for name,s in (('thread-publication.json.gz',cpu_checkpoint),('native-zone-lock.json.gz',native_lock),('checkpoint.json.gz',final)):
        restored=restore(kernel,out/name);m=dict(before)
        for d in s['memory_delta']:m.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
        assert restored['bus'].memory==m and restored['frame']==s['frame']and restored['registers']==s['registers']
    checks=dict(status='PASS',new_retired_instructions=sum(s['instructions']for s in stages),stages=stages,
        old_cases_reexecuted=0,cold_all_zones_lock=cold_all_zones_lock,actual_MSR_publications=publications,
        CPU=CPU,thread=THREAD,preemption_count=1,CPU_and_thread_and_zone_prefix_C_equal=True,
        ancestor_RAM_and_live_stacks_unchanged=True,slotownership_unchanged=True,restore_equal=True,
        zone_produced=False,static_constructor_complete=False,normal_communication_constructor_complete=False,
        successful_frame_resources=0,native_zone_inventory_supplied=False,stop=r['stop'])
    parent.parent.save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','results-root','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--cold-all-zones-lock',action='store_true')
    run(**vars(p.parse_args()))
