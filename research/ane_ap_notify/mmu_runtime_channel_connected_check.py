"""New continuous host→IPC scopes; preserve original APIs and saved old cases."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_handshake_host_check as host
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats,number
from mmu_runtime_environment_check import Invoke
from mmu_runtime_gpio_io_check import LeafBus,Missing,DEVICE

class HookResult(C.Structure):
    _fields_=[('pending',ipc.Call)]+[(n,U)for n in
        'value stop missing width daif reads writes actions current_thread owner recursion'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

class Result(C.Structure):
    _fields_=[('host',host.Result),('mapping',ipc.Result),('caller',ipc.Result),
        ('reads',U),('writes',U),('actions',U),('mapping_entered',C.c_uint),('caller_entered',C.c_uint),
        ('formatter',ipc.Result),('object',ipc.Result),('object_calls',U),
        ('released',ipc.Result),('release_calls',U),
        ('registry_hook',HookResult),('registry_hook_calls',U)]

NAMES=['continuous-host-clear65-missing-pool','continuous-host-enabled-VM-boundary',
       'continuous-host-immediate-map-boundary','continuous-host-descriptors-objects',
       'continuous-host-immediate-map-call']

def inputs(name,primary):
    data=host.finite_input(dict(name=name,no_destination=True,count=0,capacity=0),primary)
    mem=unpack(data['ram'])
    def put(a,v,n=8):mem.update(enumerate((v&((1<<(n*8))-1)).to_bytes(n,'little'),a))
    put(host.HOST+0x38,host.PHYS+0x1000);put(host.HOST+0x40,65)
    mem.update((host.HOST+0x1000+j,0xa5)for j in range(0x100))
    # Incoming saved caller LR is an explicit interior ABI field.
    put(data['sp']+0xa8,host.RETURN)
    data['ram']=pack(mem)
    if name!=NAMES[0]:
        # Reuse the *input builder*, not any previous Bus/target RAM. Its
        # map-callee SP convention is70 bytes below this actual host caller.
        original_sp=data['sp'];data['sp']-=0x70
        data=ipc.fixture(data,primary);data['sp']=original_sp
        mem=unpack(data['ram'])
        if name==NAMES[1]:put(ipc.SPACE+0x5c,1,1)
        if name in(NAMES[2],NAMES[4]):
            put(host.MAPPER+0x40,1,1);put(0x508708,0xfff);put(0x508700,0x1000)
        data['ram']=pack(mem)
    if name==NAMES[3]:
        mem=unpack(data['ram']);parent=host.OUT+0x60;registry=0x670000
        mem.update((registry+j,0xcc)for j in range(0x30))
        mem.update(enumerate(b'Host\0',parent+0x18))
        for a,v,n in [(parent+0x10,registry,8),(registry+0x20,0,8),(registry+0x28,0,8),
            (0x50858c,1,1),(0x508728,0,8),(0x508730,0,8),(0x508738,0,8),
            (0x508740,0,8),(0x508720,0,8)]:put(a,v,n)
        data['ram']=pack(mem)
        data['object_fixture']='explicit Host inline parent name/empty registry/initialized registry hooks; no resource-pool global supplied'
    data['port']['write_admissions'] += [dict(pc=0x8954,address=DEVICE+24,width=4)for _ in range(3)]
    data['port']['write_admissions'] += [dict(pc=0x8954,address=DEVICE,width=4),dict(pc=0x8954,address=DEVICE+28,width=4)]
    data['scope']='new continuous7478 host/cached-map/clear65/real2C920/caller ABI, same Bus'
    data['native_main_continued']=False;data['old_ABIs_replayed']=0
    return data

def c_reference(lib,data):
    memory=LeafBus(data['ram'],data['port']);errors=[];invokes=[];actions=[];daif=data['daif']
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        nonlocal daif
        if kind==8:
            if operand!=0xd53b4228:errors.append(('unknown MRS',pc,operand));return 0
            out[0]=daif
        elif kind==1:daif|=operand<<6;out[0]=0
        elif kind==2:daif&=~(operand<<6);out[0]=0
        else:errors.append(('unknown architecture',kind,pc,operand));return 0
        actions.append([kind,pc,operand,out[0]]);return 1
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.missing=call.contents.target;out.contents.daif=daif;return 0
    callbacks=Bus(None,read,read,write,action);result=Result()
    status=lib.runtime_channel_connected_reference(C.byref(callbacks),data['entry'],(U*31)(*data['registers']),
        data['sp'],data['return_pc'],data['daif'],1,invoke,None,C.byref(result))
    return dict(status=status,result=plain(result),errors=errors,invokes=invokes,
        accesses=memory.accesses,strict=memory.strict,ram_overlay=pack(memory.memory),
        device_io=memory.port,daif=daif,actions=actions)

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    names=NAMES[:4] if args.include_objects else NAMES[:3]
    if args.include_map_call:names=names+[NAMES[4]]
    raw=args.payload.read_bytes();segments,_=image(raw)
    def at(a,n):
        seg=next(s for s in segments if s[1]<=a and a+n<=s[1]+s[3]);o=seg[2]+a-seg[1]
        return raw[o:o+n]
    windows=tuple(host.WINDOWS)+tuple(ipc.WINDOWS)+((0x93544,0x936d0),)
    words={i.address:[i.bytes.hex(),i.mnemonic,i.op_str]for lo,hi in windows
           for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(at(lo,hi-lo),lo)}
    if args.object_source:
        other=load(args.object_source)
        for row in other['words']:
            a,w,m,o=row
            if a in words:assert words[a][0]==w
            words[a]=[w,m,o]
    source=dict(payload=str(args.payload),words=[[a,*row]for a,row in sorted(words.items())],
        original_entries=['7478','2C920','7984'],new_cases=names,
        optional_objects_source=str(args.object_source)if args.object_source else None)
    if not args.cached_reference:
        save(args.output/'experiment.json',dict(hypothesis='direct same-Bus composition preserves host outputs, optional zeroing, real pool/lock/deferred mapping and the reached caller dependencies',
            expected='missing pool and enabled VM/immediate-map stay exact; explicit software fixture reaches real descriptor/object continuation',
            old_ABIs_replayed=0,native_main_continued=False,allocator_return_services=0,mapper_return_services=0))
        save(args.output/'source.json',source)
        primary={a:at(a,n)for a,n in [(host.GPIO_VT+0x28,8),(host.GPIO_VT+0x30,8),
            (host.MAPPER_VT+0x28,8),(host.MAPPER_VT+0x30,8),(0xd4db8,8),
            (0xb426d,1),(0xb0380,1),(0xb0140,12)]}
        for a in [0xb47e8,0xb444d,0xb82ab,0xb4450,0xb4458,0xb47bb,0xb4460,0xb4467]:
            blob=at(a,0x40);primary[a]=blob[:blob.index(0)+1]
        code={a:bytes.fromhex(row[0])for a,row in words.items()};ins={a:tuple(row[1:])for a,row in words.items()}
        for name in names:
            p=args.output/(name+'-input.json.gz')
            case_primary=dict(primary)
            if name==NAMES[4]:case_primary[0xb0348]=at(0xb0348,8)
            if name==NAMES[3]:
                for a,n in [(0xba944,9),(0xb457b,6),(0xb427a,88),(0xb4d9d,7),(0xd4e90,8)]:case_primary[a]=at(a,n)
            if p.exists():data=load(p)
            else:
                data=inputs(name,case_primary);compressed(p,data)
            p=args.output/(name+'-target.json.gz')
            if not p.exists():compressed(p,ipc.original(code,ins,data))
        if args.targets_only:
            print('saved',len(names),'new raw targets');return
        directory=Path(__file__).parent;library=args.output/'reference.so'
        units=['mmu_runtime_channel_connected','mmu_runtime_channel_handshake','mmu_runtime_memory',
            'mmu_runtime_channel_ipc','mmu_runtime_environment_pools','mmu_runtime_object_registry',
            'mmu_runtime_sync','mmu_runtime_timer','mmu_runtime_gpio_io','mmu_runtime_memory_release',
            'mmu_runtime_environment_hooks']
        # A separately implemented object helper is linked only if present.
        for n in ['mmu_runtime_channel_objects']:
            if(directory/(n+'.c')).exists():units.append(n)
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(n+'.c'))for n in units]+['-o',str(library)]
        build=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(build.stdout+build.stderr)
        assert not build.returncode,build.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_connected_reference.argtypes=[
            C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_channel_connected_reference.restype=C.c_int
        for name in names:
            p=args.output/(name+'-'+args.reference_name+'.json.gz')
            if not p.exists():compressed(p,c_reference(lib,load(args.output/(name+'-input.json.gz'))))
    reports=[]
    for name in names:
        t=load(args.output/(name+'-target.json.gz'));c=load(args.output/(name+'-'+args.reference_name+'.json.gz'));r=c['result'];b=r['host']['base']
        assert not c['errors'],(name,c['errors'])
        assert(c['status'],b['status'],b['stop'],b['missing'],b['width'])==(t['status'],t['status'],t['stop'],t['missing'],t['width']),(name,'strict stop',b,t['stop'])
        actual,wanted=beats(host.nonstack(c['accesses'])),beats(host.nonstack(t['accesses']))
        if actual!=wanted:
            i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
            save(args.output/(name+'-difference.json'),dict(index=i,actual=actual[max(0,i-2):i+5],wanted=wanted[max(0,i-2):i+5],counts=[len(actual),len(wanted)]))
            raise AssertionError((name,'ordered nonstack',i,len(actual),len(wanted)))
        assert host.nonstack_ram(c['ram_overlay'])==host.nonstack_ram(t['ram_overlay']),(name,'all nonstack RAM')
        assert(c['device_io'],c['strict'],c['actions'],c['daif'])==(t['device_io'],t['strict'],t['actions'],t['daif']),(name,'Device/strict/architecture')
        assert b['daif']==t['daif'] and bool(b['returned'])==t['returned']
        assert r['reads']==sum(a[0]=='r'for a in c['accesses']) and r['writes']==sum(a[0]=='w'for a in c['accesses'])
        if t['returned']:assert b['value']==t['value']
        if t['status']==4:
            pending=b['pending'];assert pending['target']==t['stop'] and pending['return_pc']==number(t['frame']['x'][30]),(name,'pending call',pending,t['frame']['x'][30])
            for j,value in enumerate(pending['arguments']):
                if pending['defined_argument_mask']&(1<<j):assert value==number(t['frame']['x'][j]),(name,'argument',j)
        reports.append(dict(name=name,status='PASS',original_instructions=t['instructions_retired'],stop=hex(t['stop']),
            mapping_entered=r['mapping_entered'],caller_entered=r['caller_entered'],ordered_accesses=len(actual),
            all_nonstack_RAM_bytes=len(host.nonstack_ram(t['ram_overlay'])),returned=t['returned']))
    checks=dict(status='PASS_CONTINUOUS_HOST_IPC_COMPONENTS',cases=len(reports),rows=reports,
        original_instructions=sum(x['original_instructions']for x in reports),old_cases_replayed=0,
        native_main_continued=False,mapper_return_services=0,allocator_return_services=0,reference_name=args.reference_name)
    checks['excluded_initial_references']=[p.name for p in sorted(args.output.glob('*-C.json.gz'))] if args.reference_name!='C' else []
    checks['initial_reference_exclusion_reason']='pre-fix host MIN length and missing immediate-map literal read; original files retained'
    save(args.output/'checks.json',checks);print(checks)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-connected'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--reference-name',default='C-corrected');p.add_argument('--targets-only',action='store_true');p.add_argument('--cached-reference',action='store_true')
    p.add_argument('--include-map-call',action='store_true');p.add_argument('--include-objects',action='store_true');p.add_argument('--object-source',type=Path)
    check(p.parse_args())
