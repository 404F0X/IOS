"""New32C7C name/6BE0 construction continuations of the saved finite IPC Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_device_mapper_check import U,Bus,compressed
from mmu_runtime_environment_check import Invoke
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_thread_svc_check import number,beats

WINDOWS=((0x32c7c,0x32cc8),(0x9f87c,0x9fef8),(0xa561c,0xa5634),
    (0xa5600,0xa560c),(0xa5168,0xa5184),(0xa51ec,0xa51f4),(0xa53b0,0xa53b8),
    (0xa54ac,0xa54d4),(0xa5518,0xa5524),(0xa50fc,0xa510c),(0xa01e8,0xa0200),
    (0x6f5c,0x6f80),(0x6aac,0x6b78),(0x6be0,0x6be4),(0x11840,0x11a50),
    (0x323c4,0x32734),(0x32e04,0x32ef8),(0x32f4c,0x32f50),(0xbc60,0xbc80),(0x2cf5c,0x2cf6c),
    (0x93bec,0x93ca8),(0x93544,0x936d0))

def from_target(target,entry,ret):
    f=target['frame']
    return dict(entry=entry,return_pc=ret,registers=[number(v)for v in f['x']],
        sp=number(f['sp']),q=f['q'],nzcv=number(f['nzcv']),ram=target['ram_overlay'],
        port=copy.deepcopy(target['device_io']),daif=target['daif'])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-ipc-objects'))
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-channel-ipc'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true')
    p.add_argument('--targets-only',action='store_true')
    p.add_argument('--references-only',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    source_path=a.output/'source.json'
    if not(a.output/'retained-parent-name-missing-input.json.gz').exists():
        raw=a.payload.read_bytes();segments,_=image(raw)
        def read(address,n):
            row=next(r for r in segments if r[1]<=address and address+n<=r[1]+r[3])
            start=row[2]+address-row[1];return raw[start:start+n]
        old=load(a.parent/'source.json');words={r[0]:r for r in old['words']}
        for lo,hi in WINDOWS:
            for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(read(lo,hi-lo),lo):words[i.address]=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
        source=dict(windows=WINDOWS,words=sorted(words.values()),
            parent=str(a.parent/'software-returned-caller-descriptors-channels-target-complete.json.gz'),
            cases=['retained-parent-name-missing','software-parent-name','retained-constructor-registry-missing','software-registry-calloc-to-pool'],
            native_main_continued=False,software_profiles_only=True)
        save(source_path,source)
        save(a.output/'experiment.json',dict(
            hypothesis='literal saved32C7C continuation executes its real variadic name formatter; named object construction then consumes this Bus registry and computes a real zeroed heap allocation before acquiring a resource',
            input='immutable saved32C7C Frame/Bus; primary format/jump-table bytes; separate explicitly declared parent-name/registry software branches',
            native_main='unchanged88F4; no ready magic/host address admitted',allocator_return_services=0,formatter_return_services=0,
            old_ABIs_rerun=0,old_raw_instructions_replayed=0))
        parent=load(Path(source['parent']));data=from_target(parent,0x32c7c,0x6f5c)
        ram=unpack(data['ram'])
        for address,n in [(0xba944,9),(0xb457b,6),(0xb427a,88),(0xb4d9d,7)]:ram.update(enumerate(read(address,n),address))
        data['ram']=pack(ram);data['origin']='saved finite32C7C Frame/Bus plus same-image file-backed formatter consts; parent name bytes untouched'
        compressed(a.output/'retained-parent-name-missing-input.json.gz',data)
        named=copy.deepcopy(data);ram=unpack(named['ram']);ram.update(enumerate(b'ANE\0',number(parent['frame']['x'][0])+0x18))
        named['ram']=pack(ram);named['origin']='new explicit software parent inline name ANE\\0, remaining saved Bus retained'
        compressed(a.output/'software-parent-name-input.json.gz',named)
    source=load(source_path)
    raw=a.payload.read_bytes();segments,_=image(raw);words={r[0]:r for r in source['words']}
    for lo,hi in WINDOWS:
        row=next(r for r in segments if r[1]<=lo and hi<=r[1]+r[3]);start=row[2]+lo-row[1]
        for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[start:start+hi-lo],lo):words[i.address]=[i.address,i.bytes.hex(),i.mnemonic,i.op_str]
    if source['words']!=sorted(words.values()):
        source['words']=sorted(words.values());source['windows']=WINDOWS;save(source_path,source)
    code={pc:bytes.fromhex(word)for pc,word,_,_ in source['words']};instructions={pc:(m,o)for pc,_,m,o in source['words']}
    def retained(name):
        complete=a.output/(name+'-target-complete.json.gz')
        return load(complete if complete.exists()else a.output/(name+'-target.json.gz'))
    def finish_code(name):
        old=retained(name)
        if old['status']!=4 or old['stop']not in code:return old
        data=from_target(old,old['stop'],load(a.output/(name+'-input.json.gz'))['return_pc'])
        path=a.output/(name+'-code-'+hex(old['stop'])+'-input.json.gz');compressed(path,data)
        tail=ipc.original(code,instructions,data);compressed(a.output/(name+'-code-'+hex(old['stop'])+'-target.json.gz'),tail)
        merged=dict(tail,initial_frame=old['initial_frame'],initial_ram=old['initial_ram'],initial_device_io=old['initial_device_io'],
            initial_daif=old['initial_daif'],trace=old['trace']+tail['trace'],accesses=old['accesses']+tail['accesses'],
            actions=old['actions']+tail['actions'],instructions_retired=old['instructions_retired']+tail['instructions_retired'],
            uncommitted_failed_CAS_hooks=old['uncommitted_failed_CAS_hooks']+tail['uncommitted_failed_CAS_hooks'])
        compressed(a.output/(name+'-target-complete.json.gz'),merged);return merged
    if not a.cached_reference and not a.references_only:
        for name in source['cases']:
            inp=a.output/(name+'-input.json.gz');target_path=a.output/(name+'-target.json.gz')
            if target_path.exists():finish_code(name);continue
            if not inp.exists():
                previous=retained('software-parent-name')
                assert previous['returned']and previous['stop']==0x6f5c,'save the real formatted-name return before deriving constructor input'
                data=from_target(previous,0x6f5c,0x6f80)
                if name=='software-registry-calloc-to-pool':
                    ram=unpack(data['ram']);ram.update((0x900000+j,0xcc)for j in range(0x30))
                    def put(address,value,n=8):ram.update(enumerate(value.to_bytes(n,'little'),address))
                    put(0x620070,0x900000);put(0x900020,0);put(0x900028,0)
                    for address,value,n in [(0x50858c,1,1),(0x508728,0,8),(0x508730,0,8),
                        (0x508738,0,8),(0x508740,0,8),(0x508720,0,8)]:put(address,value,n)
                    row=next(r for r in image(a.payload.read_bytes())[0]if r[1]<=0xd4e90 and 0xd4e98<=r[1]+r[3])
                    start=row[2]+0xd4e90-row[1];ram.update(enumerate(a.payload.read_bytes()[start:start+8],0xd4e90))
                    data['ram']=pack(ram);data['origin']='separate explicit parent registry node, initialized registry guard, null optional hooks and actual setter slot; no pool descriptor invented'
                else:data['origin']='literal formatted-name return6F5C; registry bytes untouched'
                compressed(inp,data)
            compressed(target_path,ipc.original(code,instructions,load(inp)))
    if a.targets_only:
        print([(name,retained(name)['instructions_retired'],hex(retained(name)['stop']))for name in source['cases']]);return
    if not a.cached_reference:
        directory=Path(__file__).parent;library=a.output/'reference.so'
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(n+'.c'))for n in ['mmu_runtime_channel_objects','mmu_runtime_environment_pools',
                'mmu_runtime_object_registry','mmu_runtime_memory','mmu_runtime_sync','mmu_runtime_timer']]+['-o',str(library)]
        built=subprocess.run(command,capture_output=True,text=True);(a.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_channel_objects_reference
        fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(ipc.Result)];fn.restype=C.c_int
        proxy=types.SimpleNamespace(runtime_channel_ipc_reference=fn)
        for name in source['cases']:
            path=a.output/(name+'-C.json.gz')
            if not path.exists():compressed(path,ipc.c_reference(proxy,load(a.output/(name+'-input.json.gz'))))
    reports=[]
    for name in source['cases']:
        target=retained(name);observed=load(a.output/(name+'-C.json.gz'));r=observed['result']
        assert not observed['errors'],(name,observed['errors'])
        assert(r['status'],r['stop'],r['missing'],r['width'])==(target['status'],target['stop'],target['missing'],target['width']),(name,'strict',r,target['status'],hex(target['stop']),hex(target['missing']))
        wanted=beats(ipc.nonstack(target['accesses']));actual=beats(ipc.nonstack(observed['accesses']))
        if wanted!=actual:
            index=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
            save(a.output/(name+'-difference.json'),dict(index=index,actual=actual[max(0,index-3):index+10],expected=wanted[max(0,index-3):index+10],counts=[len(actual),len(wanted)]))
            raise AssertionError((name,'ordered nonstack',index,len(actual),len(wanted)))
        assert ipc.nonstack_ram(target['ram_overlay'])==ipc.nonstack_ram(observed['ram_overlay']),(name,'complete nonstack RAM')
        assert observed['strict']==target['strict']and observed['device_io']==target['device_io'],(name,'strict/Device')
        assert observed['actions']==target['actions']and observed['daif']==target['daif']==r['daif'],(name,'architecture')
        assert bool(r['returned'])==target['returned']
        if target['returned']:assert r['value']==target['value']
        reports.append(dict(name=name,status='PASS',new_original_words=target['instructions_retired'],stop=hex(r['stop']),missing=hex(r['missing']),
            returned=bool(r['returned']),nonstack_beats=len(actual),nonstack_RAM_bytes=len(ipc.nonstack_ram(target['ram_overlay'])),allocations=r['allocations']))
    checks=dict(status='PASS_NEW_CHANNEL_OBJECTS',rows=reports,new_original_words=sum(r['new_original_words']for r in reports),
        old_ABIs_rerun=0,native_main_continued=False,allocator_return_services=0,formatter_return_services=0)
    save(a.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
