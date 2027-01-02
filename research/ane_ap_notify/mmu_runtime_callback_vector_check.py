"""Callback-vector registration/reallocation from saved same-reset targets."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot,split_writes
from mmu_runtime_irq_controller_check import HeapResult
from mmu_runtime_device_chain_check import plain

class Result(C.Structure):
    _fields_=[('heap',HeapResult)]+[(n,U)for n in ('value','stop','missing','width','reads','writes','old_buffer','new_buffer',
        'old_capacity','new_capacity','count','allocations','frees')]+[('status',C.c_uint),('returned',C.c_uint)]

def reference(lib,memory,callback,argument,return_pc,vector=None):
    writes=[];strict=[];errors=[]
    @Read
    def read(_,pc,a,n,out):
        try:out[0]=int.from_bytes(memory.read(a,n),'little');return 1
        except KeyError:strict.append(dict(kind='read',pc=hex(pc),address=hex(a),width=n));return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,a,n,value):
        try:
            data=value.to_bytes(n,'little');memory.write(a,data);writes.append(['w',pc,a,n,data.hex()]);return 1
        except KeyError:strict.append(dict(kind='write',pc=hex(pc),address=hex(a),width=n));return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,a,out):strict.append(dict(kind='action',action=kind,pc=hex(pc),address=hex(a)));return 0
    bus=Bus(None,read,read,write,action);result=Result()
    function=lib.runtime_callback_vector_register if vector is None else lib.runtime_callback_vector_reserve
    status=function(C.byref(bus),callback if vector is None else vector,argument,return_pc,C.byref(result))
    return dict(status=status,result=plain(result),writes=writes,strict=strict,errors=errors,ram=snapshot(memory))

def abi_check(args,lib,source):
    import mmu_runtime_timer_check as t
    output=args.output/'function-abi';output.mkdir(parents=True,exist_ok=True)
    save(output/'experiment.json',dict(hypothesis='The real A3BCC/C68 and9F4E8 algorithms grow and move their own live callback buffer with a nonzero reserved tail record',
        software_inputs='new flat serialized function ABI:2KiB heap extent, owner/mutex/guard/queue fields; no native RAM or allocated-address return service',
        sequence='22 actual registrations; fresh allocation, moving realloc and in-place neighbor merge, preserving a nonzero reserved last record',old_main_guest_replay=0))
    code={int(pc,16):bytes.fromhex(word)for pc,word,_,_ in source['words']}
    raw=args.payload.read_bytes();image=t.macho(raw)
    code[0x9a4bc]=t.read_va(raw,image['segments'],0x9a4bc,4)
    def put(memory,a,v,n=8):memory.update(enumerate(v.to_bytes(n,'little'),a))
    memory={0x600000+j:0xcc for j in range(0x808)}
    memory.update({0x50ad40+j:0xcc for j in range(0x100)})
    memory.update({0xda1e0+j:0 for j in range(0x38)})
    for a,v in ((0xd9e28,0x200000),(0xd9cb0,0x12345678),(0x50ac70,0),(0x50ae20,0x50ad40),
        (0x50add0,0x600000),(0x600000,0x801),(0x600008,0),(0x600010,0),(0x6007f8,0x800),(0x600800,2)):
        put(memory,a,v)
    # The established original-word executor; this function has actual LSE CAS
    # instructions, requiring Unicorn's existing ARM64_MAX CPU model.
    text=inspect.getsource(t.target);marker='uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)'
    text=text.replace(marker,marker+'\n    from unicorn.arm64_const import UC_CPU_ARM64_MAX\n    uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)')
    namespace=dict(vars(t));exec(compile(text,__file__+':finite-CAS-executor','exec'),namespace);execute=namespace['target']
    class Flat:
        def __init__(self,ram):self.memory=ram
        def read(self,a,n):return bytes(self.memory[a+j]for j in range(n))
        def write(self,a,data):
            if any(a+j not in self.memory for j in range(len(data))):raise KeyError(a)
            self.memory.update(enumerate(data,a))
        @property
        def blocks(self):return[(int(row['address'],16),bytes.fromhex(row['data']))for row in t.pack(self.memory)]
    rows=[]
    for i in range(22):
        if i==1:
            buffer=int.from_bytes(bytes(memory[0xda1f8+j]for j in range(8)),'little')
            put(memory,buffer+11*16,0x12345678);put(memory,buffer+11*16+8,0xabcdef01)
        callback=0x98530+4*i;argument=0x400000+i
        namespace['OBJECT']=callback
        path=output/(f'register-{i:02d}-target.json.gz')
        if path.exists():target=load(path)
        else:
            target=execute(code,memory,dict(entry=0xa3bcc,x1=argument),0x80,None);compressed(path,target)
        if target['status']==5 and target['stop']==0x9a4bc:
            continued=output/(f'register-{i:02d}-continued-9a4bc.json.gz')
            if continued.exists():target=load(continued)
            else:
                target=execute(code,memory,dict(entry=0xa3bcc,x1=argument),0x80,None,resume=target)
                compressed(continued,target)
        before=t.unpack(target['initial_ram']);model=Flat(before)
        cpath=output/(f'register-{i:02d}-C.json.gz')
        if cpath.exists():
            observed=load(cpath);before=t.unpack(observed['ram']);model=Flat(before)
        else:
            observed=reference(lib,model,callback,argument,t.RETURN)
            compressed(cpath,observed)
        assert not observed['errors']and observed['status']==target['status'],(i,observed['result'],target['status'],observed['strict'])
        r=observed['result'];assert r['stop']==target['stop'],(i,r,target['stop'])
        if not target['status']:assert r['value']==target['value'],(i,'X0',r,target['value'])
        nonstack=lambda ram:{a:b for a,b in ram.items()if not t.STACK<=a<t.STACK+0x10000}
        assert nonstack(before)==nonstack(t.unpack(target['ram_overlay'])),(i,'RAM')
        wanted=split_writes([['w',int(pc,16),int(a,16),len(bytes.fromhex(data)),data]for pc,a,data in target['writes']if not t.STACK<=int(a,16)<t.STACK+0x10000])
        assert [r[2:]for r in observed['writes']]==[r[2:]for r in wanted],(i,'ordered writes',len(observed['writes']),len(wanted))
        memory=nonstack(t.unpack(target['ram_overlay']))
        rows.append(dict(index=i,instructions=len(target['trace']),status=target['status'],C=r))
    final_buffer=int.from_bytes(bytes(memory[0xda1f8+j]for j in range(8)),'little')
    assert int.from_bytes(bytes(memory[0xda210+j]for j in range(8)),'little')==32
    assert int.from_bytes(bytes(memory[final_buffer+31*16+j]for j in range(8)),'little')==0x12345678
    assert int.from_bytes(bytes(memory[final_buffer+31*16+8+j]for j in range(8)),'little')==0xabcdef01
    report=dict(status='PASS_CALLBACK_VECTOR_GROWTH_LIFECYCLE',rows=rows,new_instructions=sum(r['instructions']for r in rows),
        count=22,capacity=32,buffer=hex(final_buffer),reserved_record_preserved=True,old_main_guest_replay=0,allocation_return_services=0)
    save(output/'checks.json',report);print(json.dumps({k:v for k,v in report.items()if k!='rows'},indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('targets','../../ane-mmu-runtime-peripherals'),('output','../../ane-mmu-runtime-callback-vector')]:p.add_argument('--'+name,type=Path,default=Path(value))
    p.add_argument('--cached',action='store_true',help='consume saved C execution when only assertions changed')
    p.add_argument('--abi',action='store_true',help='new vector growth lifecycle only; no main replay')
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    names=['actual-finite-device-caller-19-code-a3bcc','actual-finite-device-caller-20-code-9f4e8']
    targets=[load(args.targets/(name+'.json.gz'))for name in names]
    source=load(args.targets/'source.json');raw=args.payload.read_bytes();first=targets[0];f=first['initial_frame']
    return_pc=int(f['x'][30],16);all_rows=[r for t in targets for r in t['accesses']]
    end=next(i for i,r in enumerate(all_rows)if fetch(r)and r[1]==return_pc)
    rows=all_rows[:end];memory=Memory(first,source,raw);expected=Memory(first,source,raw)
    stores=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    for row in rows:
        if row[0]=='w':expected.write(row[2],bytes.fromhex(row[4]))
    inputs=dict(hypothesis='A3BCC registers the actual second mailbox callback using its live vector, real mutex, realloc, heap and zero-fill',
        stages=names,initial_frame=f,return_pc=hex(return_pc),scope='stop at original caller return, before later mailbox stores',
        new_guest_instructions=0,Unicorn_runs=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',inputs)
    compressed(args.output/'input-target.json.gz',dict(**inputs,initial_ram=first['initial_ram'],original_accesses=rows,original_nonstack_writes=stores,
        target_ram=snapshot(expected),words=[r for r in source['words']if 0xa3bcc<=int(r[0],16)<0xa3cc8 or 0x9f4e8<=int(r[0],16)<0x9f688]))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('mmu_runtime_callback_vector.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    for name in ('runtime_callback_vector_register','runtime_callback_vector_reserve'):
        getattr(lib,name).argtypes=[C.POINTER(Bus),U,U,U,C.POINTER(Result)]
    if args.abi:abi_check(args,lib,source);return
    if args.cached:
        observed=load(args.output/'C-observed.json.gz')
        memory.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in observed['ram']]
    else:
        observed=reference(lib,memory,int(f['x'][0],16),int(f['x'][1],16),return_pc)
        compressed(args.output/'C-observed.json.gz',observed)
    assert not observed['errors']and not observed['strict'],observed['strict']
    r=observed['result'];assert observed['status']==0 and r['returned']==1 and r['stop']==return_pc and r['value']==0,r
    nonstack=lambda blocks:{a+j:b for a,data in blocks for j,b in enumerate(data)if not memory.stack(a+j)}
    assert nonstack(memory.blocks)==nonstack(expected.blocks),'complete nonstack RAM'
    wanted=split_writes(stores);assert len(wanted)==len(observed['writes']),(len(wanted),len(observed['writes']))
    heap_sites={int(row[0],16)for row in source['words']if(row[2].startswith('st')or row[2]=='cas')and
        (0x9a17c<=int(row[0],16)<0x9a4c0 or 0x9b964<=int(row[0],16)<0x9b990 or 0x9baa8<=int(row[0],16)<0x9bb28 or 0x9f4e8<=int(row[0],16)<0x9f688)}
    for i,(actual,want)in enumerate(zip(observed['writes'],wanted,strict=True)):
        assert actual[2:]==want[2:],('ordered store',i,actual,want)
        assert actual[1]==want[1]or actual[1]==0 and want[1]in heap_sites,('writer PC',i,actual,want)
    report=dict(status='PASS_SAME_RESET_CALLBACK_VECTOR',actual_callback=f['x'][0],actual_argument=f['x'][1],
        C=r,nonstack_RAM_bytes=len(nonstack(memory.blocks)),original_stores=len(stores),canonical_C_stores=len(wanted),
        new_guest_instructions=0,Unicorn_runs=0,allocation_return_services=0,callee_write_replay=0,
        return_pc=hex(return_pc),scope_before_mailbox_successor=True)
    save(args.output/'checks.json',report);print(json.dumps(report,indent=2))

if __name__=='__main__':main()
