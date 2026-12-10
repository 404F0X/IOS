"""One original-word/C check of the new typed startup path, on own ANE RAM."""
import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import subprocess
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
from typed_init import prepare_typed,B,FLAGS,STACK
from initializer_registry_vm import read_checkpoint


def check(kernel,payload,artifact_root,source_checkpoint,target_maps,retained,output):
    saved,bus,abi,arch,maps,image,frame,contract=prepare_typed(
        kernel,payload,artifact_root,source_checkpoint,target_maps)
    final=read_checkpoint(retained[-1]/'checkpoint.json.gz')
    expected={int(r['address'],16)+n:v for r in final['ram']for n,v in enumerate(bytes.fromhex(r['data']))}
    # This named formatter declaration was explicitly admitted at its first
    # read. Moving its admission earlier changes no target read or write.
    for row in final['initializer']['typed_init']['contract']['cold_declarations']:
        if 'admitted_at' in row: bus.put(int(row['address'],16),bytes.fromhex(row['value']))
    initial_bytes=dict(bus.bytes)
    stages=[read_checkpoint(d/'checkpoint.json.gz') for d in retained]
    native=[]
    for d in retained:
        with gzip.open(d/'effects.json.gz','rt')as f:native+=json.load(f)['accesses']
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.ctl_set_tcg_buffer_size(16*1024**2)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in bus.code.items():admit(pc,4);uc.mem_write(pc,data)
    for address in expected:admit(address)
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    executed=0;fault=None
    def instruction(machine,pc,width,user):
        nonlocal executed,fault
        executed+=1
        word=int.from_bytes(bus.code[pc],'little')
        if pc==B+0x807CED8:
            # Unicorn commits the destination of a load after mem_read's
            # emu_stop. Validate the original LDR address before execution
            # so an absent read preserves the native faulting Frame.
            assert word==0xB94A3129
            address=machine.reg_read(A.UC_ARM64_REG_X9)+0xA30
            bus.pc=pc
            try:bus.read(address,4)
            except KeyError:
                fault=(pc,address,4);machine.emu_stop();return
            raise AssertionError('expected live turnstile inventory is absent')
        if pc in arch.provider.read_sites:
            value=arch.provider.operation(pc,word,0,0)
            machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.sites:return
        _,operation=arch.sites[pc]
        if operation in ('pacibsp','autibsp','retab'):
            pointer,modifier=machine.reg_read(A.UC_ARM64_REG_X30),machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation in ('pacia','pacda','autia','autda'):
            pointer,modifier=machine.reg_read(registers[word&31]),machine.reg_read(registers[word>>5&31])
        else:pointer,modifier=machine.reg_read(registers[word>>5&31]),machine.reg_read(registers[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if operation in ('pacibsp','autibsp'):
            machine.reg_write(A.UC_ARM64_REG_X30,value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif operation in ('pacia','pacda','autia','autda'):
            machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if operation=='blraa':machine.reg_write(A.UC_ARM64_REG_X30,pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        nonlocal fault
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        try:data=bus.read(address,width)
        except KeyError:
            fault=(bus.pc,address,width);machine.emu_stop();return
        admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read)
    uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,d:(admit(a,n)or True))
    initial=stages[0]['initializer']['typed_init']['initial_frame'];target=final['frame']
    for reg,value in zip(registers,initial['x']):uc.reg_write(reg,int(value,16))
    uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16))
    uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
    uc.emu_start(int(initial['pc'],16),0,count=100000)
    assert fault==(B+0x807CED8,B+0x79D3A30,4),fault
    assert [hex(uc.reg_read(r))for r in registers]==target['x'],[(n,hex(uc.reg_read(r)),target['x'][n])for n,r in enumerate(registers)if hex(uc.reg_read(r))!=target['x'][n]]
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==target['pc']
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==target['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(target['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==target['q']
    assert bus.bytes==expected,'full own ANE persistent RAM'
    flatten=lambda rows:[(r[1],r[2]+n,v)for r in rows if r[0]=='w'for n,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(bus.accesses)==flatten(native),'ordered target writes'
    assert final['initializer']['registry_vm']==saved['initializer']['registry_vm']
    assert final['initializer']['typed_init']['contract']['paused_vm_frame']==saved['frame']
    assert not any(FLAGS+n in bus.bytes for n in range(4))
    output.mkdir(parents=True,exist_ok=False)
    so=output/'typed-init.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_name('typed_init.c'))],check=True,env=dict(os.environ,TMPDIR=str(output)))
    c=C.CDLL(str(so));U=C.c_uint64;W=C.c_uint32
    c.typed_scratch_slots.restype=U
    c.typed_zone_sizes.argtypes=[C.POINTER(W)]
    c.typed_zone_name.argtypes=[C.c_uint,C.c_void_p,C.c_size_t];c.typed_zone_name.restype=C.c_size_t
    c.typed_permanent_request.argtypes=[U,U,W,W,C.POINTER(U)]
    c.typed_pointer_hash.argtypes=[U];c.typed_pointer_hash.restype=W
    get=lambda ram,a,n:int.from_bytes(bytes(ram[a+i]for i in range(n)),'little')
    sizes=(W*22)();c.typed_zone_sizes(sizes)
    assert list(sizes)==[get(bus.bytes,B+0xAC14AB8+4*n,4)for n in range(22)]
    assert c.typed_scratch_slots()==get(bus.bytes,B+0xAC14B20,8)
    name=C.create_string_buffer(32);length=c.typed_zone_name(sizes[0],name,32)
    name_address=STACK+0x10000-0x130+0x50
    assert bytes(bus.bytes[name_address+n]for n in range(length+1))==name.value+b'\0'
    values=(U*4)();c.typed_permanent_request(length+1,0,
        get(initial_bytes,B+0xAB61080,4),get(initial_bytes,B+0xAC15F30,4),values)
    assert values[0]==length+1 and values[1]==get(bus.bytes,B+0xAB61080,4)
    assert values[2]==get(bus.bytes,B+0xAC15F30,4) and values[3]==1
    assert c.typed_pointer_hash(B+0xAB61020)==int(target['x'][8],16)
    report=dict(status='PASS',new_original_words=executed,full_Frame_RAM_ordered_writes_equal=True,
        readable_C_zone_sizes_scratch_name_permanent_ticket_turnstile_hash=True,
        stop=dict(pc=target['pc'],address=hex(fault[1]),width=fault[2],operation='read ts_htable_buckets before turnstile hash masking'),
        startup_callback='kalloc_init@872d778 STARTUP(ZALLOC, THIRD)',
        zone_sizes=list(sizes),first_heap_name=name.value.decode(),first_name_allocation_bytes=int(values[0]),
        permanent_ticket_before=hex(get(initial_bytes,B+0xAB61080,4)),permanent_ticket_after=hex(values[1]),
        typed_flags_produced=False,ANE_request_resumed=False,paused_VM_and_allocator_retained=True,
        old_checks_reexecuted=False,map_words=sum(len(code)for path,code in maps if path.name=='map' and path.parent.name=='ane-typed-init'))
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    p.add_argument('--retained',type=Path,action='append',required=True)
    check(**vars(p.parse_args()))
