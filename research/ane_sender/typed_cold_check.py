"""One raw-word/full-state and readable-C comparison of the fresh AP path."""
import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import subprocess
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,
                     UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
from typed_cold import prepare,B,CPU,THREAD,TEMPLATE,PE_STATE,BOOTARGS,DT


def read_json_gz(path):
    with gzip.open(path,'rt')as f:return json.load(f)


def check(kernel,payload,artifact_root,target_maps,retained,output):
    final=read_json_gz(retained/'checkpoint.json.gz')
    effects=read_json_gz(retained/'effects.json.gz')
    bus,abi,arch,maps,image,fixture,admissions,relocations=prepare(
        kernel,payload,artifact_root,target_maps,lab_ap_pauth=True)
    initial_ram=dict(bus.bytes)
    expected={int(row['address'],16)+n:v for row in final['ram']
              for n,v in enumerate(bytes.fromhex(row['data']))}
    meta=final['initializer']['typed_cold']
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.ctl_set_tcg_buffer_size(16*1024**2)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in bus.code.items():admit(pc,4);uc.mem_write(pc,data)
    for address in expected:admit(address)
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    sysreg={}
    for path,code in maps:
        for f in json.loads((path/'source-receipt.json').read_text())['functions']:
            for address,data,mnemonic,operands in f['words']:
                if mnemonic in ('mrs','msr'):sysreg[int(address,16)]=mnemonic
    stop_pc,executed,current=0,0,None
    raw_fault=None
    def instruction(machine,pc,width,user):
        nonlocal executed,raw_fault
        if pc==stop_pc:
            if current['error']:
                # Preserve the complete pre-fault frame; independently decode
                # and issue the final original LDR's actual memory request.
                executed+=1
                word=int.from_bytes(bus.code[pc],'little')
                assert word==0xf940a50b and pc==B+0x8732114
                base=machine.reg_read(registers[word>>5&31])
                address=base+((word>>10&0xfff)*8)
                bus.pc=pc
                try:bus.read(address,8)
                except KeyError:raw_fault=[hex(address),8]
                else:raise AssertionError('expected original LDR read fault')
            machine.emu_stop();return
        executed+=1
        word=int.from_bytes(bus.code[pc],'little')
        if pc in sysreg:
            read=sysreg[pc]=='mrs'
            a=0 if read else machine.reg_read(registers[word&31])
            value=arch.provider.operation(pc,word,a,0)
            if read:machine.reg_write(registers[word&31],value)
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4);return
        if pc not in arch.sites:return
        _,operation=arch.sites[pc]
        if operation in ('pacibsp','autibsp','retab'):
            pointer,modifier=machine.reg_read(A.UC_ARM64_REG_X30),machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation in ('pacia','pacda','autia','autda'):
            pointer,modifier=machine.reg_read(registers[word&31]),machine.reg_read(registers[word>>5&31])
        else:
            pointer,modifier=machine.reg_read(registers[word>>5&31]),machine.reg_read(registers[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if operation in ('pacibsp','autibsp'):
            machine.reg_write(A.UC_ARM64_REG_X30,value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif operation in ('pacia','pacda','autia','autda'):
            machine.reg_write(registers[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if operation=='blraa':machine.reg_write(A.UC_ARM64_REG_X30,pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        data=bus.read(address,width);admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read)
    uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,d:(admit(a,n)or True))
    counts=[]
    for current in meta['stages']:
        initial,target=current['initial_frame'],current['final_frame']
        for register,value in zip(registers,initial['x']):uc.reg_write(register,int(value,16))
        uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16))
        uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
        stop_pc=int(target['pc'],16);before=executed
        uc.emu_start(int(initial['pc'],16),stop_pc+4,count=1000000)
        assert [hex(uc.reg_read(r))for r in registers]==target['x'],('GPR',target['pc'])
        assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==target['pc']
        assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==target['sp']
        assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(target['nzcv'],16)
        assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==target['q']
        counts.append(dict(label=current['label'],attempted_words=executed-before))
    assert bus.bytes==expected,'complete persistent fresh Bus RAM'
    flatten=lambda rows:[(r[1],r[2]+n,v)for r in rows if r[0]=='w'for n,v in enumerate(bytes.fromhex(r[4]))]
    assert flatten(bus.accesses)==flatten(effects['accesses']),'ordered write bytes'
    assert raw_fault==['0xfffffe000ab9a148',8]
    assert arch.provider.registers=={k:int(v,16)for k,v in final['architecture']['ap_thread']['registers'].items()}
    assert arch.provider.requests==final['architecture']['ap_thread']['requests']
    assert arch.events==final['architecture']['events'],'PAC sign/auth protocol'
    output.mkdir(parents=True,exist_ok=False)
    so=output/'typed-cold.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
                    str(Path(__file__).with_name('typed_cold.c'))],check=True,env=dict(os.environ,TMPDIR=str(output)))
    c=C.CDLL(str(so));U=C.c_uint64
    get=lambda memory,a,n:bytes(memory[a+k]for k in range(n))
    cpu=(C.c_ubyte*0x430).from_buffer_copy(get(initial_ram,CPU,0x430))
    literal=(C.c_ubyte*16).from_buffer_copy(get(initial_ram,B+0x700e7f0,16))
    c.cold_cpu_data.argtypes=[C.c_void_p,C.c_void_p,C.c_uint16,U]
    c.cold_cpu_data(cpu,literal,int.from_bytes(get(initial_ram,B+0x7a78db8,4),'little'),THREAD)
    assert bytes(cpu)==get(expected,CPU,0x430),'readable C complete BootCpuData object'
    template=(C.c_ubyte*0x578).from_buffer_copy(get(initial_ram,TEMPLATE,0x578))
    thread=(C.c_ubyte*0x578)()
    c.ap_boot_thread.argtypes=[C.c_void_p,U,C.c_void_p]
    c.ap_boot_thread(template,CPU,thread)
    assert bytes(thread)==get(expected,THREAD,0x578),'readable C complete boot thread'
    args=bytearray(0x6c)
    args[0x28:0x58]=get(initial_ram,BOOTARGS+0x28,0x30)
    args[0x60:0x6c]=get(initial_ram,BOOTARGS+0x60,12)
    values=(U*6)();c.topology_pe_publication.argtypes=[C.c_void_p,C.c_size_t,U,C.POINTER(U)]
    assert c.topology_pe_publication(bytes(args),len(args),BOOTARGS,values)==0
    fields=[(PE_STATE,4),(B+0x7ad5568,8),(B+0x7ad53d8,8),
            (B+0x7ad53e0,8),(B+0x7ad53e8,8),(B+0x7ad53f0,4)]
    assert list(values)==[int.from_bytes(get(expected,a,n),'little')for a,n in fields]
    cstate=dict(initial_ram)
    for (a,n),v in zip(fields,values):
        cstate.update({a+k:b for k,b in enumerate(v.to_bytes(n,'little'))})
    reads=[]
    READ=C.CFUNCTYPE(C.c_int,U,C.POINTER(C.c_ubyte),C.c_size_t)
    @READ
    def callback(a,p,n):
        reads.append([hex(a),n])
        if not all(a+k in cstate for k in range(n)):return 0
        C.memmove(p,get(cstate,a,n),n);return 1
    c.cold_zone_map_empty_prefix.argtypes=[READ,C.POINTER(U),C.POINTER(U),C.POINTER(U)]
    missing,pages_out,range_out=U(),U(0xcccccccccccccccc),U(0xcccccccccccccccc)
    assert c.cold_zone_map_empty_prefix(callback,C.byref(missing),C.byref(pages_out),C.byref(range_out))==1
    assert missing.value==B+0xab9a148 and pages_out.value==range_out.value==0xcccccccccccccccc
    for a,n in ((B+0xab9a148,8),(B+0x79d3b80,8),(B+0xac1be10,8),
                (B+0xab61020,8),(B+0xab61080,4)):
        assert all(a+k not in initial_ram and a+k not in expected for k in range(n))
    for off,n in ((8,8),(0x10,8),(0x18,8),(0x20,8)):
        assert all(BOOTARGS+off+k not in expected for k in range(n))
    report=dict(status='PASS',attempted_original_words=executed,stages=counts,
        full_Frame_fresh_RAM_ordered_writes_PAC_and_TPIDR_equal=True,
        readable_C_complete_CPU_and_thread_and_PE_publication=True,
        readable_C_strict_physical_size_fault=dict(reads=reads,address=hex(missing.value),width=8),
        native_stop=final['frame']['pc'],pending_PE_frame=meta['paused_frames']['PE_init_platform']['pc'],
        raw_fault_instruction='decoded original LDR address; strict read before register commit',
        physical_BootArgs_and_sane_size_absent=True,zone_expander_and_ticket_absent=True,
        completed_callbacks=meta['completed_callbacks'],previous_late_Bus_imported=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','payload','artifact-root','retained','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    check(**vars(p.parse_args()))
