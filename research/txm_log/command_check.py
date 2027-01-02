"""Compare TXM command-pointer publication and the original vector length loop."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U, I, Y, log, arm, uc, load, write, handoff, LoaderBacking
from boot_input_check import provider
from monitor_ap_input_check import ROOT, exits
import monitor_carrier_layout_check as layout

Read=C.CFUNCTYPE(C.c_int,C.c_void_p,I,U,I,C.POINTER(Y))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,I,U,I,C.POINTER(Y))


class View(C.Structure):
    _fields_=[(k,U) for k in ('pointer','length','capacity','total','available')]+[
        ('revision',I),('complete',I)]


class Result(C.Structure):
    _fields_=[(k,U) for k in ('address','length','missing')]+[
        ('stop',I),('width',I),('vectors',I),('published',I)]


def library(tmp):
    cold.build(tmp,('boot_input.c',))
    lib=C.CDLL(str(Path(tmp)/'cold.so'))
    lib.txm_command_project.argtypes=[C.c_void_p,C.c_size_t,U,C.POINTER(View)]
    lib.txm_command_publish.argtypes=[Read,Write,C.c_void_p,U,U,C.POINTER(Result)]
    lib.txm_command_length.argtypes=[Read,C.c_void_p,U,U,C.POINTER(Result)]
    return lib


def compare(lib,raw,parsed,base,carrier,*,ram=None,case=None):
    b=log.B
    u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    for seg in parsed['segments']:
        start=int(seg['vmaddr'],16)
        u.mem_map(start,seg['vmsize'])
        u.mem_write(start,raw[seg['fileoff']:seg['fileoff']+seg['filesize']])
    view=View()
    assert lib.txm_command_project(carrier,len(carrier),base,C.byref(view))==0
    assert view.pointer==base+108
    boot=bytearray(0xf8)
    if ram is None:
        # Source r3 has no SPTM exit. Only the scalar needed by 18454 is an
        # explicit consumer input. Address equality does not imply a VA map.
        page=base&-cold.PAGE
        assert base+len(carrier)<=page+cold.PAGE
        u.mem_map(page,cold.PAGE)
        u.mem_write(base,carrier)
        struct.pack_into('<Q',boot,0x58,base+108)
    else:
        arena,_=cold.allocation(ram,case,ram.used)
        struct.pack_into('<QQ',boot,0x10,ram.tree,ram.length)
        struct.pack_into('<Q',boot,0x30,arena)
        boot[0x68:]=ram.shared
        provider(lib,ram)(u,boot)
    assert struct.unpack_from('<Q',boot,0x58)[0]==view.pointer
    u.mem_map(log.BOOT,cold.PAGE)
    u.mem_write(log.BOOT,bytes(boot))
    u.mem_map(log.STACK-cold.PAGE,cold.PAGE)
    u.reg_write(arm.UC_ARM64_REG_SP,log.STACK)
    u.reg_write(arm.UC_ARM64_REG_LR,b+0x18470)
    u.reg_write(arm.UC_ARM64_REG_X0,log.BOOT)
    seen=[]
    observed=[]
    predicted=[]
    slot=b+0x10670
    query=b+0x833c
    initial=bytes(u.mem_read(slot,8))
    assert initial==bytes(8)
    # The C producer and reader share their own writable slot, with no
    # observed guest values substituted in the middle.
    memory={slot:initial,log.BOOT+0x58:struct.pack('<Q',view.pointer)}

    def transfer(out,op,pc,a,n):
        for i in range(0,n,8):
            out.append((op,pc,a+i,min(8,n-i)))

    @Read
    def read(_,pc,a,n,out):
        if base<=a and a+n<=base+len(carrier):
            data=carrier[a-base:a-base+n]
        elif a in memory:
            data=memory[a]
        elif (a==query and n==1) or (b+0x23940<=a and a+n<=b+0x23960):
            data=log.read_va(raw,parsed,a,n)
        else:
            return 0
        if len(data)!=n:
            return 0
        transfer(predicted,'r',pc,a,n)
        C.memmove(out,data,n)
        return 1

    @Write
    def store(_,pc,a,n,value):
        if a!=slot or n!=8:
            return 0
        memory[a]=C.string_at(value,n)
        transfer(predicted,'w',pc,a,n)
        return 1

    def access(m,kind,a,n,v,_):
        if log.STACK-cold.PAGE<=a<log.STACK:
            return
        pc=m.reg_read(arm.UC_ARM64_REG_PC)-b
        if kind==uc.UC_MEM_WRITE:
            assert a==slot and n==8 and v&((1<<64)-1)==base+108
        elif not (a in (log.BOOT+0x58,slot,query) or b+0x23940<=a<b+0x23960):
            assert base<=a and a+n<=base+len(carrier),(hex(pc),n,a-base)
            assert bytes(m.mem_read(a,n))==carrier[a-base:a-base+n]
        transfer(observed,'r' if kind==uc.UC_MEM_READ else 'w',pc,a,n)

    def instruction(m,pc,n,_):
        assert bytes(m.mem_read(pc,4))==log.read_va(raw,parsed,pc,4)
        seen.append(pc-b)
    u.hook_add(uc.UC_HOOK_CODE,instruction)
    u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,access)
    u.emu_start(b+0x18438,b+0x18470,count=40)
    assert seen[-1]==0x18460 and u.reg_read(arm.UC_ARM64_REG_SP)==log.STACK
    assert u.reg_read(arm.UC_ARM64_REG_PC)==b+0x18470
    published=Result()
    assert lib.txm_command_publish(read,store,None,b,log.BOOT,C.byref(published))==0
    assert published.published and published.stop==seen[-1] and published.address==view.pointer
    assert bytes(u.mem_read(slot,8))==memory[slot] and observed==predicted
    retired=len(seen)
    u.reg_write(arm.UC_ARM64_REG_X0,query)
    u.emu_start(b+0x18470,b+0x184ac,count=1200)
    result=Result()
    assert lib.txm_command_length(read,None,b,query,C.byref(result))==0
    assert result.stop==u.reg_read(arm.UC_ARM64_REG_PC)-b==0x184ac
    assert result.address==u.reg_read(arm.UC_ARM64_REG_X20)==published.address
    assert result.length==u.reg_read(arm.UC_ARM64_REG_X0)==view.length
    assert u.reg_read(arm.UC_ARM64_REG_SP)==log.STACK-0x40
    assert observed==predicted,(observed,predicted)
    accesses=[(a-base,n) for op,pc,a,n in observed if base<=a<base+len(carrier)]
    end=max(off+n for off,n in accesses)
    assert min(a for a,n in accesses)==((base+108)&-16)-base
    assert end>108+result.length and sum(n for off,n in accesses)==result.vectors*16
    return dict(revision=view.revision,complete=bool(view.complete),carrier_bytes=len(carrier),
                command_length=result.length,command_capacity=view.capacity,
                published_instructions=retired,reader_instructions=len(seen)-retired,
                first_relative_read=min(a for a,n in accesses),end_relative_read=end,
                vectors=result.vectors,stop=hex(result.stop),ordered_public_beats=len(observed))


def main():
    case_input=load(ROOT/'exit/input.json.gz')
    raw,parsed=log.target(case_input['plan']['images']['TXM']['path'])
    summary=layout.load(layout.OUT/'checks.json')
    with tempfile.TemporaryDirectory() as tmp:
        lib=library(tmp)
        output={}
        for actor in ('target','C'):
            with closing(LoaderBacking(case_input['plan'])) as reader:
                ram=exits(case_input,actor,reader)
                r2=compare(lib,raw,parsed,ram.boot_va,ram.boot,ram=ram,case=case_input)
            carrier=layout.load_r3(actor)
            record=summary['actors'][actor]
            (offset,prefix),=layout.copied_spans(actor)
            assert offset==0 and prefix==carrier[:len(prefix)]
            full=compare(lib,raw,parsed,int(record['published_address'],16),carrier)
            part=compare(lib,raw,parsed,int(record['copy_destination'],16),prefix)
            assert full['complete'] and r2['complete'] and not part['complete']
            assert full['command_length']==part['command_length']==record['decoded']['command_length']
            output[actor]=dict(r2_named=r2,r3_source=full,r3_retired=part)
            print(actor,[(k,v['command_length'],v['first_relative_read'],v['end_relative_read'])
                         for k,v in output[actor].items()],flush=True)
    assert output['target']==output['C']
    out=handoff.LIVE/'txm-command'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_TXM_COMMAND_PROJECTION',actors=output,
                source=[str(ROOT),str(layout.ROOT)],native_boot_admission=False,
                scope='Two function ABIs. The r3 input is an explicit command pointer only. '
                      'No missing tail, termination bytes or full SPTM exit supplied.')
    write(out/'checks.json',report)
    print(report['status'])


if __name__=='__main__':
    main()
