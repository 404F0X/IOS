"""Join the SPTM shared descriptor writer to TXM cold import on each own phase."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
import cold_check as cold
from cold_check import load,write,log,arm,uc,handoff,LoaderBacking
from monitor_tree_check import tree_input
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
from vnode_reference_check import U,Bus,Read,Write,Action
from sptm_shared_export_relocated_check import State,Result

ENTRY,END=0x76024,0x760f0


def registers(base):
    return {8:base+0xa5070,19:base+0x59000,20:base+0x5b000}


def original(base,ram):
    u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    u.mem_map(base,0xc0000)
    u.mem_write(base+ENTRY,ram.read(base+ENTRY,END-ENTRY))
    dest=registers(base)[8]-0x58
    u.mem_write(dest,ram.read(dest,0x160))
    for idx,value in registers(base).items():
        u.reg_write(arm.UC_ARM64_REG_X0+idx,value)
    events=[]
    def memory(m,op,addr,n,value,_):
        pc=m.reg_read(arm.UC_ARM64_REG_PC)
        if op==uc.UC_MEM_READ:
            assert not dest<=addr<dest+0x160
            data=ram.read(addr,n)
            m.mem_write(addr,data)
            mode='r'
        else:
            assert dest<=addr<=dest+0x160-n
            data=(value&((1<<(8*n))-1)).to_bytes(n,'little')
            mode='w'
        events.append((mode,pc-base,addr-base,n,data.hex()))
    u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(base+ENTRY,base+END,count=51)
    assert u.reg_read(arm.UC_ARM64_REG_PC)==base+END
    return bytes(u.mem_read(dest,0x160)),events


def reference(base,ram,tmp):
    so=Path(tmp)/'export.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'sptm_shared_export_relocated.c'),'-o',str(so)],check=True)
    fn=C.CDLL(str(so)).vm_sptm_shared_export_state_at_reference
    fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.c_uint,C.POINTER(Result),C.POINTER(State)]
    before,after,result=State(),State(),Result()
    for idx,value in registers(base).items():
        before.x[idx]=value
        before.known_mask|=1<<idx
    dest=before.x[8]-0x58
    frame=bytearray(ram.read(dest,0x160))
    events=[]
    @Read
    def read(_,pc,addr,n,out):
        try:
            data=ram.read(addr,n)
        except (KeyError,RuntimeError):
            return 0
        out[0]=int.from_bytes(data,'little')
        events.append(('r',pc-base,addr-base,n,data.hex()))
        return 1
    @Write
    def store(_,pc,addr,n,v):
        if not dest<=addr<=dest+len(frame)-n: return 0
        data=v.to_bytes(n,'little')
        frame[addr-dest:addr-dest+n]=data
        events.append(('w',pc-base,addr-base,n,data.hex()))
        return 1
    bus=Bus(None,read,read,store,Action())
    rc=fn(C.byref(bus),base,base+ENTRY,C.byref(before),8,C.byref(result),C.byref(after))
    assert rc==0 and result.stop==base+END,(rc,hex(result.stop),hex(result.missing))
    return bytes(frame),events


def main():
    root=handoff.ROOT
    case=load(root/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    base=case['barrier_image_base']
    saved={'target':load(root/'phase/target.json.gz'),
           'C':load(root/'C-v1/C.json.gz')['stages'][-1]}
    publishers={}
    outputs={}
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp)
        for actor,snapshot in saved.items():
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=handoff.Phase(case,snapshot,reader)
                frame,events=original(base,ram) if actor=='target' else reference(base,ram,tmp)
                publishers[actor]=(frame,events)
                shared=frame[0xd0:0x160]
                assert len(events)==34
                assert struct.unpack_from('<I4xQQ',shared)==(3,base+0xa5a58,base+0xa5a60)
                # This copy is an explicit interface, not an executed CPU handoff.
                result,_=cold.run(fn,case,ram,raw,parsed,entries=2049,shared=shared,
                                  tree_bytes=tree_input(ram))
                assert result['stop']=='0x20894' and result['entries']==2049
                outputs[actor]=result
    assert publishers['target']==publishers['C']
    assert outputs['target']==outputs['C']
    out=handoff.LIVE/'monitor-shared-cold'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_MONITOR_SHARED_COLD',source=str(root),
                producer='SPTM 76024..760f0 on each own phase, explicit X8/X19/X20',
                transfer='SPTM Args+d0..160 copied to TXM input+68..f8 by harness',
                instructions=(END-ENTRY)//4,accesses=events,actors=outputs)
    write(out/'checks.json',report)
    print(report['status'],report['instructions'],len(events),result['retired'],result['lookups'])


if __name__=='__main__':
    main()
