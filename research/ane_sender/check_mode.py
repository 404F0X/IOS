"""New initializer -> prior strict AP read, plus exact-word/readable-C comparison."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va
from build_mode import WINDOWS

def check(kernel,payload,source_checkpoint,artifact_root,map_directory,output):
    raw,kr=payload.read_bytes(),kernel.read_bytes()
    original=json.loads(source_checkpoint.read_text())
    assert original['frame']['pc']=='0xfffffe0008f05cb4'
    bus=worker.WorkerMemory(raw)
    for r in original['ram']:bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    driver=0x290000
    assert not any(driver+0xE0E0+k in bus.bytes for k in range(16))
    bus.put(driver+0xE0E0,bytes([0xCC])*16)
    frame=load_frame(worker.handler_adapter.load_abi(artifact_root),original)
    arch=WorkerState(**original['architecture'])
    abi=worker.handler_adapter.load_abi(artifact_root)
    helper=abi.Frame()
    helper.x[:]=[0x100+n for n in range(31)]
    helper.x[0],helper.sp=driver,frame.sp
    C.memset(C.addressof(helper.q),0xA5,C.sizeof(helper.q))
    entry=next(e for e in macho(kr)['entries'] if e['id']=='com.apple.driver.AppleH16ANEInterface')
    image=macho(kr,entry['file_offset'])
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    for page in sorted({driver+0xE000}|{a&~0xFFF for a,z in WINDOWS}):uc.mem_map(page,0x1000)
    uc.mem_write(driver+0xE0E0,bytes([0xCC])*16)
    for a,z in WINDOWS:
        off=map_va(image,a,z-a)
        uc.mem_write(a,kr[off:off+z-a])
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    for reg,value in zip(regs,helper.x):uc.reg_write(reg,int(value))
    uc.reg_write(UC_ARM64_REG_SP,helper.sp)
    uc.reg_write(UC_ARM64_REG_PSTATE,4)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1,0x300000)
    for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(helper.q[n]),'little'))
    expected=[]
    uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,access,a,n,value,user:expected.append((u.reg_read(UC_ARM64_REG_PC),a,n)))
    observations=[]
    for a,z in WINDOWS[:3]:
        helper.pc=a
        uc.emu_start(a,z,count=100)
        worker.handler_adapter.run(bus,arch,helper,artifact_root=artifact_root,map_directory=map_directory,boundary=z)
        assert not helper.error and helper.pc==uc.reg_read(UC_ARM64_REG_PC)==z
        assert list(helper.x)==[uc.reg_read(r) for r in regs]
        assert helper.sp==uc.reg_read(UC_ARM64_REG_SP)
        assert helper.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15)
        assert all(bytes(helper.q[n])==uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32))
        observations.append(dict(entry=hex(a),end=hex(z)))
    actual=[(r[1],r[2],r[3]) for r in bus.accesses if r[0]=='w']
    assert actual==expected==[(0xFFFFFE0008EB1880,driver+0xE0E8,2)]
    produced=bytes(bus.bytes[driver+0xE0E0+k] for k in range(16))
    assert produced==uc.mem_read(driver+0xE0E0,16)==bytes([0xCC])*8+b'\x01\x00'+bytes([0xCC])*6
    output.mkdir(parents=True,exist_ok=True)
    libpath=output/'driver-mode.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        '-o',str(libpath),str(Path(__file__).with_name('driver_mode.c'))],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(libpath.resolve()))
    lib.ane_driver_initialize_mode.argtypes=[C.c_void_p]
    readable=(C.c_uint8*0xE0F0)(*([0xCC]*0xE0F0))
    lib.ane_driver_initialize_mode(readable)
    assert bytes(readable)[0xE0E0:0xE0F0]==produced
    assert bytes(readable)[:0xE0E0]==bytes([0xCC])*0xE0E0
    def save(name,f):
        saved=worker.checkpoint(f,arch,bus)
        saved['driver_mode_stage']=dict(source_checkpoint=str(source_checkpoint),
            driver=hex(driver),constructor='0xfffffe0008eb1308',
            executed_blocks=observations,full_constructor_executed=False,
            explicit_input='driver pointer block ABI; previously unmapped 16B object storage initially CC')
        (output/(name+'-checkpoint.json')).write_text(json.dumps(saved,indent=2)+'\n')
    save('initializer',helper)
    # Resume the saved AP Frame at its old failed mode read. The unbound X10
    # surface descriptor ABI is deliberately not dereferenced.
    worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory,boundary=0xFFFFFE0008F05CC8)
    assert not frame.error and frame.pc==0xFFFFFE0008F05CC8
    packet=frame.sp+0x30
    assert int.from_bytes(bytes(bus.bytes[packet+0x18+k] for k in range(4)),'little')==1
    save('ap-writer',frame)
    # Actual caller's surface association load, before it can supply X10.
    association=abi.Frame()
    association.pc,association.x[19]=0xFFFFFE0008F05C7C,0x280000
    worker.handler_adapter.run(bus,arch,association,artifact_root=artifact_root,map_directory=map_directory,boundary=0xFFFFFE0008F05C80)
    assert association.error==1 and association.pc==0xFFFFFE0008F05C7C
    assert bus.failed_beat==(0x280230,8)
    save('surface-association',association)
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,failed_beat=bus.failed_beat),indent=2)+'\n')
    report=dict(status='PASS',cases=1,driver=hex(driver),mode_address=hex(driver+0xE0E9),mode=0,
        neighboring_byte_at_e0e8=1,actual_store_pc='0xfffffe0008eb1880',
        oracle='new initializer words vs Unicorn and independent C; all GPR/SIMD/SP/PC/NZCV/writes/guard bytes equal',
        ap_saved_frame_resumed_from='0xfffffe0008f05cb4',ap_next_pc=hex(frame.pc),ap_packet_mode=1,
        actual_upstream_stop=dict(pc=hex(association.pc),missing='H11ANEIn+0x230',address='0x280230',width=8),
        full_constructor_executed=False,old_afpp_cases_reexecuted=False,
        remaining='full AP constructor/start/PAC and IOSurface association/program; this is the target initializer default mode')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','source-checkpoint','artifact-root','map-directory','output'):p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
