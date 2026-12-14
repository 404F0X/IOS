"""Execute729F8/884C8 on each retained actor as an explicit helper ABI.

The helper sets its own SPTM-ro arguments, scans its own descriptor inventory,
and stops at the actual retype or diagnostic dependency. No page kind/phase
or main frame is supplied by this runner.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import re

import sptm_source_post_nvme_check as source
from vnode_reference_check import Action,Bus,U,compressed,load,save

io,stacks,f=source.io,source.stacks,source.f
A=stacks.A
HERE=Path(__file__).resolve().parent
START=0x729F8
State,Result=stacks.serial.State,source.uat.RESULT if hasattr(source.uat,"RESULT")else source.dispatch.Result
Service=C.CFUNCTYPE(C.c_int,C.POINTER(Bus),U,C.POINTER(State),C.POINTER(Result),C.POINTER(State))
SOURCE_FIELDS=("post_guard","guarded_slots","control_slots","source_pin",
    "control_initializers_admitted","shared_software_register_model")

def retain_source(saved,data):
    # This helper executes no guarded register writer. Preserve this actor's
    # existing read-only source projection, separately from its CPU/RAM output.
    for key in SOURCE_FIELDS:data[key]=copy.deepcopy(saved[key])
    return data

class Debug(C.Structure):
    _fields_=[("pending",type(Result().pending))]+[(n,U)for n in
        "value stop missing width reads writes actions header args images_published".split()]+[
        ("status",C.c_uint),("returned",C.c_uint)]

def select(case,saved):
    result=copy.deepcopy(saved);pc=f.base(case)+START
    result["helper_ABI_selection"]=dict(previous_PC=saved.get("stop",saved.get("result",{}).get("stop")),
        selected_PC=pc,only_PC_selected=True,active_IO_frame_retained=True)
    if "frame"in result:result["frame"]["pc"]=pc
    if "stop"in result:result["stop"]=pc
    if "result"in result:result["result"]["stop"]=pc
    return result

def binding(out):
    words={int(a,16):int(b,16)for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",
        (HERE/"sptm_boot_region_transition.c").read_text())}
    assert len(words)==93
    raw=Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload").read_bytes()
    for off,word in words.items():assert raw[off-0x4000:off-0x4000+4]==word.to_bytes(4,"little")
    save(out/"word-binding.json",dict(firmware="sptm.t8132.release",words=words,
        file_offset_rule="offset-0x4000",helper_ABI=True,raw_words=len(words)))

def architecture(d,kind,pc,operand,modifier):
    if kind in(17,18):return stacks.dt.pauth_step(d,kind,pc,operand,modifier)
    assert kind==22 and int.from_bytes(d.main_words[pc],"little")==0xD50323FF
    d.cpu.reg_write(f.rid(30),operand);d.cpu.reg_write(A.UC_ARM64_REG_SP,modifier)
    d.cpu.emu_start(pc,0,count=1)
    assert d.cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
    return d.cpu.reg_read(f.rid(30))

def reference(case,saved,out):
    lib=io.inventory.build(out,("boot_region_transition","debug_header"))
    fn=lib.vm_sptm_boot_region_transition_reference
    fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),Service,Service,C.POINTER(Result),C.POINTER(State)]
    fn.restype=C.c_int
    dbg=lib.vm_sptm_debug_header_at_reference
    dbg.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,C.c_void_p,C.c_void_p,C.POINTER(Debug)]
    dbg.restype=C.c_int
    d=stacks.restore(case,saved,START)
    rows,paths,events,errors,compares=[],[],[],[],[]
    @Action
    def action(_,kind,pc,operand,value):
        try:
            modifier=int(value[0]);v=architecture(d,kind,pc,operand,modifier)
            events.append(stacks.dt.event(d,pc,kind,operand,modifier,v));value[0]=v
            return 1
        except BaseException as exc:errors.append([hex(pc),repr(exc)]);return 0
    bus=stacks.live.data_bus(d,rows,paths,errors,action)
    @Service
    def strcmp(bus_p,base,in_p,r_p,out_p):
        try:
            initial=in_p.contents
            C.memmove(out_p,in_p,C.sizeof(State))
            r=Debug()
            status=dbg(bus_p,base,base+0x6DC94,initial.x,initial.sp,initial.x[30],8,None,None,C.byref(r))
            for key in("pending","value","stop","missing","width","reads","writes","actions","status","returned"):
                setattr(r_p.contents,key,getattr(r,key))
            result=out_p.contents
            result.known_mask&=~((1<<18)-1);result.nzcv_known=0
            result.x[0]=r.value;result.known_mask|=1
            result.x[30]=d.cpu.reg_read(f.rid(30));result.known_mask|=1<<30
            compares.append(dict(left=int(initial.x[0]),right=int(initial.x[1]),value=int(r.value),
                return_pc=int(initial.x[30]),actual_stop=int(r.stop),status=status))
            return status
        except BaseException as exc:
            errors.append(["strcmp",repr(exc)]);r_p.contents.status=3
            return 3
    entry=stacks.live.regions.state_from(saved["final_state"],State)
    r,final=Result(),State()
    status=fn(C.byref(bus),f.base(case),f.base(case)+START,C.byref(entry),strcmp,Service(),C.byref(r),C.byref(final))
    dump=f.main.image.vr.pl.serial
    snap=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
    snap.update(result=dump(r),final_state=dump(final),errors=errors,
        strict=[[status,r.stop,r.missing,r.width]]if status else[],original_state_imported=False,
        actual_main=False,function_ABI=True,main_caller_connected=False,
        strcmp_calls=compares,opaque_strcmp_SIMD_outputs=True,native_boot_admission=False,
        old_guest_words_reexecuted=0)
    return retain_source(saved,snap)

def original(case,saved,boundary):
    d=stacks.restore(case,saved,START);cpu=d.cpu
    rows,paths,events=[],[],[]
    stacks.live.track_memory(d,rows,paths)
    try:
        while(pc:=cpu.reg_read(A.UC_ARM64_REG_PC))!=boundary:
            assert pc in d.main_words and len(d.pac_fetches)<250000,hex(pc)
            op,_=d.main_decoded[pc]
            kind={"pacibsp":17,"retab":18,"autibsp":22}.get(op)
            if kind:
                operand=cpu.reg_read(f.rid(30));modifier=cpu.reg_read(A.UC_ARM64_REG_SP)
            cpu.emu_start(pc,0,count=1)
            if kind:
                value=cpu.reg_read(A.UC_ARM64_REG_PC if kind==18 else f.rid(30))
                events.append(stacks.dt.event(d,pc,kind,operand,modifier,value))
        frame=stacks.live.cpu_frame(cpu)
        snap=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
        snap.update(frame=frame,status=4,stop=pc,strict=[[4,pc,pc,0]],
            instructions=len(d.pac_fetches),actual_main=False,function_ABI=True,
            main_caller_connected=False,native_boot_admission=False,old_guest_words_reexecuted=0)
        return retain_source(saved,snap)
    finally:d.main_reader.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();out=a.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(a.parent/"input.json.gz"))
    case["helper_ranges"] += [[START,0x72A1C],[0x884C8,0x88618],[0x6DC94,0x6DC98],[0x6BE10,0x6BEF8]]
    case["context_scope"]="729F8 explicit helper ABI; retained own inventory/phase; real884C8/strcmp"
    case["boot_region_transition_ABI"]=dict(parent=str(a.parent),selected_inputs=["PC729F8"],
        phase_supplied=False,registers_supplied=False,main_caller_connected=False)
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    binding(out)
    cp,tp=co/"C.json.gz",out/"target.json.gz"
    if not cp.exists():
        saved=select(case,load(a.parent/"C-v1/C.json.gz"))
        compressed(co/"input-state.json.gz",saved);compressed(cp,reference(case,saved,co))
    own=load(cp)
    if "post_guard"not in own:
        own=retain_source(load(co/"input-state.json.gz"),own);compressed(cp,own)
    assert not own["errors"],own["errors"]
    if not tp.exists():
        saved=select(case,load(a.parent/"target.json.gz"))
        compressed(out/"input-state.json.gz",saved);compressed(tp,original(case,saved,own["result"]["stop"]))
    target=load(tp)
    if "post_guard"not in target:
        target=retain_source(load(out/"input-state.json.gz"),target);compressed(tp,target)
    report=stacks.init.cpu.compare_state(target,own)
    for key in("post_guard","guarded_slots","control_slots"):assert target[key]==own[key]
    report.update(status="PASS_BOOT_REGION_TRANSITION_DEPENDENCY",function_ABI=True,actual_main=False,
        main_caller_connected=False,strcmp_calls=len(own["strcmp_calls"]),pending=own["result"]["pending"],
        native_boot_admission=False,original_state_imported=False,old_guest_words_reexecuted=0,
        SIMD_outputs="opaque strcmp service; wrapper consumes no SIMD")
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["instructions"],report["accesses"],report["stop"],flush=True)

if __name__=="__main__":main()
