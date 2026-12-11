"""Check only the new copy-prefix / base-writer stages and their resumes."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess

from community_irq_copy import (B, IB, Bus, Missing, execute, load_words, sign,
                                STACK, STACK_END)

U=C.c_uint64
class Frame(C.Structure):
    _fields_=[("x",U*31),("sp",U),("pc",U),("nzcv",U),("retired",U)]
Read=C.CFUNCTYPE(C.c_int,U,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,U,U,C.c_uint,U)
Sign=C.CFUNCTYPE(C.c_int,U,U,C.POINTER(U))


def expand(accesses):
    return [(e["op"],e["pc"],e["address"]+j,byte) for e in accesses
            for j,byte in enumerate(e["value"].to_bytes(e["width"],"little"))]


def from_json_memory(items):
    return {e["address"]:e["value"] for e in items}


def check(kernel,output):
    output=Path(output)
    library=output/"copy_prefix.so"
    subprocess.run(["gcc","-shared","-fPIC","-O2","-Wall","-Wextra","-Werror",
                    "-o",str(library),str(Path(__file__).with_name("community_irq_copy.c"))],check=True)
    lib=C.CDLL(str(library))
    lib.avd_copy_prefix.argtypes=[C.POINTER(Frame),Read,Write,Sign]
    lib.avd_copy_prefix.restype=C.c_int
    code,_=load_words(kernel)
    ctor=json.loads((output/"slot-0-base-constructor/checkpoint.json").read_text())
    checks=[]
    for name in ("slot-0-helper","slot-3-helper","slot-0-source"):
        saved=json.loads((output/name/"checkpoint.json").read_text())
        bus=Bus()
        if name.endswith("source"):
            bus.memory=from_json_memory(ctor["memory"])
        frame=Frame()
        incoming=saved["incoming_frame"]
        frame.x[:]=incoming["x"]
        frame.sp,frame.pc,frame.nzcv=incoming["sp"],incoming["pc"],incoming["nzcv"]
        errors=[]
        @Read
        def read(pc,address,width,out):
            try:out[0]=bus.read(pc,address,width);return 1
            except Missing as exc:errors.append(exc.detail);return 0
        @Write
        def write(pc,address,width,value):
            try:bus.write(pc,address,width,value);return 1
            except Missing as exc:errors.append(exc.detail);return 0
        @Sign
        def pac(pointer,modifier,out):
            out[0]=sign(pointer,modifier,IB);return 1
        assert lib.avd_copy_prefix(C.byref(frame),read,write,pac)==0
        assert errors==[saved["stop"]]
        observed=dict(x=list(frame.x),sp=frame.sp,pc=frame.pc,nzcv=frame.nzcv)
        assert observed==saved["frame"], (name,{k:(observed[k],saved["frame"][k]) for k in observed if observed[k]!=saved["frame"][k]})
        assert frame.retired==saved["retired_instructions"]
        assert bus.memory==from_json_memory(saved["memory"])
        assert expand(bus.accesses)==expand(saved["accesses"])
        assert all(code[t["pc"]].hex()==t["bytes"] for t in saved["trace"])
        checks.append(dict(name=name,kind="original_instructions_C_full_Frame_RAM_order",status="PASS"))
        # Resume the newly created stop only; no prior prologue, ctor, IRQ or
        # reset is repeated, and no missing source/provider input is supplied.
        retained=Bus();retained.memory=from_json_memory(saved["memory"])
        resumed=execute(code,saved["frame"],retained)
        assert resumed["retired_instructions"]==0
        assert resumed["frame"]==saved["frame"]
        assert resumed["stop"]==saved["stop"]
        assert retained.memory==from_json_memory(saved["memory"])
        checks.append(dict(name=name,kind="zero_instruction_retained_resume",status="PASS"))
    memory=from_json_memory(ctor["memory"])
    base=ctor["constructor_abi"]["receiver"]
    def value(a,n):return int.from_bytes(bytes(memory[a+j] for j in range(n)),"little")
    assert value(base+0x5A0,8)==ctor["constructor_abi"]["owner"]
    assert value(base+0x5A8,8)==ctor["constructor_abi"]["provider"]
    assert value(base+0x5C8,4)==0 and value(base+0x5CC,1)==1
    assert all(value(base+0x574+j,1)==0 and value(base+0x57C+4*j,4)==0xFFFFFFFF for j in range(8))
    assert all(not 0x600000<=a<0x601000 and not 0x510000<=a<0x511000
               and not 0x1090000<=a<0x10A0000 for a in memory)
    assert all(code[t["pc"]].hex()==t["bytes"] for t in ctor["trace"])
    prior=json.loads((output/"slot-0-helper/checkpoint.json").read_text())
    assert ctor["original_helper_frame_preserved"]==prior["frame"]
    assert {a:v for a,v in memory.items() if STACK<=a<STACK_END}==from_json_memory(prior["memory"])
    checks.append(dict(name="base-constructor",kind="real_provider_field_writer_and_pending_Frame_preservation",status="PASS"))
    report=dict(status="PASS",checks=checks,check_count=len(checks),
        new_helper_target_instructions=18,new_constructor_target_instructions=ctor["retired_instructions"],
        shared_bytes_produced=0,old_reset_or_irq_reexecuted=0)
    (output/"checks.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="checks"}))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();check(a.kernel,a.output)
