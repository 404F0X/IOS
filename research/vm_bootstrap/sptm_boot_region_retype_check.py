"""Continue the real descriptor-produced87B68 request, without a new ABI."""
from __future__ import annotations
import argparse,copy,ctypes as C
from pathlib import Path
import sptm_boot_region_transition_check as prior
from sptm_boot_retype_relocated_check import Result
from sptm_tlb_dispatch_relocated_check import Result as TlbResult
from vnode_reference_check import Bus,Invoke,U,compressed,load,save

stacks,io,f,A=prior.stacks,prior.io,prior.f,prior.A
State=stacks.serial.State
START=0x87B68

def reference(case,saved,out,*,tlb=False):
    modules=("tlb_dispatch",)if tlb else("boot_retype","boot_restrict","page_permissions")
    lib=io.inventory.build(out,modules)
    fn=getattr(lib,"vm_sptm_tlb_dispatch_state_at_reference"if tlb else
        "vm_sptm_boot_retype_state_at_reference")
    result_type=TlbResult if tlb else Result
    fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,
                 C.POINTER(result_type),C.POINTER(State)]
    fn.restype=C.c_int
    def run(bus,base,entry,initial,ret,result,final):
        return fn(bus,base,entry,initial,ret,8,Invoke(),None,result,final)
    data=stacks.reference(case,saved,0x86C4C if tlb else START,
        0x87840 if tlb else 0x72A1C,run,result_type=result_type)
    data.update(actual_main=False,function_ABI=True,main_caller_connected=False,
        old_guest_words_reexecuted=0,descriptor_request_continuation=True)
    return prior.retain_source(saved,data)

def original(case,saved,own,*,tlb=False):
    result=own["result"];end=result["stop"]-f.base(case)
    data=stacks.original(case,saved,0x86C4C if tlb else START,end)
    if result["status"]==3:
        # The declined action is observed but not executed by either actor.
        d=stacks.restore(case,data,end)
        try:
            pc=f.base(case)+end;word=int.from_bytes(d.main_words[pc],"little")
            event=stacks.control_event(d,11,pc,word,word)
            assert not event["known"] and word==result["missing"]
            data["architecture_events"].append(event)
        finally:d.main_reader.close()
        strict=[[3,pc,word,0]]
    elif result["status"]==4:
        # Independently check the source's actual branch, not C's pending ABI.
        fetch=data["fetches"][-1];word=int.from_bytes(bytes.fromhex(fetch["word"]),"little")
        assert word>>26 in(0b000101,0b100101)
        imm=word&0x3FFFFFF;imm=imm-(1<<26)if imm&(1<<25)else imm
        assert fetch["pc"]+imm*4==data["stop"]
        if word>>26==0b100101:assert data["frame"]["x"][30]==fetch["pc"]+4
        strict=[[4,data["stop"],data["stop"],0]]
    else:
        assert result["status"]==0 and result["returned"]
        strict=[]
    data.update(status=result["status"],strict=strict,
        actual_main=False,function_ABI=True,main_caller_connected=False,
        old_guest_words_reexecuted=0,descriptor_request_continuation=True)
    return prior.retain_source(saved,data)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--stage",choices=("retype","tlb"),default="retype")
    a=p.parse_args();out=a.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    tlb=a.stage=="tlb";start=0x86C4C if tlb else START
    assert load(a.parent/"checks.json")["status"]==(
        "PASS_BOOT_REGION_RETYPE_CONTINUATION"if tlb else"PASS_BOOT_REGION_TRANSITION_DEPENDENCY")
    case=copy.deepcopy(load(a.parent/"input.json.gz"))
    case["helper_ranges"] += [[0x87B68,0x87DE4],[0x877A8,0x8789C],[0x87100,0x872B0]]
    if tlb:case["helper_ranges"] += [[0x86C4C,0x86F88],[0x8C08C,0x8C154]]
    case["context_scope"]=("same retype's actual86C4C invocation"if tlb else
        "same descriptor-produced87B68 request after729F8/884C8")
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    cp,tp=co/"C.json.gz",out/"target.json.gz"
    if not cp.exists():
        saved=load(a.parent/"C-v1/C.json.gz")
        assert saved["result"]["stop"]==f.base(case)+start
        compressed(co/"input-state.json.gz",saved)
        compressed(cp,reference(case,saved,co,tlb=tlb))
    own=load(cp);assert not own["errors"],own["errors"]
    print("C",own["result"],flush=True)
    if not tp.exists():
        saved=load(a.parent/"target.json.gz")
        assert saved["stop"]==f.base(case)+start
        compressed(out/"input-state.json.gz",saved)
        compressed(tp,original(case,saved,own,tlb=tlb))
    target=load(tp)
    if own["result"]["status"]==4:
        fetch=target["fetches"][-1]
        word=int.from_bytes(bytes.fromhex(fetch["word"]),"little")
        assert word>>26 in(0b000101,0b100101)
        imm=word&0x3FFFFFF;imm=imm-(1<<26)if imm&(1<<25)else imm
        assert fetch["pc"]+4*imm==target["frame"]["pc"]==target["stop"]
        if word>>26==0b100101:assert target["frame"]["x"][30]==fetch["pc"]+4
    report=stacks.init.cpu.compare_state(target,own)
    for key in prior.SOURCE_FIELDS:assert target[key]==own[key]
    r=own["result"]
    report.update(status="PASS_BOOT_REGION_TLB_CONTINUATION"if tlb else
        "PASS_BOOT_REGION_RETYPE_CONTINUATION",actual_main=False,
        function_ABI=True,main_caller_connected=False,descriptor_request_continuation=True,
        old_guest_words_reexecuted=0,native_boot_admission=False)
    if tlb:report.update(TLBI_issued=r["emitted"],returned=r["returned"],opcode=r["opcode"])
    else:report.update(changed_pages=r["changed"],requested_pages=r["pages"],
        old_kind=r["old_kind"],new_kind=r["new_kind"])
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report,flush=True)

if __name__=="__main__":main()
