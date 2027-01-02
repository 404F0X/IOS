"""Execute the real post-retype788B4 entry and its own DT lookup."""
from __future__ import annotations
import argparse,copy,ctypes as C,re
from pathlib import Path
import sptm_boot_region_transition_check as prior
from vnode_reference_check import Bus,U,compressed,load,save

stacks,io,f,State,Result,Service=(prior.stacks,prior.io,prior.f,prior.State,prior.Result,prior.Service)
START=0x788B4

def binding(out):
    words={int(a,16):int(b,16)for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",
        (prior.HERE/"sptm_ctrr_finalize_setup.c").read_text())}
    assert set(words)==set(range(START,0x78CE4,4))
    raw=Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload").read_bytes()
    for off,word in words.items():assert raw[off-0x4000:off-0x4000+4]==word.to_bytes(4,"little")
    save(out/"word-binding.json",dict(raw_words=len(words),words=words,file_offset_rule="offset-4000"))

def reference(case,saved,out):
    lib=io.inventory.build(out,("ctrr_finalize_setup","io_ranges","debug_header"))
    lookup=lib.vm_sptm_io_lookup_state_reference
    lookup.argtypes=[C.POINTER(Bus),U,C.POINTER(State),C.POINTER(Result),C.POINTER(State)]
    lookup.restype=C.c_int
    service=C.cast(lookup,Service)
    fn=lib.vm_sptm_ctrr_finalize_setup_with_services_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(State),Service,C.POINTER(Result),C.POINTER(State)]
    fn.restype=C.c_int
    def run(bus,base,entry,initial,ret,result,final):
        return fn(bus,base,initial,service,result,final)
    data=stacks.reference(case,saved,START,0,run,result_type=Result)
    data=prior.retain_source(saved,data)
    data.update(actual_main=False,function_ABI=True,main_caller_connected=False,
        old_guest_words_reexecuted=0)
    return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();out=a.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    assert load(a.parent/"checks.json")["status"]=="PASS_BOOT_REGION_RETYPE_ALL_PAGES"
    case=copy.deepcopy(load(a.parent/"input.json.gz"))
    case["helper_ranges"] += [[START,0x78908],[0x78BCC,0x78BE4],[0x78C3C,0x78C54]]
    case["context_scope"]="actual post-retype788B4 call with own72440 DT lookup"
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    binding(out)
    cp,tp=co/"C.json.gz",out/"target.json.gz"
    if not cp.exists():
        saved=load(a.parent/"C-v1/C.json.gz")
        assert saved["result"]["stop"]==f.base(case)+START
        compressed(co/"input-state.json.gz",saved)
        compressed(cp,reference(case,saved,co))
    own=load(cp);assert not own["errors"],own["errors"]
    r=own["result"];print("C",r,flush=True)
    assert r["status"]==4 and r["stop"]-f.base(case)in(0x94A44,0x78904),r
    if not tp.exists():
        saved=load(a.parent/"target.json.gz")
        assert saved["stop"]==f.base(case)+START
        compressed(out/"input-state.json.gz",saved)
        data=stacks.original(case,saved,START,r["stop"]-f.base(case))
        data=prior.retain_source(saved,data)
        data.update(status=4,strict=[[4,data["stop"],data["stop"],0]],
            actual_main=False,function_ABI=True,main_caller_connected=False,
            old_guest_words_reexecuted=0)
        compressed(tp,data)
    target=load(tp)
    if r["stop"]==f.base(case)+0x94A44:
        fetch=target["fetches"][-1];word=int.from_bytes(bytes.fromhex(fetch["word"]),"little")
        assert fetch["pc"]==f.base(case)+0x78C50 and word>>26==0b100101
        imm=word&0x3FFFFFF;imm=imm-(1<<26)if imm&(1<<25)else imm
        assert fetch["pc"]+4*imm==target["frame"]["pc"]==r["stop"]
        assert target["frame"]["x"][30]==f.base(case)+0x78C54
    report=stacks.init.cpu.compare_state(target,own)
    for key in prior.SOURCE_FIELDS:assert target[key]==own[key]
    report.update(status="PASS_CTRR_FINALIZE_SETUP_BOUNDARY",actual_main=False,function_ABI=True,
        main_caller_connected=False,queried_path="/chosen/lock-regs",
        missing_node=r["stop"]==f.base(case)+0x94A44,pending=r["pending"],
        native_boot_admission=False,old_guest_words_reexecuted=0)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report,flush=True)

if __name__=="__main__":main()
