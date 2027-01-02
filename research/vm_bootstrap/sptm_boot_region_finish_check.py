"""Continue87840 on the existing writer/retype/helper frames."""
from __future__ import annotations
import argparse,copy,ctypes as C,re
from pathlib import Path
import sptm_boot_region_transition_check as prior
from vnode_reference_check import Bus,U,compressed,load,save

stacks,io,f,A,State,Result=(prior.stacks,prior.io,prior.f,prior.A,prior.State,prior.Result)
START=0x87840
class Tags(C.Structure):
    _fields_=[(n,U)for n in("writer_known_mask","retype_known_mask","helper_known_mask","helper_return_pc")]

def binding(out):
    words={int(a,16):int(b,16)for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",
        (prior.HERE/"sptm_boot_region_finish.c").read_text())}
    assert len(words)==187
    raw=Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload").read_bytes()
    for off,word in words.items():assert raw[off-0x4000:off-0x4000+4]==word.to_bytes(4,"little")
    save(out/"word-binding.json",dict(raw_words=187,words=words,file_offset_rule="offset-4000"))

def tags(root):
    helper=load(root/"C-v1/input-state.json.gz")["final_state"]
    retype=load(root/"retype/C-v1/input-state.json.gz")["final_state"]
    k=retype["known_mask"]
    # These are the only writer-mask bits reloaded at87848/8784C.
    # X19=new-kind, X20=expected-kind and X29=own87B68 FP were produced
    # before the original BL877A8; BL makes its saved LR known.
    saved=(1<<19)|(1<<20)|(3<<29)
    assert k&saved==saved
    return dict(writer_known_mask=k,retype_known_mask=k,
        helper_known_mask=helper["known_mask"],helper_return_pc=helper["x"][30],
        writer_saved_mask=saved,writer_saved_producers=["87C04/X19","87C08/X20","87B88/X29","87D20/X30"])

def reference(case,saved,out,tag):
    lib=io.inventory.build(out,("boot_region_finish",))
    fn=lib.vm_sptm_boot_region_finish_reference
    fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.POINTER(Tags),C.c_void_p,
        C.POINTER(Result),C.POINTER(State)]
    fn.restype=C.c_int
    t=Tags(*(tag[n]for n,_ in Tags._fields_))
    def run(bus,base,entry,initial,ret,result,final):
        return fn(bus,base,entry,initial,C.byref(t),None,result,final)
    data=stacks.reference(case,saved,START,0,run,result_type=Result)
    data.update(actual_main=False,function_ABI=True,main_caller_connected=False,
        old_guest_words_reexecuted=0,descriptor_request_continuation=True)
    return prior.retain_source(saved,data)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent",type=Path,required=True)
    p.add_argument("--request-root",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();out=a.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    assert load(a.parent/"checks.json")["status"]=="PASS_BOOT_REGION_TLB_CONTINUATION"
    case=copy.deepcopy(load(a.parent/"input.json.gz"))
    case["helper_ranges"] += [[0x72A1C,0x72BA0],[0x87C28,0x87D78]]
    case["context_scope"]="same87840 writer epilogue then actual next retype page"
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    binding(out);tag=tags(a.request_root);save(co/"frame-tags.json",tag)
    cp,tp=co/"C.json.gz",out/"target.json.gz"
    if not cp.exists():
        saved=load(a.parent/"C-v1/C.json.gz")
        assert saved["result"]["stop"]==f.base(case)+START
        compressed(co/"input-state.json.gz",saved)
        compressed(cp,reference(case,saved,co,tag))
    own=load(cp);assert not own["errors"],own["errors"]
    r=own["result"];assert r["status"]==4 and r["pending"]["target"]==f.base(case)+0x877A8,r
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
    target=load(tp);fetch=target["fetches"][-1]
    assert fetch["pc"]==f.base(case)+0x87D20
    word=int.from_bytes(bytes.fromhex(fetch["word"]),"little")
    assert word>>26==0b100101
    imm=word&0x3FFFFFF;imm=imm-(1<<26)if imm&(1<<25)else imm
    assert fetch["pc"]+4*imm==target["frame"]["pc"]==f.base(case)+0x877A8
    assert target["frame"]["x"][30]==f.base(case)+0x87D24
    report=stacks.init.cpu.compare_state(target,own)
    for key in prior.SOURCE_FIELDS:assert target[key]==own[key]
    report.update(status="PASS_BOOT_REGION_SECOND_PAGE_PENDING",actual_main=False,
        function_ABI=True,main_caller_connected=False,old_guest_words_reexecuted=0,
        page_index=int(own["final_state"]["x"][26]),pending=r["pending"],native_boot_admission=False)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report,flush=True)

if __name__=="__main__":main()
