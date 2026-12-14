"""Complete remaining SPTM-ro pages with real writer/TLBI/return services."""
from __future__ import annotations
import argparse,copy,ctypes as C
from collections import Counter
from pathlib import Path
import sptm_boot_region_finish_check as previous
from sptm_permissions_tlb_relocated_check import Result as Joined
from sptm_boot_region_read_bank import RegionReads
from vnode_reference_check import Bus,Invoke,U,compressed,load,save

prior=previous.prior
stacks,io,f,A,State,Result,Service=(prior.stacks,prior.io,prior.f,prior.A,prior.State,prior.Result,prior.Service)
START=0x877A8
COMMON=("pending","value","stop","missing","width","reads","writes","actions","status","returned")
class Services(C.Structure):
    _fields_=[(n,Service)for n in("permissions","restrict_pages","physical_record_va",
        "ctrr_setup","ctrr_region","ctrr_finish")]

def reference(case,saved,out,tag):
    lib=io.inventory.build(out,("boot_region_finish","permissions_tlb","page_permissions","tlb_dispatch"))
    joined=lib.vm_sptm_permissions_tlb_state_at_reference
    joined.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,
        C.POINTER(Joined),C.POINTER(State)]
    joined.restype=C.c_int
    writer=lib.vm_sptm_boot_region_writer_return_reference
    writer.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.POINTER(Result),C.POINTER(State)]
    writer.restype=C.c_int
    finish=lib.vm_sptm_boot_region_finish_reference
    finish.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.POINTER(previous.Tags),
        C.POINTER(Services),C.POINTER(Result),C.POINTER(State)]
    finish.restype=C.c_int
    tags=previous.Tags(*(tag[n]for n,_ in previous.Tags._fields_))
    calls,errors=[],[]
    @Service
    def permissions(bus,base,initial,result,final):
        try:
            entry=initial.contents;ret=entry.x[30];k=entry.known_mask
            child,end=Joined(),State()
            status=joined(bus,base,base+START,initial,ret,8,Invoke(),None,C.byref(child),C.byref(end))
            for key in COMMON:setattr(result.contents,key,getattr(child,key))
            C.memmove(final,C.byref(end),C.sizeof(State))
            row=dict(VA=int(entry.x[0]),permission=int(entry.x[1]),return_pc=int(ret),
                caller_known_mask=int(k),TLBI_issued=int(child.dispatch.emitted),
                writer_stop=int(child.stop),writer_returned=False)
            calls.append(row)
            if not(status==4 and child.stop==base+0x87840 and child.dispatch.returned):
                return status
            tail,last=Result(),State()
            status=writer(bus,base,base+0x87840,C.byref(end),k,C.byref(tail),C.byref(last))
            for key in COMMON:
                if key in("reads","writes","actions"):setattr(result.contents,key,getattr(child,key)+getattr(tail,key))
                else:setattr(result.contents,key,getattr(tail,key))
            C.memmove(final,C.byref(last),C.sizeof(State))
            row.update(writer_returned=bool(tail.returned),actual_return=int(tail.stop))
            assert not tail.returned or tail.stop==ret==base+0x87D24
            return status
        except BaseException as exc:
            errors.append(repr(exc));result.contents.status=3;return 3
    services=Services(permissions,*[Service()for _ in range(5)])
    def run(bus,base,entry,initial,ret,result,final):
        first,current=Result(),State()
        status=permissions(bus,base,initial,C.byref(first),C.byref(current))
        if status or not first.returned:
            C.memmove(result,C.byref(first),C.sizeof(Result))
            C.memmove(final,C.byref(current),C.sizeof(State))
            return status
        status=finish(bus,base,base+0x87D24,C.byref(current),C.byref(tags),
            C.byref(services),result,final)
        for key in("reads","writes","actions"):
            setattr(result._obj,key,getattr(result._obj,key)+getattr(first,key))
        return status
    bank=RegionReads(saved)
    data=stacks.reference(case,saved,START,0,run,result_type=Result,register_read=bank.read)
    data=bank.carry(data)
    data.update(permissions_calls=calls,service_errors=errors,old_guest_words_reexecuted=0,
        original_state_imported=False,native_boot_admission=False)
    return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent",type=Path,required=True)
    p.add_argument("--request-root",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();out=a.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    assert load(a.parent/"checks.json")["status"]=="PASS_BOOT_REGION_SECOND_PAGE_PENDING"
    case=copy.deepcopy(load(a.parent/"input.json.gz"))
    case["context_scope"]="same second-page877A8 pending, all remaining retype pages and actual returns"
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    tag=previous.tags(a.request_root);save(co/"frame-tags.json",tag)
    cp,tp=co/"C.json.gz",out/"target.json.gz"
    if not cp.exists():
        saved=load(a.parent/"C-v1/C.json.gz")
        assert saved["result"]["stop"]==f.base(case)+START
        compressed(co/"input-state.json.gz",saved)
        compressed(cp,reference(case,saved,co,tag))
    own=load(cp);assert not own["errors"]and not own["service_errors"],(own["errors"],own["service_errors"])
    r=own["result"];print("C",r,len(own["permissions_calls"]),flush=True)
    assert r["status"]==4 and r["pending"]["target"]==r["stop"],r
    if not tp.exists():
        saved=load(a.parent/"target.json.gz")
        assert saved["stop"]==f.base(case)+START
        compressed(out/"input-state.json.gz",saved)
        bank=RegionReads(saved)
        data=stacks.original(case,saved,START,r["stop"]-f.base(case),register_read=bank.read)
        data=bank.carry(data)
        data.update(status=4,strict=[[4,data["stop"],data["stop"],0]],old_guest_words_reexecuted=0)
        compressed(tp,data)
    target=load(tp);fetch=target["fetches"][-1]
    word=int.from_bytes(bytes.fromhex(fetch["word"]),"little")
    assert word>>26==0b100101
    imm=word&0x3FFFFFF;imm=imm-(1<<26)if imm&(1<<25)else imm
    assert fetch["pc"]+imm*4==target["frame"]["pc"]==target["stop"]
    assert target["frame"]["x"][30]==fetch["pc"]+4
    report=stacks.init.cpu.compare_state(target,own)
    for key in prior.SOURCE_FIELDS:assert target[key]==own[key]
    calls=own["permissions_calls"]
    reads=[(address,int.from_bytes(bytes.fromhex(raw),"little"))
        for mode,pc,address,_,raw in target["accesses"]
        if mode=="r"and pc==f.base(case)+0x87C50]
    # The first two pages were already selected by prior scopes. The actual
    # loop preserves page-table kinds8/9 instead of retyping every region page.
    assert len(reads)==21
    eligible=sum(kind==2 for _,kind in reads)
    writes={address for mode,pc,address,_,raw in target["accesses"]
        if mode=="w"and pc==f.base(case)+0x87C60}
    assert writes=={address for address,kind in reads if kind==2}
    assert len(calls)==1+eligible and all(c["TLBI_issued"]==1 and c["writer_returned"]for c in calls)
    skipped=dict(Counter(kind for _,kind in reads if kind!=2))
    report.update(status="PASS_BOOT_REGION_RETYPE_ALL_PAGES",actual_main=False,function_ABI=True,
        main_caller_connected=False,remaining_permissions_calls=len(calls),total_region_pages=23,
        total_changed_pages=2+eligible,skipped_page_kinds=skipped,
        pending=r["pending"],old_guest_words_reexecuted=0,native_boot_admission=False)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report,flush=True)

if __name__=="__main__":main()
