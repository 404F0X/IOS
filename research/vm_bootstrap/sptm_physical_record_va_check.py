"""Explicit8D558 function ABI on the retained ANS NVMe-return CPU/RAM.

Only PC/X0/X30 are function inputs. SP, stack bytes, keys, current roots and
inventory remain each actor's own saved state. Test one real kind1A internal
physical address and one actual unmapped PA; no inventory or phase is forged.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import struct
import traceback

import sptm_io_live_check as io
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

stacks = io.stacks
ROOT = io.inventory.ROOT
PARENT = ROOT / "io-source-ans/owner/nvme/dispatch"
OUT = stacks.init.cpu.Q / "sptm-physical-record-va/source-abi"
START, RETURN, PANIC = 0x8D558, 0x8D674, 0x94A84
META = ("post_guard", "guarded_slots", "control_slots", "source_pin",
        "control_initializers_admitted", "shared_software_register_model")


def inventory(case, saved):
    reader = stacks.init.cpu.backing(case, saved)
    base, bank = io.f.base(case), saved["software_cpu_bank_after"]

    def read(va, size):
        parts = []
        while size:
            n = min(size, 0x4000-(va&0x3FFF))
            pa, _ = walk(reader, bank["ttbr1_el1" if va>>63 else "ttbr0_el1"], va)
            assert pa is not None, hex(va)
            parts.append(reader.read(pa,n))
            va, size = va+n, size-n
        return b"".join(parts)

    def number(offset, width):
        return int.from_bytes(read(base+offset,width),"little")

    try:
        phase, count = number(0xA53F8,8), number(0x594C8,4)
        table, va_base, scan_bound = number(0x594D0,8), number(0x594D8,8), number(0xA7E38,4)
        assert phase == 0x37F and count == 77 and scan_bound == 0x125
        for index in range(count):
            raw = read(table+index*16,16)
            if raw[2] == 0x1A:
                slot,pfn,pages=struct.unpack_from("<IIH",raw,4)
                if pages:
                    offset=0x123
                    return dict(phase=phase,record_count=count,scan_bound=scan_bound,
                        table=table,VA_base=va_base,selected_index=index,
                        record=table+index*16,record_bytes=raw.hex(),slot=slot,pfn=pfn,pages=pages,
                        positive_PA=(pfn<<14)+offset,expected_VA=va_base+(slot<<14)+offset,
                        subpage_offset=offset,source="own produced inventory through own current root")
        raise AssertionError("own inventory has no kind1A record")
    finally:
        reader.close()


def function_input(case, saved, pa, own, parent):
    branch = copy.deepcopy(saved)
    base=io.f.base(case)
    state=branch["final_state"] if own else branch["frame"]
    state["x"][0],state["x"][30]=pa,base+RETURN
    if own:
        state["known_mask"]|=(1<<0)|(1<<30)
        branch["result"]["stop"]=base+START
        branch["result"]["status"]=0
    else:
        state["pc"]=branch["stop"]=base+START
        branch["status"]=0
    branch.update(strict=[],actual_main=False,function_ABI=dict(
        parent=str(parent),entry=base+START,X0=pa,X30=base+RETURN,
        declared_registers=[0,30],SP_and_RAM="own unchanged parent inputs",
        caller_return="explicit function-ABI endpoint; not an executed main BL"))
    return branch


def carry(saved,data):
    for key in META:
        data[key]=copy.deepcopy(saved[key])
    data.update(actual_main=False,function_ABI=copy.deepcopy(saved["function_ABI"]),
        inherited_ADT=True,explicit_defaults_input_at_8A004=False,
        old_guest_prefix_words_executed=0,native_boot_admission=False)
    return data


def pointer_action(d,pc,kind,operand,modifier):
    if kind==23:
        assert pc==io.f.base(d.c)+0x6CFB8
        return io.pointer_action(d,pc,kind,operand,modifier)
    assert kind==21 and pc==io.f.base(d.c)+0x8D5BC
    assert int.from_bytes(d.main_words[pc],"little")==0xDAC10230
    d.cpu.reg_write(io.f.rid(16),operand)
    d.cpu.reg_write(io.f.rid(17),modifier)
    d.cpu.emu_start(pc,0,count=1)
    return io.auth_event(d,pc,kind,operand,modifier)


def reference(case,saved,out):
    fn=io.inventory.build(out,("physical_record_va",)).vm_sptm_physical_record_va_reference
    state=C.POINTER(stacks.serial.State)
    fn.argtypes=[C.POINTER(Bus),U,state,C.POINTER(io.RangeResult),state]
    fn.restype=C.c_int

    def call(bus,base,entry,initial,boundary,result,final):
        return fn(bus,base,initial,result,final)

    return carry(saved,stacks.reference(case,saved,START,0,call,
        result_type=io.RangeResult,pointer_action=pointer_action))


def run(parent=PARENT,out=OUT):
    parent,out=Path(parent),Path(out)
    out.mkdir(parents=True,exist_ok=True)
    case=load(parent/"input.json.gz")
    case["helper_ranges"]+=[[0x8D520,0x8D674]]
    case["context_scope"]="explicit physical-record-VA function ABI, own source ANS recipients"
    actors={False:load(parent/"target.json.gz"),True:load(parent/"C-v1/C.json.gz")}
    facts={own:inventory(case,saved) for own,saved in actors.items()}
    assert facts[False]==facts[True]
    save(out/"inventory.json",facts[False])
    save(out/"experiment.json",dict(parent=str(parent),
        hypothesis="actual phase37F resolves a kind1A interior PA and diagnoses an absent DRAM PA",
        expected="same ordered reads/writes, own signed stack/RETAB, fullRAM and known CPU",
        reject="invented inventory, phase-bit override, imported other-actor state or device reads",
        invocation="explicit function ABI",actual_main=False,old_guest_prefix_words_executed=0,
        binary_phase_path_executed=False,binary_dependency="6CF54 with8D520 comparator"))
    reports=[]
    for name in ("positive","negative"):
        folder=out/name
        co=folder/"C-v1"
        co.mkdir(parents=True,exist_ok=True)
        ip=folder/"input.json.gz"
        if not ip.exists():compressed(ip,case)
        assert load(ip)==case
        for own in (False,True):
            directory=co if own else folder/"original"
            directory.mkdir(parents=True,exist_ok=True)
            path=directory/"input-state.json.gz"
            pa=facts[own]["positive_PA"] if name=="positive" else 0x3000000000
            if not path.exists():compressed(path,function_input(case,actors[own],pa,own,parent))
        cp,tp=co/"C.json.gz",folder/"target.json.gz"
        if not cp.exists():compressed(cp,reference(case,load(co/"input-state.json.gz"),co))
        own=load(cp)
        assert not own["errors"],own["errors"][:3]
        result=own["result"]
        expected=io.f.base(case)+(RETURN if name=="positive" else PANIC)
        assert result["stop"]==expected,result
        assert result["status"]==(0 if name=="positive" else 4),result
        if not tp.exists():
            saved=load(folder/"original/input-state.json.gz")
            target=stacks.original(case,saved,START,expected-io.f.base(case))
            if name=="negative":target.update(status=4,strict=[[4,expected,expected,0]])
            compressed(tp,carry(saved,target))
        target=load(tp)
        report=stacks.init.cpu.compare_state(target,own)
        assert target["frame"]["q"]==actors[False]["frame"]["q"]
        for key in META:assert target[key]==own[key]==actors[False][key],key
        if name=="positive":
            assert result["returned"] and result["value"]==facts[True]["expected_VA"]
            assert target["frame"]["sp"]==actors[False]["frame"]["sp"]
            assert result["value"]&0x3FFF==facts[True]["subpage_offset"]
            assert [event["kind"] for event in own["architecture_events"]]==[17,18]
            details=dict(physical=hex(facts[True]["positive_PA"]),virtual=hex(result["value"]),
                offset_preserved=True,returned=True)
        else:
            pending=result["pending"]
            assert pending["pc"]==io.f.base(case)+0x8D658
            assert pending["return_pc"]==io.f.base(case)+0x8D65C
            assert pending["arguments"][0]==target["frame"]["x"][0]==io.f.base(case)+0xDC6A
            details=dict(physical="0x3000000000",diagnostic_call=hex(pending["pc"]),
                diagnostic_target=hex(pending["target"]),returned=False)
        report.update(status="PASS",scope=name,actual_main=False,function_ABI=True,
            original_prefix_words_reexecuted=0,binary_phase_path_executed=False,
            SIMD_comparison=False,original_SIMD_unchanged=True,**details)
        save(co/"checks.json",report)
        reports.append(report)
        print(name,report["instructions"],report["accesses"],report["stop"],details,flush=True)
    summary=dict(status="PASS_SPTM_PHYSICAL_RECORD_VA_SOURCE_ABI",reports=reports,
        original_words=sum(row["instructions"] for row in reports),
        accesses=sum(row["accesses"] for row in reports),binary_phase_path_executed=False,
        binary_dependency="pending6CF54; signed8D520 comparator; no phase producer supplied",
        actual_main=False,old_guest_prefix_words_executed=0)
    save(out/"checks.json",summary)
    return summary


def binary_input(case,saved,pa,own,parent):
    """Declare only bit11 as software ABI input; keep own sorted rows intact."""
    branch=function_input(case,saved,pa,own,parent)
    reader=stacks.init.cpu.backing(case,branch)
    root=branch["software_cpu_bank_after"]["ttbr1_el1"]
    base=io.f.base(case)

    def physical(va,size):
        address,path=walk(reader,root,va)
        assert address is not None and size<=0x4000-(address&0x3FFF)
        return address,path

    def read(va,size):
        address,_=physical(va,size)
        return reader.read(address,size)

    try:
        table=int.from_bytes(read(base+0x594D0,8),"little")
        count=int.from_bytes(read(base+0x594C8,4),"little")
        raw=read(table,count*16)
        rows=[struct.unpack_from("<IH",raw,index*16+8) for index in range(count)]
        assert count==77 and all(pfn+pages<=next_pfn for (pfn,pages),(next_pfn,_) in zip(rows,rows[1:]))
        address,path=physical(base+0xA53F8,8)
        before=int.from_bytes(reader.read(address,8),"little")
        assert before==0x37F
        after=before|0x800
        reader.write(address,after.to_bytes(8,"little"))
        assert read(table,count*16)==raw
        branch["overlays"]=reader.state()["overlays"]
        receipt=dict(virtual=base+0xA53F8,physical=address,path=path,bytes=8,
            before=before,after=after,actual_main=False,phase_producer_executed=False,
            declaration="explicit function-ABI phase bit11; same own already-ordered summary",
            inventory_source=str(parent),record_count=count,table=table,
            inventory_bytes_preserved=True,inventory_PFN_order_verified=True,
            rows=[list(row) for row in rows],guest_sort_executed=False)
        branch["function_ABI"]["phase_input"]=receipt
        return branch,receipt
    finally:
        reader.close()


def binary_reference(case,saved,out):
    library=io.inventory.build(out,("physical_record_va","sart_map","qsort"))
    fn=library.vm_sptm_physical_record_va_with_bsearch_reference
    search=C.cast(library.vm_sptm_bsearch_with_comparator_state_reference,C.c_void_p)
    state=C.POINTER(stacks.serial.State)
    fn.argtypes=[C.POINTER(Bus),U,state,C.c_void_p,C.POINTER(io.RangeResult),state]
    fn.restype=C.c_int

    def call(bus,base,entry,initial,boundary,result,final):
        return fn(bus,base,initial,search,result,final)

    return carry(saved,stacks.reference(case,saved,START,0,call,
        result_type=io.RangeResult,pointer_action=pointer_action))


def binary_original(case,saved,end):
    d=stacks.restore(case,saved,START)
    rows,paths,events=[],[],[]
    stacks.live.track_memory(d,rows,paths)
    try:
        while (pc:=d.cpu.reg_read(io.A.UC_ARM64_REG_PC))!=end:
            assert pc in d.main_words and len(d.pac_fetches)<10000,hex(pc)
            op,args=d.main_decoded[pc]
            if op in io.AUTH:
                kind=io.AUTH[op]
                first=30 if kind in (17,18) else int(args.split(",")[0][1:])
                operand=d.cpu.reg_read(io.f.rid(first))
                modifier=d.cpu.reg_read(io.A.UC_ARM64_REG_SP if first==30 else io.f.rid(17))
            d.cpu.emu_start(pc,0,count=1)
            if op in io.AUTH:
                events.append(io.auth_event(d,pc,kind,operand,modifier))
        frame=stacks.live.cpu_frame(d.cpu)
        data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
        status=4 if end==io.f.base(case)+PANIC else 0
        data.update(frame=frame,instructions=len(d.pac_fetches),stop=end,status=status,
            strict=[[4,end,end,0]] if status else [])
        return carry(saved,data)
    finally:
        d.main_reader.close()


def run_binary(parent=PARENT,out=None):
    parent=Path(parent)
    out=Path(out) if out is not None else OUT.parent/"binary-abi"
    out.mkdir(parents=True,exist_ok=True)
    case=load(parent/"input.json.gz")
    case["helper_ranges"]+=[[0x8D520,0x8D674],[0x6CF54,0x6D014]]
    case["context_scope"]="explicit bit11 physical-record binary ABI; own ordered summary, phaseB7F input"
    actors={False:load(parent/"target.json.gz"),True:load(parent/"C-v1/C.json.gz")}
    facts={own:inventory(case,saved) for own,saved in actors.items()}
    assert facts[False]==facts[True]
    save(out/"experiment-input.json",dict(parent=str(parent),actual_main=False,
        input_scope="same own77 summary records, already PFN-ordered; only8B phase37F->B7F ABI declaration",
        phase_producer_executed=False,sort_executed=False,old_guest_prefix_words_executed=0,
        binary_backend="existing shared6CF54 with authenticated8D520 leaf callback"))
    reports=[]
    for name in ("positive","negative"):
        folder=out/name
        co=folder/"C-v1"
        co.mkdir(parents=True,exist_ok=True)
        ip=folder/"input.json.gz"
        if not ip.exists():compressed(ip,case)
        assert load(ip)==case
        for own in (False,True):
            directory=co if own else folder/"original"
            directory.mkdir(parents=True,exist_ok=True)
            path=directory/"input-state.json.gz"
            if not path.exists():
                pa=facts[own]["positive_PA"] if name=="positive" else 0x3000000000
                branch,receipt=binary_input(case,actors[own],pa,own,parent)
                save(directory/"phase-input.json",receipt)
                compressed(path,branch)
        cp,tp=co/"C.json.gz",folder/"target.json.gz"
        if not cp.exists():compressed(cp,binary_reference(case,load(co/"input-state.json.gz"),co))
        own=load(cp)
        assert not own["errors"],own["errors"][:3]
        result=own["result"]
        expected=io.f.base(case)+(RETURN if name=="positive" else PANIC)
        assert result["stop"]==expected,result
        assert result["status"]==(0 if name=="positive" else 4),result
        if not tp.exists():compressed(tp,binary_original(case,load(folder/"original/input-state.json.gz"),expected))
        target=load(tp)
        report=stacks.init.cpu.compare_state(target,own)
        for key in META:assert target[key]==own[key]==actors[False][key],key
        calls=[event for event in own["architecture_events"] if event["kind"]==23]
        assert calls and all(event["value"]==io.f.base(case)+0x8D520 and
            event["pc"]==io.f.base(case)+0x6CFB8 and event["modifier"]==0xE4FE for event in calls)
        returns=[event["value"]-io.f.base(case) for event in own["architecture_events"] if event["kind"]==18]
        assert returns==([0x8D5D0,RETURN] if name=="positive" else [0x8D5D0])
        if name=="positive":
            assert result["returned"] and result["value"]==facts[True]["expected_VA"]
            assert result["value"]&0x3FFF==0x123
        else:
            assert result["pending"]["pc"]==io.f.base(case)+0x8D658
        report.update(status="PASS",scope=name,actual_main=False,function_ABI=True,
            phase_input="B7F",phase_producer_executed=False,inventory_sort_executed=False,
            shared_bsearch=True,comparisons=len(calls),authenticated_comparator=hex(io.f.base(case)+0x8D520),
            returned=bool(result["returned"]),value=hex(result["value"]),
            original_prefix_words_reexecuted=0,SIMD_comparison=False)
        save(co/"checks.json",report)
        reports.append(report)
        print("binary",name,report["instructions"],report["accesses"],report["stop"],
            "comparisons",len(calls),flush=True)
    summary=dict(status="PASS_SPTM_PHYSICAL_RECORD_VA_BINARY_ABI",reports=reports,
        original_words=sum(row["instructions"] for row in reports),
        accesses=sum(row["accesses"] for row in reports),actual_main=False,
        phase_input="37F->B7F explicit8B function ABI",phase_producer_executed=False,
        own_inventory_preserved=True,shared_bsearch=True,old_guest_prefix_words_reexecuted=0)
    save(out/"checks.json",summary)
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=PARENT)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--binary",action="store_true")
    args=parser.parse_args()
    out=args.output or (OUT.parent/"binary-abi" if args.binary else OUT)
    try:(run_binary if args.binary else run)(args.parent,out)
    except Exception:
        out.mkdir(parents=True,exist_ok=True)
        save(out/"failure.json",dict(traceback=traceback.format_exc(),saved_targets_preserved=True))
        raise


if __name__=="__main__":main()
