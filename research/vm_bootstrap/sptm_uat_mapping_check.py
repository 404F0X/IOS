"""Test real UAT mode1/2 classification rejection on own published I/O rows.

This is an explicit8D8F8 helper ABI, not a GPU-region input or UAT callback
success. The same source inventory has no WIMG2/16 rows. No ADT, GPU region,
page-table or handoff bytes are supplied. Each actor retains its own Bus.
"""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
from pathlib import Path
import traceback

import sptm_physical_record_va_check as physical
from vnode_reference_check import Bus,U,compressed,load,save

io,stacks=physical.io,physical.stacks
PARENT=physical.PARENT
OUT=stacks.init.cpu.Q/"sptm-uat-mapping/source-abi"
START,END=0x8D8F8,0x94A84


def function_input(case,saved,facts,mode,own,parent):
    pa=facts["pfn"]<<14
    branch=physical.function_input(case,saved,pa,own,parent)
    state=branch["final_state"] if own else branch["frame"]
    caller_return=io.f.base(case)+(0x714DC if mode==1 else 0x7164C)
    state["x"][1],state["x"][2],state["x"][30]=facts["pages"],mode,caller_return
    if own:
        state["known_mask"]|=7|(1<<30)
        branch["result"]["stop"]=io.f.base(case)+START
    else:
        state["pc"]=branch["stop"]=io.f.base(case)+START
    branch["function_ABI"].update(entry=io.f.base(case)+START,X1=facts["pages"],X2=mode,
        X30=caller_return,declared_registers=[0,1,2,30],
        input_scope="existing own I/O range requested in UAT's mode; no GPU region declared")
    return branch


def reference(case,saved,out):
    fn=io.inventory.build(out,("sart_map","qsort")).vm_sptm_sart_map_reference
    state=C.POINTER(stacks.serial.State)
    fn.argtypes=[C.POINTER(Bus),U,state,C.POINTER(io.RangeResult),state]
    fn.restype=C.c_int

    def call(bus,base,entry,initial,boundary,result,final):
        return fn(bus,base,initial,result,final)

    return physical.carry(saved,stacks.reference(case,saved,START,END,call,
        result_type=io.RangeResult,pointer_action=io.pointer_action))


def run(parent=PARENT,out=OUT):
    parent,out=Path(parent),Path(out)
    out.mkdir(parents=True,exist_ok=True)
    case=load(parent/"input.json.gz")
    case["helper_ranges"]+=[[START,0x8DD0C],[0x6CF54,0x6D014],[0x86660,0x86694]]
    case["context_scope"]="explicit UAT mapping helper classification ABI; own source88rows"
    actors={False:load(parent/"target.json.gz"),True:load(parent/"C-v1/C.json.gz")}
    facts={own:physical.inventory(case,saved) for own,saved in actors.items()}
    assert facts[False]==facts[True]
    ranges={own:io.range_table(case,saved) for own,saved in actors.items()}
    assert ranges[False]==ranges[True]
    histogram=Counter(row[2]&0xFF for row in ranges[False][1])
    assert not histogram[2] and not histogram[0x16]
    for own in (False,True):
        pa=facts[own]["pfn"]<<14
        row,=[row for row in ranges[own][1] if row[0]==pa and row[1]==facts[own]["pages"]*0x4000]
        assert row[2]&0xFF not in (2,0x16)
    save(out/"experiment-input.json",dict(parent=str(parent),actual_main=False,
        scope="real8D8F8 helper ABI, existing published I/O rows and UAT requested modes1/2",
        WIMG_histogram=dict(histogram),GPU_runtime_properties_admitted=False,
        GPU_regions_or_tables_created=False,DT_publications=0,original_prefix_words_reexecuted=0))
    reports=[]
    for mode in (1,2):
        folder=out/("mode"+str(mode))
        co=folder/"C-v1"
        co.mkdir(parents=True,exist_ok=True)
        ip=folder/"input.json.gz"
        if not ip.exists():compressed(ip,case)
        assert load(ip)==case
        for own in (False,True):
            directory=co if own else folder/"original"
            directory.mkdir(parents=True,exist_ok=True)
            path=directory/"input-state.json.gz"
            if not path.exists():compressed(path,function_input(case,actors[own],facts[own],mode,own,parent))
        cp,tp=co/"C.json.gz",folder/"target.json.gz"
        if not cp.exists():compressed(cp,reference(case,load(co/"input-state.json.gz"),co))
        own=load(cp)
        assert not own["errors"],own["errors"][:3]
        base=io.f.base(case)
        result=own["result"]
        assert result["status"]==4 and result["stop"]==base+END,result
        if not tp.exists():
            saved=load(folder/"original/input-state.json.gz")
            target=io.original(case,saved,START,END)
            target.update(status=4,strict=[[4,base+END,base+END,0]])
            compressed(tp,physical.carry(saved,target))
        target=load(tp)
        report=stacks.init.cpu.compare_state(target,own)
        for key in physical.META:assert target[key]==own[key]==actors[False][key],key
        pending=result["pending"]
        assert pending["pc"]==base+0x8DCE8 and pending["return_pc"]==base+0x8DCEC
        assert pending["arguments"][0]==target["frame"]["x"][0]==base+0xDEFC
        sp=target["frame"]["sp"]
        writes=[(pc-base,va,int.from_bytes(bytes.fromhex(raw),"little"))
            for op,pc,va,_,raw in target["accesses"] if op=="w" and 0x8DCC4<=pc-base<=0x8DCE8]
        assert writes==[(0x8DCC4,sp+0x18,facts[False]["pfn"]<<14),
            (0x8DCC4,sp+0x20,facts[False]["pages"]),(0x8DCD8,sp,base+0xDD35),
            (0x8DCDC,sp+8,mode),(0x8DCDC,sp+0x10,0)]
        report.update(status="PASS",actual_main=False,function_ABI=True,requested_mode=mode,
            observed_mode=0,physical=hex(facts[False]["pfn"]<<14),pages=facts[False]["pages"],
            diagnostic_call=hex(base+0x8DCE8),GPU_runtime_properties_admitted=False,
            mapping_performed=False,DT_publications=0,original_prefix_words_reexecuted=0,
            SIMD_comparison=False)
        save(co/"checks.json",report)
        reports.append(report)
        print("mode",mode,report["instructions"],report["accesses"],report["stop"],flush=True)
    summary=dict(status="PASS_SPTM_UAT_MAPPING_CLASSIFICATION_ABI",reports=reports,
        original_words=sum(row["instructions"] for row in reports),
        accesses=sum(row["accesses"] for row in reports),actual_main=False,
        GPU_runtime_properties_admitted=False,GPU_mapping_positive_path_executed=False)
    save(out/"checks.json",summary)
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=PARENT)
    parser.add_argument("--output",type=Path,default=OUT)
    args=parser.parse_args()
    try:run(args.parent,args.output)
    except Exception:
        args.output.mkdir(parents=True,exist_ok=True)
        save(args.output/"failure.json",dict(traceback=traceback.format_exc(),saved_targets_preserved=True))
        raise


if __name__=="__main__":main()
