"""Real BootKC-entry/ro/virt producer on each retained new-source actor.

Select only PC75088 as a function-ABI slice. Lookup72858 and its live property
implementation are reused. An explicit file-computed function-ABI DT input may
be supplied by sptm_boot_entry_inputs; this runner itself adds no property/global.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM,ARM64_OP_REG,ARM64_OP_MEM
import sptm_boot_args_state_check as body
import sptm_physical_record_va_check as physical
from vnode_reference_check import Bus,U,compressed,load,save

io,stacks,f,A=body.io,body.stacks,body.f,body.A
HERE=Path(__file__).resolve().parent
START,END=0x75088,0x750DC
OUT=body.Q/"sptm-boot-entry-targets/new-source-abi/missing-entry"
RANGES=((START,END),(0x872B0,0x87334))
HELPERS=((0x72858,0x72924),(0x8D520,0x8D674))
CALLEES=(0x94A44,0x94A84,0x6CF54)
State=C.POINTER(stacks.serial.State)
Result=body.dispatch.prior.parse.Result
Lookup=C.CFUNCTYPE(C.c_int,C.POINTER(Bus),U,U,State,U,C.POINTER(Result),State)
Resolve=C.CFUNCTYPE(C.c_int,C.POINTER(Bus),U,State,C.POINTER(Result),State)


def instructions():
    raw=body.FIRMWARE.read_bytes()
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    rows=[i for lo,hi in RANGES for i in cs.disasm(raw[lo-0x4000:hi-0x4000],lo)]
    assert len(rows)==54
    return rows


def emit():
    def number(i,n):
        name=i.reg_name(n)
        if name in ("sp","wsp"):return 31
        if name=="fp":return 29
        if name=="lr":return 30
        return int(name[1:])
    def value(i,a):
        if a.type==ARM64_OP_IMM:text="UINT64_C(0x%x)"%(a.imm&f.M)
        else:
            assert a.type==ARM64_OP_REG
            text="reg(h,%d)"%number(i,a.reg)
            if i.reg_name(a.reg).startswith("w"):text="(uint32_t)"+text
        if a.shift.value:text="(%s<<%d)"%(text,a.shift.value)
        return text
    def dest(i,text):
        if i.reg_name(i.operands[0].reg).startswith("w"):text="(uint32_t)(%s)"%text
        return "set(h,%d,%s);"%(number(i,i.operands[0].reg),text)
    def address(i,a):
        if a.type==ARM64_OP_IMM:return "S(%x)"%a.imm
        assert a.type==ARM64_OP_MEM and not a.mem.index
        return "reg(h,%d)%+d"%(number(i,a.mem.base),a.mem.disp)
    def arm(i):
        m,a=i.mnemonic,i.operands
        if m in ("bti","nop"):return ""
        if m in ("adr","adrp"):return dest(i,"S(%x)"%a[1].imm)
        if m=="mov":return dest(i,value(i,a[1]))
        if m in ("add","sub"):return dest(i,value(i,a[1])+("+"if m=="add"else"-")+value(i,a[2]))
        if m in ("subs","cmp"):
            n=1 if m=="subs"else 0
            text="sub_flags(h,%s,%s)"%(value(i,a[n]),value(i,a[n+1]))
            return dest(i,text)if m=="subs"else"(void)"+text+";"
        if m in ("ldr","ldur","ldapr"):
            return dest(i,"get(h,%s,%d)"%(address(i,a[1]),4 if i.reg_name(a[0].reg).startswith("w")else 8))
        if m=="str":return "put(h,%s,%s);"%(address(i,a[1]),value(i,a[0]))
        if m=="b":return "next=physical(h);"if a[0].imm==0x8D558 else"next=S(%x);"%a[0].imm
        if m.startswith("b."):return "if(cond(h,%d))next=S(%x);"%({"eq":0,"hi":8,"ls":9}[m[2:]],a[0].imm)
        if m=="cbz":return "if(%s==0)next=S(%x);"%(value(i,a[0]),a[1].imm)
        if m=="tbz":return "if(!(%s&BIT(%d)))next=S(%x);"%(value(i,a[0]),a[1].imm,a[2].imm)
        if m=="bl":
            if a[0].imm==0x72858:return "lookup(h);"
            assert a[0].imm==0x872B0
            return "set(h,30,next);next=S(872b0);"
        if m=="ret":return "next=reg(h,30);"
        raise ValueError((hex(i.address),m,i.op_str))
    path=HERE/"sptm_boot_entry_targets.c"
    before,rest=path.read_text().split("/* BEGIN FIXED WORDS */")
    _,after=rest.split("/* END FIXED WORDS */")
    lines=["        case 0x%x: /* %s %s %s */ %s break;"%(
        i.address,i.bytes[::-1].hex().upper(),i.mnemonic,i.op_str,arm(i))for i in instructions()]
    path.write_text(before+"/* BEGIN FIXED WORDS */\n"+"\n".join(lines)+"\n/* END FIXED WORDS */"+after)
    print("emitted",len(lines),flush=True)


def select_ABI(case,saved):
    result=copy.deepcopy(saved);pc=f.base(case)+START
    previous=saved.get("stop",saved.get("result",{}).get("stop"))
    if "frame"in result:result["frame"]["pc"]=pc
    if "stop"in result:result["stop"]=pc
    if "result"in result:result["result"]["stop"]=pc
    result["ABI_PC_selection"]=dict(predecessor_PC=previous,selected_PC=pc,
        GPR_SP_NZCV_RAM_keys_roots_preserved=True,LR_supplied=False)
    return result


def carry(saved,data):
    data=body.dispatch.carry(saved,data,body.Reads(saved))
    data.update(actual_main=False,function_ABI=True,boot_entry_producer_entry=START,
        target_global_offset=0x586F0,main_caller_connected=False,
        original_prefix_words_reexecuted=0,native_boot_admission=False)
    return data


def original(case,saved):
    d=stacks.restore(case,saved,START);cpu,base=d.cpu,f.base(case)
    rows,paths,events=[],[],[];stacks.live.track_memory(d,rows,paths)
    strict=[]
    try:
        while (pc:=cpu.reg_read(A.UC_ARM64_REG_PC))!=base+END:
            if pc-base in CALLEES or pc not in d.main_words:
                strict=[[4,pc,pc,0]];break
            assert len(d.pac_fetches)<100000,hex(pc-base)
            op,_=d.main_decoded[pc]
            if op in ("pacibsp","retab"):
                operand,modifier=cpu.reg_read(f.rid(30)),cpu.reg_read(A.UC_ARM64_REG_SP)
                kind=17 if op=="pacibsp"else 18
            elif op=="pacia":
                assert pc==base+0x8D5BC
                operand,modifier=cpu.reg_read(f.rid(16)),cpu.reg_read(f.rid(17));kind=21
            else:kind=None
            cpu.emu_start(pc,0,count=1)
            if kind is not None:
                value=cpu.reg_read(A.UC_ARM64_REG_PC if kind==18 else f.rid(16)if kind==21 else f.rid(30))
                events.append(stacks.dt.event(d,pc,kind,operand,modifier,value))
        frame=stacks.live.cpu_frame(cpu)
        data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
        data.update(frame=frame,stop=pc,status=4 if strict else 0,strict=strict,
                    instructions=len(d.pac_fetches))
        return carry(saved,data)
    finally:d.main_reader.close()


def reference(case,saved,out):
    lib=io.inventory.build(out,("boot_entry_targets","boot_args_state","shared_export_relocated",
        "io_ranges","debug_header","physical_record_va"))
    fn=lib.vm_sptm_boot_entry_targets_reference
    fn.argtypes=[C.POINTER(Bus),U,State,Lookup,Resolve,C.POINTER(Result),State]
    lookup=Lookup(("vm_sptm_boot_args_state_reference",lib))
    resolve=Resolve(("vm_sptm_physical_record_va_reference",lib))
    def call(bus,base,entry,initial,boundary,result,final):
        assert entry==base+START and boundary==base+END
        return fn(bus,base,initial,lookup,resolve,result,final)
    return carry(saved,stacks.reference(case,saved,START,END,call,result_type=Result,
                                       pointer_action=physical.pointer_action))


def entry_global(case,saved):
    reader=stacks.init.cpu.backing(case,saved)
    try:
        va=f.base(case)+0x586F0
        pa,path=stacks.f.mmu.tables.walk(reader,saved["software_cpu_bank_after"]["ttbr1_el1"],va)
        raw=reader.read(pa,8)
        return dict(address=hex(va),physical=hex(pa),bytes=raw.hex(),value=int.from_bytes(raw,"little"),path=path)
    finally:reader.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=body.PARENT)
    parser.add_argument("--output",type=Path,default=OUT)
    parser.add_argument("--targets-only",action="store_true")
    parser.add_argument("--emit",action="store_true")
    args=parser.parse_args()
    if args.emit:emit();return
    out,co=args.output,args.output/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["helper_ranges"] += [list(row)for row in (*RANGES,*HELPERS)]
    case["context_scope"]="BootKC entry target producer function ABI; own retained DT/CPU/RAM"
    input_origin=case.get("boot_entry_file_ABI_input",{}).get("origin")
    case["boot_entry_targets_ABI"]=dict(parent=str(args.parent),entry=START,end=END,
        selected_inputs=["PC"],DT_properties_added_by_runner=False,
        DT_ABI_replaced=input_origin is not None, actual_main_publication=False,
        retained_DT_input_origin=input_origin,global_overridden=False,main_caller_connected=False)
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    words={int(pc,16):int(word,16)for pc,word in re.findall(r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8})",(HERE/"sptm_boot_entry_targets.c").read_text())}
    for i in instructions():assert words[i.address]==int.from_bytes(i.bytes,"little")
    binding=body.OUT/"tail/return/entry-target-binding.json"
    for row in load(binding)["instructions"]:
        pc=int(row["pc"],0)
        if START<=pc<END:assert words[pc]==int.from_bytes(bytes.fromhex(row["word"]),"little")
    save(out/"source.json",dict(firmware=str(body.FIRMWARE),file_offset_bias=-0x4000,
        supplied_binding=str(binding),words=[[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in instructions()],
        reused_lookup="vm_sptm_boot_args_state_reference actual72858 + live property726A0",
        reused_fallback="vm_sptm_physical_record_va_reference actual8D558",
        publication="actual750D8 STR to586F0",main_caller_connected=False))
    save(out/"experiment.json",dict(hypothesis="real required lookups either publish BootKC entry or reach their actual diagnostic",
        expected="own original/C ordered accesses, RAM/CPU/PAC and deepest boundary agree",
        reject="unlabelled computed_unpublished input, global patch or ancestor replay",
        explicit_DT_function_ABI_input_origin=input_origin))
    tp,cp=out/"target.json.gz",co/"C.json.gz"
    if not tp.exists():
        saved=select_ABI(case,load(args.parent/"target.json.gz"))
        compressed(out/"input-state.json.gz",saved);compressed(tp,original(case,saved))
    if args.targets_only:return
    if not cp.exists():
        saved=select_ABI(case,load(args.parent/"C-v1/C.json.gz"))
        compressed(co/"input-state.json.gz",saved);compressed(cp,reference(case,saved,co))
    target,own=load(tp),load(cp)
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    for key in ("post_guard","guarded_slots","control_slots"):
        assert target[key]==own[key],key
    entry=entry_global(case,target)
    assert entry==entry_global(case,own)
    writes=[row for row in target["accesses"]if row[0]=="w"and row[2]==f.base(case)+0x586F0]
    pending=own["result"]["pending"]
    if target["stop"]==f.base(case)+END:
        assert len(writes)==1 and writes[0][1]==f.base(case)+0x750D8
        status="PASS_BOOT_ENTRY_TARGETS_PRODUCED"
    else:
        assert not writes and pending["target"]==target["stop"]
        status="PASS_BOOT_ENTRY_TARGETS_STRICT_DEPENDENCY"
    report.update(status=status,function_ABI=True,main_caller_connected=False,
        actual_boundary=hex(target["stop"]),boundary_offset=hex(target["stop"]-f.base(case)),
        entry_global=entry,publication_stores=writes,pending=pending,
        original_prefix_words_reexecuted=0,DT_ABI_replaced=input_origin is not None,
        DT_ABI_origin=input_origin,actual_main_publication=False)
    save(out/"entry-global.json",entry);save(out/"checks.json",report);save(co/"checks.json",report)
    print(status,report["instructions"],report["accesses"],report["architecture_events"],
          report["boundary_offset"],hex(entry["value"]),flush=True)


if __name__=="__main__":main()
