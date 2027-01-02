"""Independent75D50 constructor ABI on each retained new-source ANS recipient.

Only PC is selected at the actual BL. RAM/GPR/SP/roots and source-bank values
come from each actor's own saved predecessor. This does not connect main/UAT.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
import sptm_sart_dispatch_check as dispatch
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks, f, A = dispatch.io, dispatch.stacks, dispatch.f, dispatch.A
HERE = Path(__file__).resolve().parent
Q = io.inventory.ROOT.parent
PARENT = io.inventory.ROOT / "io-source-ans/owner/nvme/dispatch"
OUT = Q / "sptm-boot-args-state/new-source-abi"
START, END = 0x75D50, 0x760F0
RANGES = ((START, START + 4), (0x75E14, 0x7615C), (0x72858, 0x72924))
CALLEES = (0x94A44, 0x94A84, 0x8D558)
FIRMWARE = HERE.parents[2] / "recovered-artifacts/firmware/sptm.t8132.release.im4p.payload"
CC = dict(eq=0, ne=1, hs=2, lo=3, hi=8, ls=9)


def instructions():
    raw = FIRMWARE.read_bytes()
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    return [i for lo, hi in RANGES for i in cs.disasm(raw[lo-0x4000:hi-0x4000], lo)]


def emit():
    """Emit fixed source-PC C arms offline; there is no executable decoder."""
    def number(i, n):
        name = i.reg_name(n)
        if name in ("sp", "wsp"): return 31
        if name in ("xzr", "wzr"): return 32
        if name == "fp": return 29
        if name == "lr": return 30
        return int(name[1:])

    def value(i, op):
        if op.type == ARM64_OP_IMM:
            text = "UINT64_C(0x%x)" % (op.imm & f.M)
        else:
            assert op.type == ARM64_OP_REG
            text = "reg(h,%d)" % number(i, op.reg)
            if i.reg_name(op.reg).startswith("w"): text = "(uint32_t)" + text
        if op.shift.value: text = "(%s<<%d)" % (text, op.shift.value)
        return text

    def dest(i, text):
        if i.reg_name(i.operands[0].reg).startswith("w"): text = "(uint32_t)(%s)" % text
        return "set(h,%d,%s);" % (number(i, i.operands[0].reg), text)

    def address(i, op):
        assert op.type == ARM64_OP_MEM and not op.mem.index
        return "reg(h,%d)%+d" % (number(i, op.mem.base), op.mem.disp)

    def arm(i):
        m, a = i.mnemonic, i.operands
        if m in ("nop", "bti"): return ""
        if m in ("adr", "adrp"): return dest(i, "S(%x)" % a[1].imm)
        if m == "mov":
            if a[1].type == ARM64_OP_REG:
                return "move(h,%d,%d,%d);" % (number(i,a[0].reg),number(i,a[1].reg),
                    32 if i.reg_name(a[0].reg).startswith("w") else 64)
            return dest(i,value(i,a[1]))
        if m in ("add", "sub", "and"):
            return dest(i,value(i,a[1])+dict(add="+",sub="-",**{"and":"&"})[m]+value(i,a[2]))
        if m in ("cmp", "subs"):
            first = 0 if m == "cmp" else 1
            text = "sub_flags(h,%s,%s,%d)" % (value(i,a[first]),value(i,a[first+1]),
                32 if i.reg_name(a[first].reg).startswith("w") else 64)
            return "(void)%s;" % text if m == "cmp" else dest(i,text)
        if m == "ccmp":
            condition=i.op_str.rsplit(",",1)[1].strip()
            bits=32 if i.reg_name(a[0].reg).startswith("w") else 64
            return "if(cond(h,%d))(void)sub_flags(h,%s,%s,%d);else{h->s.nzcv=%d;h->s.nzcv_known=1;}" % (
                CC[condition],value(i,a[0]),value(i,a[1]),bits,a[2].imm)
        if m in ("ldr", "ldrb", "ldur", "ldapr"):
            width = 1 if m == "ldrb" else 4 if i.reg_name(a[0].reg).startswith("w") else 8
            addr = "S(%x)" % a[1].imm if a[1].type == ARM64_OP_IMM else address(i,a[1])
            return dest(i,"read_word(h,%s,%d)" % (addr,width))
        if m in ("str", "strb", "stur"):
            width = 1 if m == "strb" else 4 if i.reg_name(a[0].reg).startswith("w") else 8
            return "write_word(h,%s,%d,%s);" % (address(i,a[1]),width,value(i,a[0]))
        if m in ("stp", "ldp"):
            base=number(i,a[2].mem.base); text=""
            if i.writeback and len(a)==3:
                text="set(h,%d,reg(h,%d)%+d);" % (base,base,a[2].mem.disp)
                addr="reg(h,%d)" % base
            else: addr=address(i,a[2])
            text+="%s(h,%s,%d,%d);" % ("spill" if m=="stp" else "pair_load",addr,
                number(i,a[0].reg),number(i,a[1].reg))
            if i.writeback and len(a)==4:text+="set(h,%d,reg(h,%d)%+d);" % (base,base,a[3].imm)
            return text
        if m == "b": return "next=S(%x);" % a[0].imm
        if m.startswith("b."): return "if(cond(h,%d))next=S(%x);" % (CC[m[2:]],a[0].imm)
        if m in ("cbz", "cbnz"):
            return "if(%s%s0)next=S(%x);" % (value(i,a[0]),"==" if m=="cbz" else "!=",a[1].imm)
        if m in ("tbz", "tbnz"):
            return "if(%s(%s&BIT(%d)))next=S(%x);" % ("!" if m=="tbz" else "",value(i,a[0]),a[1].imm,a[2].imm)
        if m == "mrs":
            word=int.from_bytes(i.bytes,"little")
            return dest(i,"action(h,12,UINT64_C(0x%x),UINT64_C(0x%x),0)" % (word,word))
        if m == "pacibsp":return "set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));"
        if m == "retab":
            return "next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));" + (
                "h->r->returned=1;" if i.address==0x76108 else "")
        if m == "bl":
            target=a[0].imm
            if target==0x726A0:return "property(h);"
            if target==0x8D558:return "physical_record(h);"
            if target not in (0x75E14,0x72858):return "pending(h,S(%x));" % target
            return "set(h,30,next);next=S(%x);" % target
        raise ValueError((hex(i.address),m,i.op_str))

    path=HERE/"sptm_boot_args_state.c"
    before,rest=path.read_text().split("/* BEGIN FIXED WORDS */")
    _,after=rest.split("/* END FIXED WORDS */")
    lines=["        case 0x%x: /* %s %s %s */ %s break;" % (
        i.address,i.bytes[::-1].hex().upper(),i.mnemonic,i.op_str,arm(i))
        for i in instructions() if not 0x76024<=i.address<0x760F0]
    path.write_text(before+"/* BEGIN FIXED WORDS */\n"+"\n".join(lines)+"\n/* END FIXED WORDS */"+after)
    print("emitted",len(lines),"fixed original words",flush=True)


def bindings(out):
    rows=instructions()
    assert len([i for i in rows if 0x75E14<=i.address<0x7615C])==210
    own={int(a,16):int(b,16) for a,b in re.findall(r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8})",(HERE/"sptm_boot_args_state.c").read_text())}
    for i in rows:
        if not 0x76024<=i.address<0x760F0:assert own[i.address]==int.from_bytes(i.bytes,"little")
    save(out/"source.json",dict(file=str(FIRMWARE),file_offset_bias=-0x4000,
        complete_constructor_words=210,words=[[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in rows],
        suffix="existing sptm_shared_export_relocated.c actual76024..760EC",
        algorithm="research/sptm_boot_args/continuation.c; original required72858 with live typed property726A0"))


class Reads(dispatch.owner.GuardedReads):
    def read(self,d,pc,word):
        offset=pc-f.base(d.c)
        expected={0x75E18:0xD53EF808,0x75E20:0xD53EFB28,0x7610C:0xD53CD048,
                  0x75D54:0xD53EF808,0x75DB4:0xD53EF808,0x75DCC:0xD53EF808,
                  0x75DA8:0xD53EFB28,0x75DC4:0xD53EFB28,0x75DDC:0xD53EFB28,
                  0x75D5C:0xD53CD048,0x75DBC:0xD53CD048,0x75DD4:0xD53CD048}
        assert expected.get(offset)==word,(hex(offset),hex(word))
        pa,path=stacks.live.translate(d,pc)
        raw=d.main_reader.read(pa,4)
        assert raw==d.main_words[pc] and int.from_bytes(raw,"little")==word
        if word==0xD53EF808:
            name,value,origin="GXF_STATUS_EL1",self.status,"guarded_slots.GXF_STATUS_EL1"
        elif word==0xD53EFB28:
            name,value,origin="TPIDR_GL2",self.host.event("mrs","SCXTNUM_EL1",0),"6B838 -> post_guard.host_registers.SCXTNUM_EL1"
        else:
            name,value,origin="TPIDR_EL2",d.cpu.cpr_read(*stacks.TPIDR),"retained own software CPU TPIDR_EL2"
        assert value is not None
        d.cpu.reg_write(f.rid(word&31),value);d.cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
        d.pac_fetches.append(dict(pc=pc,physical=pa,word=raw.hex(),path=path))
        return dict(pc=pc,kind=12,word=word,operand=word,source_register=name,value=value,
            physical=pa,path=path,origin=origin,known=True,source_pin=self.saved["source_pin"],
            shared_software_register_model=True,native_hardware_completion=False)


def original(case,saved):
    d=stacks.restore(case,saved,START)
    cpu,base=d.cpu,f.base(case)
    rows,paths,events=[],[],[]
    stacks.live.track_memory(d,rows,paths)
    bank=Reads(saved)
    status=0;strict=[]
    try:
        while (pc:=cpu.reg_read(A.UC_ARM64_REG_PC))!=base+END:
            if pc-base in CALLEES or pc not in d.main_words:
                status=4;strict=[[4,pc,pc,0]];break
            assert len(d.pac_fetches)<100000,hex(pc-base)
            op,_=d.main_decoded[pc]
            if op=="mrs":
                events.append(bank.read(d,pc,int.from_bytes(d.main_words[pc],"little")))
                continue
            if op in ("pacibsp","retab"):
                lr,sp=cpu.reg_read(f.rid(30)),cpu.reg_read(A.UC_ARM64_REG_SP)
            cpu.emu_start(pc,0,count=1)
            if op in ("pacibsp","retab"):
                kind=17 if op=="pacibsp" else 18
                value=cpu.reg_read(f.rid(30)if kind==17 else A.UC_ARM64_REG_PC)
                events.append(stacks.dt.event(d,pc,kind,lr,sp,value))
        frame=stacks.live.cpu_frame(cpu)
        data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
        data.update(frame=frame,status=status,stop=pc,strict=strict,instructions=len(d.pac_fetches))
        return carry(saved,data,bank)
    finally:d.main_reader.close()


def carry(saved,data,bank):
    result=dispatch.carry(saved,data,bank)
    result.update(actual_main=False,function_ABI=True,constructor_caller_connected=False,
        constructor_ABI_entry=START,original_prefix_words_reexecuted=0,
        native_boot_admission=False)
    return result


def select_ABI(case,saved):
    """Select only PC; stop/frame.pc are serialization of that same PC."""
    result=copy.deepcopy(saved)
    pc=f.base(case)+START
    original=saved.get("stop",saved.get("result",{}).get("stop"))
    if "frame" in result:result["frame"]["pc"]=pc
    if "stop" in result:result["stop"]=pc
    if "result" in result:result["result"]["stop"]=pc
    result["ABI_PC_selection"]=dict(predecessor_PC=original,selected_PC=pc,
        actual_BL_word="94000031",GPR_SP_NZCV_RAM_banks_preserved=True)
    return result


def reference(case,saved,out):
    fn=io.inventory.build(out,("boot_args_state","shared_export_relocated","io_ranges","debug_header","physical_record_va")).vm_sptm_boot_args_state_reference
    state=C.POINTER(stacks.serial.State)
    fn.argtypes=[C.POINTER(Bus),U,U,state,U,C.POINTER(dispatch.prior.parse.Result),state]
    bank=Reads(saved)
    data=stacks.reference(case,saved,START,END,fn,result_type=dispatch.prior.parse.Result,register_read=bank.read)
    return carry(saved,data,bank)


def fields(case,saved):
    reader=stacks.init.cpu.backing(case,saved)
    root=saved["software_cpu_bank_after"]["ttbr1_el1"]
    def read(va,n):
        pa,_=stacks.f.mmu.tables.walk(reader,root,va)
        return reader.read(pa,n)
    obj=f.base(case)+0xA5018
    try:
        raw=read(obj,0x188)
        stores=[dict(pc=hex(pc),offset=hex(va-obj),width=n,value=rawhex)
            for mode,pc,va,n,rawhex in saved["accesses"] if mode=="w" and obj<=va and va+n<=obj+0x188]
        return dict(object=hex(obj),bytes=raw.hex(),stores=stores,
            io_pointer=hex(int.from_bytes(raw[0x138:0x140],"little")),
            io_count=int.from_bytes(raw[0x140:0x144],"little"))
    finally:reader.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=PARENT)
    parser.add_argument("--output",type=Path,default=OUT)
    parser.add_argument("--targets-only",action="store_true")
    parser.add_argument("--emit",action="store_true")
    args=parser.parse_args()
    if args.emit:emit();return
    out,co=args.output,args.output/"C-v1"
    co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["helper_ranges"] += [list(r)for r in RANGES]
    case["context_scope"]="independent75D50 BL75E14 ABI on each own new-source ANS recipient"
    case["constructor_ABI"]=dict(parent=str(args.parent),entry=START,boundary=END,
        only_PC_selected=True,registers_patched=False,memory_patched=False,main_caller_connected=False)
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    bindings(out)
    save(out/"experiment.json",dict(hypothesis="complete typed constructor consumes each new-source actor own inputs",
        expected="same first strict boundary or760F0 before timer, ordered accesses/PAuth/GPR/SP/NZCV/RAM agree",
        reject="injected constructor globals, transplanted registers/RAM, NVMe/ancestor replay, timer or native handoff"))
    tp,cp=out/"target.json.gz",co/"C.json.gz"
    if not tp.exists():
        saved=select_ABI(case,load(args.parent/"target.json.gz"))
        compressed(out/"original-input-state.json.gz",saved)
        compressed(tp,original(case,saved))
    if args.targets_only:return
    if not cp.exists():
        saved=select_ABI(case,load(args.parent/"C-v1/C.json.gz"))
        compressed(co/"input-state.json.gz",saved)
        compressed(cp,reference(case,saved,co))
    target,own=load(tp),load(cp)
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    assert target["post_guard"]==own["post_guard"]
    a,b=fields(case,target),fields(case,own)
    assert a==b
    save(out/"fields.json",a)
    report.update(status="PASS_CONSTRUCTOR_ABI",function_ABI=True,main_caller_connected=False,
        complete_constructor_words_bound=210,timer_executed=False,native_boot_admission=False,
        actual_boundary=hex(target["stop"]-f.base(case)),published_fields=a["stores"],
        io_pointer=a["io_pointer"],io_count=a["io_count"],original_prefix_words_reexecuted=0)
    save(co/"checks.json",report);save(out/"checks.json",report)
    print(report["status"],report["instructions"],report["accesses"],report["architecture_events"],
          report["actual_boundary"],report["io_pointer"],report["io_count"],flush=True)


if __name__=="__main__":main()
