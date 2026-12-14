"""Continue the real750DC retained BootKC-target producer caller.

The enclosing ancestry remains a function ABI with file-computed/unpublished DT
inputs. This slice selects no PC, register, global, key, frame or page-table root.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG, ARM64_OP_MEM
import sptm_boot_entry_targets_check as prior
from vnode_reference_check import Action, Bus, Read, Write, U, compressed, load, save

body, stacks, f, A, io = prior.body, prior.stacks, prior.f, prior.A, prior.io
HERE = Path(__file__).resolve().parent
PARENT = body.Q / "sptm-boot-entry-targets/new-source-abi/positive"
START = 0x750DC
RANGES = ((START, 0x75130), (0x751A0, 0x751F0),
          (0x8EDB8, 0x8EE18), (0x8EE20, 0x8EE70))
HELPERS = ((0x8ED24, 0x8EDB8), (0x8EE18, 0x8EE20))
State, Result = prior.State, prior.Result
POINTERS = {0x750E4: (21, 0xDAC123F0, 16), 0x8EDA4: (24, 0xDAC143E1, 1)}


def instructions():
    raw = body.FIRMWARE.read_bytes()
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
    return [i for lo, hi in RANGES for i in cs.disasm(raw[lo-0x4000:hi-0x4000], lo)]


def emit():
    def number(i, n):
        name = i.reg_name(n)
        if name in ("sp", "wsp"): return 31
        if name in ("xzr", "wzr"): return 32
        if name == "fp": return 29
        if name == "lr": return 30
        return int(name[1:])
    def value(i, a):
        if a.type == ARM64_OP_IMM: text = "UINT64_C(0x%x)" % (a.imm & f.M)
        else:
            assert a.type == ARM64_OP_REG
            text = "c_reg(h,%d)" % number(i, a.reg)
            if i.reg_name(a.reg).startswith("w"): text = "(uint32_t)" + text
        return "(%s<<%d)" % (text, a.shift.value) if a.shift.value else text
    def dest(i, text):
        if i.reg_name(i.operands[0].reg).startswith("w"): text = "(uint32_t)(%s)" % text
        return "c_set(h,%d,%s);" % (number(i, i.operands[0].reg), text)
    def address(i, a):
        assert a.type == ARM64_OP_MEM and not a.mem.index
        return "c_reg(h,%d)%+d" % (number(i, a.mem.base), a.mem.disp)
    def arm(i):
        m, a = i.mnemonic, i.operands
        if m == "nop": return ""
        if m in ("adr", "adrp"): return dest(i, "S(%x)" % a[1].imm)
        if m == "mov":
            if a[1].type == ARM64_OP_REG:
                return "c_move(h,%d,%d,%d);" % (number(i,a[0].reg),number(i,a[1].reg),
                    32 if i.reg_name(a[0].reg).startswith("w") else 64)
            return dest(i, value(i,a[1]))
        if m == "paciza": return dest(i,"c_action(h,21,UINT64_C(0xdac123f0),c_reg(h,16),0)")
        if m == "bl": return "next=c_setter(h);" if a[0].imm == 0x8ED24 else "c_pending(h,S(%x));" % a[0].imm
        if m == "b": return "next=S(%x);" % a[0].imm
        if m == "tbz": return "if(!(%s&BIT(%d)))next=S(%x);" % (value(i,a[0]),a[1].imm,a[2].imm)
        if m == "b.eq": return "if(c_eq(h))next=S(%x);" % a[0].imm
        if m == "cmn": return "(void)c_flags(h,%s,%s);" % (value(i,a[0]),value(i,a[1]))
        if m == "ldr": return dest(i,"c_read(h,%s,8)" % address(i,a[1]))
        if m in ("str", "strb"):
            return "c_write(h,%s,%d,%s);" % (address(i,a[1]),1 if m == "strb" else 8,value(i,a[0]))
        if m == "stp":
            return "{U address=%s,first=%s,second=%s;c_write(h,address,8,first);c_write(h,address+8,8,second);}" % (address(i,a[2]),value(i,a[0]),value(i,a[1]))
        if m == "ldsetl":
            assert i.address == 0x75120 and int.from_bytes(i.bytes,"little") == 0xF8683388
            return "{U address=c_reg(h,28),add=c_reg(h,8),old=c_read(h,address,8);c_write(h,address,8,old|add);c_set(h,8,old);(void)c_action(h,11,UINT64_C(0xf8683388),UINT64_C(0xf8683388),0);}"
        if m == "brk": return "c_halt(h,4,h->pc,UINT64_C(0x%x),0);" % int.from_bytes(i.bytes,"little")
        raise ValueError((hex(i.address),m,i.op_str))
    path = HERE / "sptm_boot_entry_caller.c"
    before, rest = path.read_text().split("/* BEGIN FIXED CALLER */")
    _, after = rest.split("/* END FIXED CALLER */")
    lines = [" case 0x%x: /* %s %s %s */ %s break;" % (
        i.address,i.bytes[::-1].hex().upper(),i.mnemonic,i.op_str,arm(i)) for i in instructions()]
    path.write_text(before+"/* BEGIN FIXED CALLER */\n"+"\n".join(lines)+"\n/* END FIXED CALLER */"+after)
    print("emitted",len(lines),flush=True)


def pointer_step(d, pc, kind, operand, modifier):
    expected, word, register = POINTERS[pc-f.base(d.c)]
    assert kind == expected and modifier == 0
    assert int.from_bytes(d.main_words[pc],"little") == word
    d.cpu.reg_write(f.rid(register),operand)
    d.cpu.emu_start(pc,0,count=1)
    assert d.cpu.reg_read(A.UC_ARM64_REG_PC) == pc+4
    return stacks.dt.event(d,pc,kind,operand,modifier,d.cpu.reg_read(f.rid(register)))


def atomic_event(case, pc):
    assert pc == f.base(case)+0x75120
    assert case["software_dsb_domain"] == stacks.serial.prior.permissions.SOFTWARE_DSB
    return dict(kind=11,pc=pc,word=0xF8683388,operand=0xF8683388,value=0,known=True,
                execution="single-PE synchronous Normal RAM LDSETL release ordering")


def carry(saved, data, bank):
    data = body.dispatch.carry(saved,data,bank)
    data.update(actual_main=False,function_ABI=True,main_caller_connected=False,
        boot_entry_caller_continuation=True,entry_PC_selected=False,
        original_prefix_words_reexecuted=0,native_boot_admission=False,
        retained_DT_input_origin="file-computed/unpublished")
    return data


def original(case, saved):
    d = stacks.restore(case,saved,START); cpu,base = d.cpu,f.base(case)
    rows,paths,events,strict,missing = [],[],[],[],[]
    stacks.live.track_memory(d,rows,paths); bank = body.dispatch.Reads(saved)
    supported = {i.address for i in instructions()} | {off for lo,hi in HELPERS for off in range(lo,hi,4)}
    try:
        while (pc := cpu.reg_read(A.UC_ARM64_REG_PC))-base in supported:
            assert len(d.pac_fetches) < 10000
            op,_ = d.main_decoded[pc]
            word = int.from_bytes(d.main_words[pc],"little")
            if op == "mrs":
                events.append(bank.read(d,pc,word));continue
            if pc-base == 0x75120:
                va=cpu.reg_read(f.rid(28))
                try:
                    pa,path=stacks.live.translate(d,va);d.main_reader.read(pa,8)
                except Exception as exc:
                    strict=[[1,pc,va,8]]
                    missing.append(dict(pc=pc,address=va,bytes=8,error=str(exc),
                                        origin="own retained X28, actual LDSETL effective address"))
                    break
                event=atomic_event(case,pc)
            if pc-base in POINTERS:
                kind,_,r=POINTERS[pc-base]
                events.append(pointer_step(d,pc,kind,cpu.reg_read(f.rid(r)),0));continue
            if op in ("pacibsp","retab"):
                operand,modifier=cpu.reg_read(f.rid(30)),cpu.reg_read(A.UC_ARM64_REG_SP)
                kind=17 if op == "pacibsp" else 18
            cpu.emu_start(pc,0,count=1)
            if op in ("pacibsp","retab"):
                value=cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
                events.append(stacks.dt.event(d,pc,kind,operand,modifier,value))
            if pc-base == 0x75120: events.append(event)
        if not strict: strict=[[4,pc,pc,0]]
        frame=stacks.live.cpu_frame(cpu)
        data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
        data.update(frame=frame,stop=pc,status=strict[0][0],strict=strict,
                    missing_inputs=missing,instructions=len(d.pac_fetches))
        return carry(saved,data,bank)
    finally: d.main_reader.close()


def reference(case,saved,out):
    lib=io.inventory.build(out,("boot_entry_caller",))
    fn=lib.vm_sptm_boot_entry_caller_reference
    fn.argtypes=[C.POINTER(Bus),U,State,C.POINTER(Result),State]
    d=stacks.restore(case,saved,START)
    rows,paths,events,errors,missing=[],[],[],[],[]
    bank=body.dispatch.Reads(saved)
    @Action
    def action(_,kind,pc,operand,value):
        try:
            modifier=value[0]
            if kind == 12: event=bank.read(d,pc,operand)
            elif kind in (21,24): event=pointer_step(d,pc,kind,operand,modifier)
            elif kind == 11:
                assert operand == 0xF8683388
                event=atomic_event(case,pc);event["value"]=modifier
            else:
                result=stacks.dt.pauth_step(d,kind,pc,operand,modifier)
                event=stacks.dt.event(d,pc,kind,operand,modifier,result)
            events.append(event);value[0]=event["value"] if "value"in event else modifier
            return 1
        except Exception as exc: errors.append([hex(pc),repr(exc)]);return 0
    @Read
    def read(_,pc,va,n,value):
        try:
            pa,path=stacks.live.translate(d,va);raw=d.main_reader.read(pa,n)
            value[0]=int.from_bytes(raw,"little")
            stacks.live.record(rows,paths,"r",pc,va,pa,path,raw);return 1
        except Exception as exc:
            missing.append(dict(pc=pc,address=va,bytes=n,error=str(exc),
                                origin="own retained effective address"));return 0
    @Write
    def write(_,pc,va,n,value):
        try:
            pa,path=stacks.live.translate(d,va)
            raw=(value & ((1<<(8*n))-1)).to_bytes(n,"little")
            d.write_physical(pa,raw)
            stacks.live.record(rows,paths,"w",pc,va,pa,path,raw);return 1
        except Exception as exc: errors.append([hex(pc),hex(va),repr(exc)]);return 0
    bus=Bus(None,read,read,write,action)
    initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
    result,final=Result(),stacks.serial.State()
    try:
        status=fn(C.byref(bus),f.base(case),C.byref(initial),C.byref(result),C.byref(final))
        data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
        dump=f.main.image.vr.pl.serial
        data.update(result=dump(result),final_state=dump(final),errors=errors,
            strict=[[status,result.stop,result.missing,result.width]],missing_inputs=missing,
            original_state_imported=False)
        return carry(saved,data,bank)
    finally: d.main_reader.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=PARENT)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--targets-only",action="store_true")
    parser.add_argument("--emit",action="store_true")
    args=parser.parse_args()
    if args.emit: emit();return
    out=args.output or args.parent/"caller";co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["helper_ranges"] += [list(row)for row in (*RANGES,*HELPERS)]
    case["context_scope"]="actual750DC continuation of own BootKC-target function-ABI producer"
    case["boot_entry_caller_scope"]=dict(parent=str(args.parent),start=START,
        entry_PC_selected=False,actual_main=False,ancestry_function_ABI=True,
        explicit_DT_origin=case.get("boot_entry_file_ABI_input",{}).get("origin"),
        original_prefix_words_reexecuted=0)
    ip=out/"input.json.gz"
    if not ip.exists(): compressed(ip,case)
    assert load(ip)==case
    words={int(pc,16):int(word,16)for pc,word in re.findall(
        r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8})",(HERE/"sptm_boot_entry_caller.c").read_text())}
    for i in instructions(): assert words[i.address]==int.from_bytes(i.bytes,"little")
    save(out/"source.json",dict(firmware=str(body.FIRMWARE),file_offset_bias=-0x4000,
        words=[[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in instructions()],
        setter="included existing sptm_sart_dispatch.c execute8ED24..8EDB4; actual caller LR",
        enclosing_main_X28_producer=dict(pc=0x73670,word="5cec1810",
            instruction="ADR X28,0xA53F8",executed_in_this_scope=False,
            retained_ABI_X28_replaced=False),
        pending="real successor missing input/callee; no enclosing-main register reset"))
    save(out/"experiment.json",dict(hypothesis="own actual750DC caller continues until a true retained-state dependency",
        expected="independent original/C ordered RAM, CPU, PAC, banks and exact boundary agree",
        reject="GPR/global completion patch or selecting75D50; replaying accepted4472-word prefix"))
    tp,cp=out/"target.json.gz",co/"C.json.gz"
    if not tp.exists():
        saved=load(args.parent/"target.json.gz")
        compressed(out/"input-state.json.gz",saved);compressed(tp,original(case,saved))
    if args.targets_only:return
    if not cp.exists():
        saved=load(args.parent/"C-v1/C.json.gz")
        compressed(co/"input-state.json.gz",saved);compressed(cp,reference(case,saved,co))
    target,own=load(tp),load(cp)
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    for key in ("post_guard","guarded_slots","control_slots"):assert target[key]==own[key],key
    report.update(status="PASS_BOOT_ENTRY_CALLER_STRICT_DEPENDENCY",actual_boundary=hex(target["stop"]),
        boundary_offset=hex(target["stop"]-f.base(case)),missing_inputs=own["missing_inputs"],
        pending=own["result"]["pending"],entry_PC_selected=False,
        original_prefix_words_reexecuted=0,actual_main=False,ancestry_function_ABI=True)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["instructions"],report["accesses"],report["architecture_events"],
          report["boundary_offset"],report["missing_inputs"],flush=True)


if __name__ == "__main__": main()
